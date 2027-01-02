# 接入指南（Kubernetes + KubePort 全栈组件）

> 生产环境完整部署步骤、**K3s 与 Kubespray 控制面差异对照**、VictoriaLogs 认证 / `CiliumNetworkPolicy` 放行及故障速查表，已统一整合至 **[`deploy/README.md`](../deploy/README.md)**。

## 1. 接入 `kube-apiserver` 原生审计

### 方式 A：Webhook 直推（推荐，自建集群）

1. 将 [config/k8s-audit-policy/audit-policy.yaml](../config/k8s-audit-policy/audit-policy.yaml) 挂载至控制面节点 `/etc/kubernetes/audit/audit-policy.yaml`。
2. 在控制面节点生成 `/etc/kubernetes/audit/webhook-config.yaml` 指向 `audit-ingestor`（**注意**：Kubernetes `client-go` 仅在 `https://` 下才会发送 `Bearer Token`；使用 `ClusterIP` + `tls-server-name` 可兼容宿主机网络的 `kube-apiserver` / K3s 控制面，无需依赖集群内 DNS）：
   ```bash
   INGESTOR_IP=$(kubectl -n audit-system get svc audit-ingestor -o jsonpath='{.spec.clusterIP}')
   CA_DATA=$(kubectl -n audit-system get secret audit-ingestor-tls -o jsonpath='{.data.ca\.crt}')
   TOKEN=$(kubectl -n audit-system get secret audit-ingestor-secrets -o jsonpath='{.data.token}' | base64 -d)

   cat >/etc/kubernetes/audit/webhook-config.yaml <<EOF
   apiVersion: v1
   kind: Config
   clusters:
     - name: audit-ingestor
       cluster:
         server: https://${INGESTOR_IP}:8443/ingest/v1/k8s-audit
         tls-server-name: audit-ingestor.audit-system.svc
         certificate-authority-data: ${CA_DATA}
   contexts:
     - name: default
       context:
         cluster: audit-ingestor
         user: kube-apiserver
   current-context: default
   users:
     - name: kube-apiserver
       user:
         token: "${TOKEN}"
   EOF
   chmod 600 /etc/kubernetes/audit/webhook-config.yaml
   ```
3. 为 `kube-apiserver` 启动参数增加：
   ```text
   --audit-policy-file=/etc/kubernetes/audit/audit-policy.yaml
   --audit-webhook-config-file=/etc/kubernetes/audit/webhook-config.yaml
   --audit-webhook-mode=batch
   --audit-webhook-batch-max-size=400
   --audit-webhook-batch-max-wait=2s
   ```

#### Kubespray 部署的 Kubernetes 集群接入步骤

Kubespray 通过 `kubeadm` 以静态 Pod 方式运行 `kube-apiserver`（运行在容器内，**除了加启动参数外还必须把 `/etc/kubernetes/audit` 挂载进容器**）。

##### 方式 A1：通过 Kubespray Inventory 变量持久化配置（推荐，重跑 playbook 不会被覆盖）

1. 先将 [deploy/k8s-apiserver/audit-policy.yaml](../deploy/k8s-apiserver/audit-policy.yaml) 与上一步生成的 `webhook-config.yaml` 分发到所有 `kube_control_plane` 节点的 `/etc/kubernetes/audit/` 目录（建议 `chmod 600 /etc/kubernetes/audit/webhook-config.yaml`）。
2. 编辑 `inventory/<your-cluster>/group_vars/k8s_cluster/k8s-cluster.yml`，关闭冲突的内置文件审计并添加挂载与 Webhook 参数：
   ```yaml
   # 避免与 Kubespray 内置的本地文件审计策略冲突
   kubernetes_audit: false

   # 将宿主机 /etc/kubernetes/audit 挂载至 kube-apiserver 静态 Pod
   apiserver_extra_volumes:
     - name: audit-config
       hostPath: /etc/kubernetes/audit
       mountPath: /etc/kubernetes/audit
       readOnly: true
       pathType: DirectoryOrCreate

   # kube-apiserver 审计 Webhook 启动参数
   kube_kubeadm_apiserver_extra_args:
     audit-policy-file: /etc/kubernetes/audit/audit-policy.yaml
     audit-webhook-config-file: /etc/kubernetes/audit/webhook-config.yaml
     audit-webhook-mode: batch
     audit-webhook-batch-max-size: "400"
     audit-webhook-batch-max-wait: 2s
   ```
3. 执行控制面配置渲染（Kubespray 中 `play #11 Install the control plane` 角色绑定的 tag 为 `master`；加上 `--skip-tags "kubectl"` 可跳过重新拷贝已安装的 `kubectl` 二进制；`--limit` 需同时包含全部 `etcd` 与 `master` 节点以采集 `etcd_hosts` IP）：
   ```bash
   ansible-playbook -i inventory/<your-cluster>/inventory.ini -b -u=root cluster.yml \
     --tags "master" --skip-tags "kubectl" \
     --limit "etcd,<master1>,<master2>,<master3>"
   ```
4. 在已初始化的存量集群上，Kubespray `cluster.yml` 只更新首节点的 `/etc/kubernetes/kubeadm-config.yaml` 而不会自动重建静态 Pod，需在各控制面节点**逐台**刷新 `/etc/kubernetes/manifests/kube-apiserver.yaml`（每台执行后确认 `kubectl -n kube-system get pods -l component=kube-apiserver` 恢复 `1/1 Running` 再操作下一台）：
   - **首台控制面节点**（存在 `/etc/kubernetes/kubeadm-config.yaml`）：
     ```bash
     ls -l /etc/kubernetes/audit/audit-policy.yaml /etc/kubernetes/audit/webhook-config.yaml
     kubeadm init phase control-plane apiserver --config=/etc/kubernetes/kubeadm-config.yaml
     ```
   - **其余控制面节点**（若节点本身已有含本机 IP 的 `/etc/kubernetes/kubeadm-config.yaml` 直接执行上一条；若只有 `kubeadm-controlplane.yaml`，可将首节点的 `kubeadm-config.yaml` 拷至 `/tmp/kubeadm-apiserver.yaml` 并把其中的首节点 IP 与主机名替换为当前节点后再执行 `kubeadm init phase control-plane apiserver --config=/tmp/kubeadm-apiserver.yaml`）。

##### 方式 A2：在现有 Kubespray 控制面节点直接修改静态 Pod（快速生效）

> 多 Master 节点请**逐台滚动操作**（改完一台并确认该节点 `kube-apiserver` 恢复 `1/1 Running` 后再改下一台），事后同步回 Kubespray Inventory 避免下次升级被覆盖。

1. 在控制面节点先备份 `/etc/kubernetes/manifests/kube-apiserver.yaml`（**备份文件不要留在 `/etc/kubernetes/manifests/` 目录内**，否则 `kubelet` 会尝试重复拉起）：
   ```bash
   cp /etc/kubernetes/manifests/kube-apiserver.yaml /root/kube-apiserver.yaml.bak
   ```
2. 编辑 `/etc/kubernetes/manifests/kube-apiserver.yaml`，分别补充 3 处配置：
   - 在 `spec.containers[0].command` 下追加：
     ```yaml
     - --audit-policy-file=/etc/kubernetes/audit/audit-policy.yaml
     - --audit-webhook-config-file=/etc/kubernetes/audit/webhook-config.yaml
     - --audit-webhook-mode=batch
     - --audit-webhook-batch-max-size=400
     - --audit-webhook-batch-max-wait=2s
     ```
   - 在 `spec.containers[0].volumeMounts` 下追加：
     ```yaml
     - mountPath: /etc/kubernetes/audit
       name: audit-config
       readOnly: true
     ```
   - 在 `spec.volumes` 下追加：
     ```yaml
     - hostPath:
         path: /etc/kubernetes/audit
         type: DirectoryOrCreate
       name: audit-config
     ```
3. 保存后 `kubelet` 会自动重建该节点的 `kube-apiserver` Pod，验证就绪与写入计数：
   ```bash
   kubectl -n kube-system get pods -l component=kube-apiserver
   kubectl -n audit-system logs deploy/audit-ingestor --tail=50
   ```

### 方式 B：控制面文件断点采集（托管 K8s / Kubespray 文件模式兼容）

在 Helm 中启用 `agent.enabled=true`，`audit-agent` DaemonSet 会自动断点续传采集 `/var/log/kubernetes/audit/audit.log` 并通过 `/ingest/v1/otlp` 投递至 `audit-ingestor`。

## 2. 接入 KubePort 各组件

- **13 个自治 Operator（`workspace`、`devbox`、`training`、`infersvc`、`voltrash`、`sshgw`、`fileserver`、`imgbuild`、`modelhub`、`datadock`、`observability`、`metering`、`nodehealth`）**：开箱零改造接入——CRD 写操作由 `kube-apiserver` 审计捕获，控制器异步治理事件由 `audit-ingestor` 内置 `K8sEventsBridge` 自动捕获。
- **`sshgw` 录屏联动**：在 `SSHGateway` 启用 `spec.audit.enabled=true`（`format: asciicast`）后，使用 `audit-agent --ssh-recording-dir=/var/log/sshgw/recordings --ingestor-recording-url=https://audit-ingestor.audit-system.svc:8443/ingest/v1/ssh-recordings --ingestor-ca-file=/etc/audit-tls/ca.crt` 自动归档已封口 `.cast` 录屏，租户管理员即可通过 `kubectl audit sessions -n <ns>` 与 `kubectl audit replay <session-id> -n <ns>` 回放。
- **`kp-apiserver` / `fileserver` / `gateway-authz` / `observability-gateway` / `docker-nri`**：调用纯标准库 `pkg/client.Emitter` 推送至 `POST /ingest/v1/events` 或通过 OTLP 推送至 `POST /ingest/v1/otlp`。

## 3. 租户开通与防篡改离线校验

```bash
# 为租户 Namespace 开通审计隔离查询（自动签发 Secret/audit-credentials 与 AuditTenant/default）
kubectl label namespace acme audit.scclabs.dev/enabled=true
kubectl -n acme get audittenant default

# 查询本空间审计与回放 SSH 录屏
export AUDIT_GATEWAY_URL=https://audit.example.com
export AUDIT_TOKEN=$(kubectl -n acme get secret audit-credentials -o jsonpath='{.data.token}' | base64 -d)
kubectl audit query -n acme --workload llama3-sft
kubectl audit sessions -n acme
kubectl audit replay <session-id> -n acme

# 离线校验 S3/本地归档窗口哈希链完整性
kubectl audit verify-manifest --events ./events-2026-12-21T11.jsonl --manifest ./manifest-2026-12-21T11-00-00Z-shard-0.json --key "$AUDIT_HASH_CHAIN_KEY"
```
