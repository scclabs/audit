# `scclabs/audit` 生产部署手册（K3s & Kubespray）

本目录包含 `scclabs/audit` 上线所需的全部配置样本、控制面审计策略与 Grafana 看板。按下面 **4 步**即可完成生产集群接入。

## 数据流向与目录文件

```text
kube-apiserver ──(HTTPS + CA + Token)──▶ audit-ingestor (:8443) ──▶ VictoriaLogs (写入 vlinsert:9481 / 单机:9428)
KubePort 算子事件 ─(RBAC Watch)─────────┘       │ (下游不通时自动落本地 WAL，恢复后 3s 自动补写)
                                                ▼
Grafana / 租户控制台 ──▶ audit-gateway (:8080) ──▶ VictoriaLogs (查询 vlselect:9471 / 单机:9428)
```

| 文件 | 用途 |
| --- | --- |
| [`helmwave.yml`](./helmwave.yml) | Helmwave 部署编排文件 |
| [`values/audit.yaml`](./values/audit.yaml) | **核心部署配置**（集群名、VictoriaLogs 地址、TLS 证书与 VAP 开关） |
| [`values/audit-managed-k8s.yaml`](./values/audit-managed-k8s.yaml) | 托管 K8s 叠加配置（无法改 `kube-apiserver` 参数时启用 `audit-agent` 采集日志文件） |
| [`k8s-apiserver/audit-policy.yaml`](./k8s-apiserver/audit-policy.yaml) | 放到控制面节点的 `kube-apiserver` 降噪审计策略（已内置 GPU Operator / HAMi / cert-manager / kubelet 降噪） |
| [`k8s-apiserver/webhook-config.yaml.example`](./k8s-apiserver/webhook-config.yaml.example) | 放到控制面节点的审计 Webhook 配置模板 |
| [`k8s-apiserver/generate-webhook-config.sh`](./k8s-apiserver/generate-webhook-config.sh) | K3s 控制面一键生成 `webhook-config.yaml` 参考脚本 |
| [`grafana/audit-dashboard.json`](./grafana/audit-dashboard.json) | Grafana 审计日志可视化筛选看板（VictoriaLogs 数据源） |

---

## 第 1 步：修改 `values/audit.yaml` 并部署服务

上线前先对照目标集群修改 [`values/audit.yaml`](./values/audit.yaml) 中的 **4 个关键项**：

| 配置项 | 怎么填 |
| --- | --- |
| `clusterName` | 当前集群唯一标识（如 `zw1-cs1`、`bz1-cs1`），Grafana 看板靠它区分集群 |
| `vap.enabled` | K8s `>= 1.30` 填 `true`；**K8s `< 1.30`（如 1.28/1.29）必须设为 `false`**（否则报错找不到 `ValidatingAdmissionPolicy`，关闭不影响核心审计功能） |
| `ingestor.victoriaLogs.url` | 审计写入地址：集群版填 `vlinsert`（通常 `:9481`），单机版填 `:9428`（用 `kubectl get svc -A \| grep vl` 确认） |
| `gateway.victoriaLogs.url` | 审计查询地址：集群版填 `vlselect`（通常 `:9471`），单机版填 `:9428` |

<details>
<summary><b>补充 1：如果 VictoriaLogs 开启了 Basic Auth 认证怎么填？</b>（点击展开）</summary>

查看 VLC 启动参数是否包含 `-httpAuth.username` / `-httpAuth.password`：
```bash
kubectl -n <vlc-ns> get deploy,sts -o yaml | grep -i httpAuth
```
若已开启，取出 Secret 密码并做 URL 编码，按 `http://<用户名>:<编码后密码>@<svc>.<ns>.svc:<端口>` 填入 `url`：
```bash
PASS=$(kubectl -n <vlc-ns> get secret <secret-name> -o jsonpath='{.data.password}' | base64 -d)
python3 -c 'import urllib.parse, sys; print(urllib.parse.quote(sys.argv[1], safe=""))' "$PASS"
```
</details>

<details>
<summary><b>补充 2：如果 VictoriaLogs 命名空间开启了 CiliumNetworkPolicy 默认拒绝怎么放行？</b>（点击展开）</summary>

若 `kubectl -n <vlc-ns> get netpol,cnp` 存在 `default-deny` 策略，应用以下最小权限策略放行 `audit-system` 访问 `9481`（写）和 `9471`（查）（把 `namespace: mon` 改为 VLC 实际所在空间）：
```yaml
apiVersion: cilium.io/v2
kind: CiliumNetworkPolicy
metadata:
  name: mon-allow-audit
  namespace: mon
spec:
  endpointSelector: {}
  ingress:
    - fromEndpoints:
        - matchLabels:
            k8s:io.kubernetes.pod.namespace: audit-system
            app.kubernetes.io/name: audit-ingestor
      toPorts:
        - ports: [{ port: "9481", protocol: TCP }]
    - fromEndpoints:
        - matchLabels:
            k8s:io.kubernetes.pod.namespace: audit-system
            app.kubernetes.io/name: audit-gateway
      toPorts:
        - ports: [{ port: "9471", protocol: TCP }]
```
</details>

在 `deploy/` 目录执行部署：

```bash
cd deploy
helmwave build
helmwave up

# 确认 Pod 全部 1/1 Running，且已自动生成 Secret/audit-ingestor-tls（后续升级会自动复用，不会重建证书）
kubectl -n audit-system get pods,svc,secret
```

> **提示**：首次部署后可将 `svc/audit-ingestor` 的 `CLUSTER-IP` 回填到 `values/audit.yaml` 的 `ingestor.service.clusterIP` 中固定下来。

---

## 第 2 步：生成并分发控制面 2 个审计文件（通用）

无论是 K3s 还是 Kubespray，都需要在**每一台 Master（控制面）节点**的 `/etc/kubernetes/audit/` 目录下放好两个文件：

1. **`audit-policy.yaml`**：将 [`k8s-apiserver/audit-policy.yaml`](./k8s-apiserver/audit-policy.yaml) 拷贝到所有 Master 节点的 `/etc/kubernetes/audit/audit-policy.yaml`。
   *(注：如需自行增改规则，注意同一条规则内同时写 `users` 和 `userGroups` 在 K8s 中是 `AND` 关系，必须拆成两条规则。)*

2. **`webhook-config.yaml`**：在能执行 `kubectl` 的终端一键生成（**必须指向 `audit-ingestor:8443` 的 `https://` 地址**——K8s 在明文 `http://` 下会拒绝发送 Token；用 `ClusterIP` + `tls-server-name` 可直接兼容宿主机网络，无需配 DNS）：

```bash
INGESTOR_IP=$(kubectl -n audit-system get svc audit-ingestor -o jsonpath='{.spec.clusterIP}')
CA_DATA=$(kubectl -n audit-system get secret audit-ingestor-tls -o jsonpath='{.data.ca\.crt}')
TOKEN=$(kubectl -n audit-system get secret audit-ingestor-secrets -o jsonpath='{.data.token}' | base64 -d)

cat >/tmp/webhook-config.yaml <<EOF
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
```

将 `/tmp/webhook-config.yaml` 拷贝到**所有 Master 节点**的 `/etc/kubernetes/audit/webhook-config.yaml`（执行 `chmod 600`），并在每台 Master 上测试连通性（必须毫秒级返回 `200` 和 `ok`）：

```bash
curl -vk --max-time 5 "https://${INGESTOR_IP}:8443/healthz"
```

---

## 第 3 步：开启 `kube-apiserver` 审计（K3s vs Kubespray 二选一）

### 先看清两者的核心区别

| 对比项 | K3s 集群 | Kubespray (`kubeadm`) 集群 |
| --- | --- | --- |
| **`kube-apiserver` 跑在哪** | 宿主机 `k3s` systemd 进程内 | 静态 Pod **容器内**（`/etc/kubernetes/manifests/kube-apiserver.yaml`） |
| **要不要挂载目录** | **不用挂**（进程直接读宿主机 `/etc/kubernetes/audit`） | **必须挂载**（必须把 `/etc/kubernetes/audit` 挂进容器，否则找不到文件起不来） |
| **改哪个配置** | 每台 Master 的 `/etc/rancher/k3s/config.yaml` | Kubespray `inventory` 的 `k8s-cluster.yml`（或静态 Pod YAML） |
| **怎么滚动生效** | 每台 Master 依次 `systemctl restart k3s` | Ansible 生成 `kubeadm-config.yaml` 后，依次执行 `kubeadm init phase control-plane apiserver` |
| **怎么看 apiserver 报错日志** | `journalctl -u k3s` | `kubectl -n kube-system logs kube-apiserver-<节点名>`（不在 `journalctl -u kubelet` 里） |

---

### 3A. K3s 部署的集群

1. 在**每一台 K3s Master 节点**编辑 `/etc/rancher/k3s/config.yaml`（若以前配过本地 `audit-log-path` 建议注释掉）：
   ```yaml
   kube-apiserver-arg:
     - audit-policy-file=/etc/kubernetes/audit/audit-policy.yaml
     - audit-webhook-config-file=/etc/kubernetes/audit/webhook-config.yaml
     - audit-webhook-mode=batch
     - audit-webhook-batch-max-size=400
     - audit-webhook-batch-max-wait=2s
   ```
2. **逐台滚动重启 `k3s`**（多主集群先重启第 1 台，确认节点 `Ready` 且无报错后再依次重启第 2、3 台）：
   ```bash
   systemctl restart k3s
   journalctl -u k3s -n 200 --no-pager | grep -i "Error in audit plugin"
   ```

---

### 3B. Kubespray 部署的集群

先检查**线上 `kube-apiserver` 版本**是否与你本地 Kubespray 仓库版本一致，以及目标集群是否已有自定义 `apiserver_extra_*`：

```bash
kubectl -n kube-system get pods -l component=kube-apiserver -o yaml | grep -E "name: kube-apiserver-|image:|mountPath:"
grep -E "^version:" galaxy.yml 2>/dev/null
grep -rnE "kube_version|apiserver_extra|audit" inventory/<cluster>/
```

#### 情况 1：线上 K8s 版本与本地 Kubespray 一致（推荐：Ansible 持久化 + 逐台滚动生效）

1. 编辑 `inventory/<cluster>/group_vars/k8s_cluster/k8s-cluster.yml`（若原文件已有 `apiserver_extra_*` 则在其后追加；**不要**手动添加 Kubespray 内部管理的 `authn-config`）：
   ```yaml
   kubernetes_audit: false

   apiserver_extra_volumes:
     - name: audit-config
       hostPath: /etc/kubernetes/audit
       mountPath: /etc/kubernetes/audit
       readOnly: true
       pathType: DirectoryOrCreate

   kube_kubeadm_apiserver_extra_args:
     audit-policy-file: /etc/kubernetes/audit/audit-policy.yaml
     audit-webhook-config-file: /etc/kubernetes/audit/webhook-config.yaml
     audit-webhook-mode: batch
     audit-webhook-batch-max-size: "400"
     audit-webhook-batch-max-wait: 2s
   ```
   *(若 `inventory.ini` 未定义静态 `[k8s_cluster]` 组，请写入 `group_vars/all/all.yml`。)*

2. 先加 `--check --diff` 只读预览，确认无误后正式生成 `/etc/kubernetes/kubeadm-config.yaml`：
   - `--tags "master" --skip-tags "kubectl"`：只跑控制面角色并跳过拷贝 `kubectl` 二进制（防止因 `/root/.cache/kubespray` 缓存已清理报错）。
   - `--limit "etcd,<master1>,<master2>,<master3>"`：**必须包含全部 etcd 与 Master 节点**（只传单台会导致缺少其他 etcd 节点的 `main_access_ip` 报错）。
   ```bash
   # 1. 只读干跑预览（不改远端文件）
   ansible-playbook -i inventory/<cluster>/inventory.ini -b -u=root cluster.yml \
     --tags "master" --skip-tags "kubectl" \
     --limit "etcd,<master1>,<master2>,<master3>" \
     --check --diff

   # 2. 去掉 --check --diff 正式渲染 kubeadm-config.yaml
   ansible-playbook -i inventory/<cluster>/inventory.ini -b -u=root cluster.yml \
     --tags "master" --skip-tags "kubectl" \
     --limit "etcd,<master1>,<master2>,<master3>"
   ```

3. **逐台滚动重建 `kube-apiserver` 静态 Pod**（存量集群上 `cluster.yml` 不会自动重建静态 Pod；**严格等上一台恢复 `1/1 Running` 再做下一台**）：
   - **第 1 台 Master（首节点）**：
     ```bash
     kubeadm init phase control-plane apiserver --config=/etc/kubernetes/kubeadm-config.yaml
     kubectl -n kube-system get pods -l component=kube-apiserver
     kubectl -n kube-system logs kube-apiserver-<master1> --tail=20 | grep -iE "audit|webhook"
     ```
   - **第 2、3 台 Master（副节点）**：Kubespray 默认只在首节点生成 `kubeadm-config.yaml`，在首节点将**首节点 IP 与主机名替换为副节点本机 IP/主机名**后传过去，再逐台执行：
     ```bash
     # 示例：首节点为 10.243.144.2 (mn-10-243-144-2)，为 3 和 4 生成配置
     for N in 3 4; do
       sed "s/10\.243\.144\.2\b/10.243.144.${N}/g; s/mn-10-243-144-2\b/mn-10-243-144-${N}/g" \
         /etc/kubernetes/kubeadm-config.yaml | ssh root@10.243.144.${N} "cat >/tmp/kubeadm-apiserver.yaml"
     done

     # 先登录 master2 执行，等 master2 恢复 1/1 Running 后再登录 master3 执行：
     kubeadm init phase control-plane apiserver --config=/tmp/kubeadm-apiserver.yaml
     ```
   - *(注：如果之后只改了 `webhook-config.yaml` 或 `audit-policy.yaml` 的内容、没改启动参数，执行 `crictl stop $(crictl ps --name kube-apiserver -q)` 即可触发容器重启重新加载。)*

#### 情况 2：线上老集群版本低于本地 Kubespray（不跑 Ansible，直接逐台改静态 Pod）

> 当本地 Kubespray 已升级到新版本（如 2.28 / K8s 1.32）而老集群还是低版本 K8s 时，**不要跑 `cluster.yml`**（防止意外升级 apiserver），直接逐台改静态 Pod 最安全：

1. 登录第 1 台 Master，把原文件备份到 `/root/`（**千万别把备份留在 `/etc/kubernetes/manifests/` 目录内**）：
   ```bash
   cp /etc/kubernetes/manifests/kube-apiserver.yaml /root/kube-apiserver.yaml.bak
   ```
2. 编辑 `/etc/kubernetes/manifests/kube-apiserver.yaml`，新增 3 处：
   - `spec.containers[0].command` 追加 5 行 `--audit-*` 参数（同上）；
   - `spec.containers[0].volumeMounts` 追加 `{ name: audit-config, mountPath: /etc/kubernetes/audit, readOnly: true }`；
   - `spec.volumes` 追加 `{ name: audit-config, hostPath: { path: /etc/kubernetes/audit, type: DirectoryOrCreate } }`。
3. 保存后等待该节点 `kube-apiserver` 恢复 `1/1 Running`，再逐台改其余 Master。

---

## 第 4 步：验收与导入 Grafana 审计看板

1. **检查 `audit-ingestor` 写入指标与日志**：
   ```bash
   INGESTOR_IP=$(kubectl -n audit-system get svc audit-ingestor -o jsonpath='{.spec.clusterIP}')
   curl -sk "https://${INGESTOR_IP}:8443/metrics"
   kubectl -n audit-system logs deploy/audit-ingestor --tail=15
   ```
   看到 `audit_ingestor_events_written_total` 持续增长、`audit_ingestor_store_errors_total 0` 即表示全链路已打通。

2. **在 Grafana 查看与筛选审计日志**：
   - **导入看板**：在 Grafana **仪表板 → 新建 → 导入** 上传 [`grafana/audit-dashboard.json`](./grafana/audit-dashboard.json)，选择 **VictoriaLogs** 数据源，即可按集群、命名空间、组件来源、分类、操作人、8 跳工作负载与全文关键字筛选。
   - **在 Explore（探索）手写查询**：左上角数据源务必选 **`VictoriaLogs`**（不要选查指标的 `VictoriaMetrics`），用 `cluster` 或 `source_component` 过滤即可自动排除普通容器运行日志：
     ```text
     {cluster="<clusterName>"} | unpack_json from raw_event
     ```

---

## 附录：常见报错速查与日常运维

| 现象 / 报错信息 | 原因与解决办法 |
| --- | --- |
| Helm 报 `no matches for kind "ValidatingAdmissionPolicy"` | K8s `< 1.30`，在 `values/audit.yaml` 设 `vap.enabled: false` |
| apiserver 报 `the server has asked for the client to provide credentials` | `webhook-config.yaml` 写了明文 `http://`（K8s 不发 Token）或 Token 不匹配；按第 2 步生成 `https://` + `ca.crt` + `token` |
| apiserver 报 `Call Audit Events webhook (total time: 30000ms)` 或 `connection refused` | `webhook-config.yaml` 误填了 `vlinsert` 地址或旧的 `ClusterIP`，重新核对 `svc/audit-ingestor` 的 IP |
| `audit-ingestor` 报 `lookup vlc-vlinsert... no such host` | `victoriaLogs.url` 的 Service 名或命名空间不对，用 `kubectl get svc -A \| grep vl` 核对 |
| `audit-ingestor` 报 `victorialogs write failed (401)` | VictoriaLogs 开了 `-httpAuth`，按第 1 步补充 1 将 URL 编码后的账号密码写入 `url` |
| `audit-ingestor` 报 `Post ".../insert/jsonline...": context deadline exceeded` | VictoriaLogs 空间有 `CiliumNetworkPolicy` 默认拒绝，按第 1 步补充 2 放行；打通后本地 WAL 3 秒内自动补写 |
| Ansible 报 `AnsibleUndefined for ipwrap filter` | `--limit` 只传了单台 Master，需改为 `--limit "etcd,<m1>,<m2>,<m3>"` |
| Ansible 报 `/root/.cache/kubespray/kubectl-... not found` | 加上 `--skip-tags "kubectl"` |

### 租户开通与日常 Helmwave 命令

```bash
# 为业务 Namespace 开通隔离审计查询（自动生成 AuditTenant/default 与 Secret/audit-credentials）
kubectl label namespace <tenant-ns> audit.scclabs.dev/enabled=true

# CRD 升级（Helm 仅首次安装应用 crds/，后续若 CRD 有变更先 apply）
kubectl apply -f ../charts/audit/crds/

# Helmwave 日常运维
helmwave status     # 查看状态
helmwave rollback   # 回滚上一版
helmwave down       # 卸载
```
