# 接入指南（Kubernetes + KubePort 全栈组件）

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

### 方式 B：控制面文件断点采集（托管 K8s 兼容）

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
