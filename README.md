# scclabs/audit

面向 [`scclabs/kubeport`](https://github.com/scclabs/kubeport) 云原生 AI 算力生态的多租户统一安全审计算子、脱敏富化接入管道与零 `Secret` 隔离查询网关（API Group：`audit.scclabs.dev/v1alpha1`）。

## 核心能力

- **全栈审计统一接入**：同时接入 Kubernetes 原生 `kube-apiserver` 审计日志（`audit.k8s.io/v1` Webhook）与 KubePort 全栈组件（`kp-apiserver`、`sshgw`、`fileserver`、`gateway-authz`、`observability-gateway`、12 个自治 Operator 的 `events.k8s.io/v1` 治理事件及 L0 节点组件）。
- **KubePort 上下文富化**：自动将 `workspace-accounts` / `workspace-managers` 两级 `ServiceAccount`、`kp-apiserver` Impersonation、Ed25519 STS 与 `SSHRoute` 归一为统一操作主体，并沿 8 跳 `ownerReferences` 自动溯源至顶层 `DevBox` / `TrainTask` / `InferenceService`。
- **Fail-Closed 敏感载荷脱敏**：强制将 `Secret`、`TokenReview`、`TokenRequest` 等降级为 `Metadata`-only，递归擦除凭据键与令牌值并保留 8 位 SHA-256 指纹供安全追踪。
- **高可靠与密码学防篡改**：内存有界微批队列 + `os.Root` 沙箱化两阶段溢出 WAL（绝不阻塞 `kube-apiserver`）；支持 VictoriaLogs 在线热检索与小时级 `HMAC-SHA256` 哈希链对账清单（`WindowManifest`）归档。
- **零 `Secret` 隔离查询网关**：支持 `aud_u_*` / `aud_v_*` 单向 SHA-256 哈希凭据、`workspace` SA `TokenReview` 与 `kp-apiserver` Ed25519 STS JWT 鉴权，按四档角色严格裁剪可见性并强制记录元审计（Self-Audit）。

## 核心组件与 CRD

| 组件 / CRD | 说明 |
| --- | --- |
| `audit-manager` | 控制面算子：监听 `audit.scclabs.dev/enabled=true` 命名空间，自动维护 `AuditTenant/default` 与租户凭据 Secret（仅将 `sha256:` 摘要写入 Status） |
| `audit-ingestor` | 高吞吐接入管道：`/ingest/v1/k8s-audit`、`/ingest/v1/events` 与 K8s `Events` 桥接器，执行降噪、脱敏、身份/负载富化、哈希链封签与 WAL/VictoriaLogs/文件/Webhook 导出 |
| `audit-gateway` | 无状态隔离查询网关（零 `Secret` RBAC）：`/v1/events`、`/v1/namespaces/{ns}/events`、`/v1/traces/{correlationId}`、`/v1/namespaces/{ns}/stats`、`/v1/namespaces/{ns}/sessions/{id}/cast`、`/v1/views/{view}/events`，并内嵌零依赖审计控制台（`/`，`--enable-ui` 控制） |
| `kubectl-audit` | 运维与取证 CLI（支持 `KP_AGENT=1`）：`query`、`trace`、`verify-manifest`、`version` |
| CRD（`audit.scclabs.dev/v1alpha1`） | `AuditPolicy`（Cluster）、`AuditSink`（Cluster）、`AuditTenant`（Namespaced 单例 `default`）、`AuditView`（Namespaced）、`AuditExportJob`（Namespaced） |

## 快速开始

```bash
# 本地构建与测试
make fmt && make verify && make test && make build

# 部署 Helm Chart（默认自带最小 RBAC 与配套 K8s audit-policy.yaml）
helm upgrade --install audit ./charts/audit \
  --namespace audit-system --create-namespace \
  --set ingestor.victoriaLogs.url=http://victoria-logs.mon.svc:9428 \
  --set gateway.victoriaLogs.url=http://victoria-logs.mon.svc:9428
```

## 文档索引

- [生产部署手册（Helmwave / K3s / Kubespray）](./deploy/README.md)
- [架构设计方案](./docs/design.md)
- [组件与 SDK 接入指南](./docs/integration.md)
- [研发红线](./AGENTS.md)
- [配套 kube-apiserver 审计策略基线](./config/k8s-audit-policy/audit-policy.yaml)
