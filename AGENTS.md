# AGENTS.md — scclabs/audit 研发红线

完整架构、CRD 契约与接入指南见 [README.md](./README.md) 与 [docs/design.md](./docs/design.md)。本文件列出必须无条件遵守的红线，由 `test/boundary` 强制门禁校验。

## 定位

`scclabs/audit`（API Group `audit.scclabs.dev/v1alpha1`，Go 1.26）是 KubePort 生态 **L1 多租户治理与运营底座**的统一安全审计子项目：承接 Kubernetes 原生 `kube-apiserver` 审计日志与 KubePort 全栈组件审计流，完成多租户身份归一、8 跳根工作负载溯源、Fail-Closed 敏感载荷脱敏、密码学哈希链封签与零 `Secret` 隔离查询。

## 分层边界

- `pkg/`（`pkg/event`、`pkg/redact`、`pkg/hashchain`、`pkg/client`、`pkg/version`）— **纯标准库零第三方依赖**，严禁导入 `internal/`、`cmd/` 或 `k8s.io/*`。
- `api/` — `audit.scclabs.dev/v1alpha1` CRD 契约与深拷贝，严禁导入 `internal/` 或 `cmd/`。
- `internal/` — 算子、管道、存储与网关实现，严禁导入 `cmd/`。

## 不可协商的规则

1. **零集群 `Secret` 读取权限**：`audit-gateway` 与 `audit-ingestor` 的 `ClusterRole` 严禁包含 `secrets`；`audit-manager` 仅在受限命名空间生成租户凭据，并将单向 `sha256:` 摘要写入 `AuditTenant.status.userCredentialHashes`。
2. **Fail-Closed 敏感载荷脱敏**：`secrets`、`tokenreviews`、`tokenrequests`、`subjectaccessreviews`、`certificatesigningrequests` 必须强制剥离 `requestObject`/`responseObject`；任何凭据键值或令牌前缀（`kp_sk_`、`obs_u_`、`aud_u_`、JWT、PEM 私钥）落盘前必须擦除为 `[REDACTED:sha256:<8hex>]`。
3. **不阻塞 `kube-apiserver`**：`/ingest/v1/k8s-audit` 必须通过有界内存队列 + `os.Root` 沙箱溢出 WAL 异步落盘，禁止在请求热路径同步等待外部存储。
4. **租户隔离 Fail-Closed**：`audit-gateway` 任何命名空间查询必须经四源鉴权并强制在服务端注入 `namespace` 与角色可见性谓词；未认证、作用域缺失或跨空间请求一律拒绝。
5. **元审计不可绕过**：所有经 `audit-gateway` 发起的审计检索与 SSH `.cast` 录屏回放必须异步生成不可过滤的 `audit.access` 元审计记录。

## 提交前

```bash
make fmt && make verify && make test && make build
```
