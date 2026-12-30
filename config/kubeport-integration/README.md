# `scclabs/kubeport` 伞状仓库集成清单（Phase 4）

本文档提供将 `scclabs/audit`（`audit.scclabs.dev/v1alpha1`）作为 **L1 多租户治理与运营底座**第 4 个子项目合入 `scclabs/kubeport` 时所需的最小声明式变更，完全遵守 `kubeport/AGENTS.md` 的零业务逻辑与零 Secret 红线。

## 1. `charts/kubeport/Chart.yaml` 新增子 Chart 依赖

```yaml
  - name: audit
    version: "0.1.1"
    repository: "oci://ghcr.io/scclabs/charts"
    condition: audit.enabled
```

并在 `charts/kubeport/values.yaml` 中加入：

```yaml
audit:
  enabled: true
  gateway:
    stsJWKSURL: ""
    victoriaLogs:
      url: ""
  ingestor:
    victoriaLogs:
      url: ""
```

## 2. `contracts/policy.go` 白名单登记

执行 `make sync-crds` 提取 `contracts/crds/audit/*.yaml` 后，在 `contracts/policy.go` 登记以下 5 个 CRD：

```go
	// audit.scclabs.dev — L1 multi-tenant security audit governance & compliance export.
	{Group: "audit.scclabs.dev", Version: "v1alpha1", Resource: "auditpolicies", Kind: "AuditPolicy", Writes: true, AdminWriteOnly: true},
	{Group: "audit.scclabs.dev", Version: "v1alpha1", Resource: "auditsinks", Kind: "AuditSink", Writes: true, AdminWriteOnly: true},
	{Group: "audit.scclabs.dev", Version: "v1alpha1", Resource: "audittenants", Kind: "AuditTenant", Namespaced: true, Writes: true, AdminWriteOnly: true},
	{Group: "audit.scclabs.dev", Version: "v1alpha1", Resource: "auditviews", Kind: "AuditView", Namespaced: true, Writes: true, AdminWriteOnly: true},
	{Group: "audit.scclabs.dev", Version: "v1alpha1", Resource: "auditexportjobs", Kind: "AuditExportJob", Namespaced: true, Writes: true, AdminWriteOnly: true},
```

同步将 `audit.scclabs.dev` 加入 `charts/kubeport/values.yaml` 的 `api.rbac.writeAPIGroups` / `readOnlyAPIGroups` 及 `tenant-rbac*.yaml`（`kubeport:namespace-member` 对 `audittenants` 只读；`kubeport:namespace-admin` 对 `audittenants`/`auditexportjobs` 可读写）。

## 3. `kp-apiserver` 无状态轻量埋点（可选）

- 在 `apiserver/guard.go` 与 `apiserver/handlers/images.go`（Harbor 删除制品 / 签发吊销 `kp-*` Robot）中使用纯标准库 [`pkg/client`](../../pkg/client/client.go) 异步非阻塞推送至 `--audit-webhook-url`（`https://audit-ingestor.audit-system.svc:8443/ingest/v1/events`，通过 `CAFile` 挂载 `Secret/audit-ingestor-tls` 的 `ca.crt`）。
- 在 `apiserver/auth/impersonate.go` 透传 `Extra: map[string][]string{"request-id": {reqID}}`，`audit-ingestor` 会自动将 `kp-apiserver` 入口审计与 `kube-apiserver` 原生审计通过 `correlationId` 串联成单条时间线。
- Web 控制台 / `kpctl` 通过 `POST /v1/sts/token` 签发 `aud: "audit-gateway"`、`scope: "audit:read"`（或 `audit:sessions:read`）的短期 Ed25519 STS JWT，直连 `AuditTenant.status.auditURL` 查询审计流与播放 `.cast` 录屏，**`kp-apiserver` 保持零数据库与零业务查询代理**。
