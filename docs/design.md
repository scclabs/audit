# KubePort 审计日志子项目（`scclabs/audit`）架构设计方案

> **API Group**：`audit.scclabs.dev/v1alpha1`  
> **Go Module**：`github.com/scclabs/audit`（Go 1.26）  
> **生态层级**：**L1 · 多租户治理与运营底座**（与 [`workspace`](https://github.com/scclabs/workspace)、[`observability`](https://github.com/scclabs/observability)、[`metering`](https://github.com/scclabs/metering) 并列，作为 OCI Subchart `oci://ghcr.io/scclabs/charts/audit` 纳入 `charts/kubeport` 伞状 Chart）

---

## 1. 背景、痛点与定位

### 1.1 KubePort 生态下的审计痛点

在 [`scclabs/kubeport`](https://github.com/scclabs/kubeport) 云原生 AI 算力平台中，请求路径与身份边界具有鲜明的架构特征，单纯依赖传统日志采集或单一网关日志存在明显盲区：

1. **双入口并存导致单一采集面必然漏审**：
   - **直连主路径（`api.enabled=false` 默认态）**：内部业务平台、外部租户、`kubectl`、Helm 与 GitOps 直接携带 `workspace` 原生两级 `ServiceAccount` 令牌或 OIDC 凭据请求 `kube-apiserver` 操作 37 个原生 CRD。仅在应用网关层做审计会漏掉 **90% 以上**的生产变更。
   - **可选参考网关与非 CRD 动作（`kp-apiserver`）**：当开启 `kp-apiserver` 时，若未开启 `impersonation.enabled=true`，`kube-apiserver` 只能看到网关自身 SA（`system:serviceaccount:kubeport-system:kp-apiserver`），除 `POST` 带有 `kubeport.scclabs.dev/created-by` 注解外，`PUT`/`PATCH`/`DELETE` 与 `:exec` 在 K8s 原生审计中会丢失真实操作者；即便开启 Impersonation，**Harbor 私有镜像制品删除、外部 `kp-*` Robot 令牌签发/吊销、Ed25519 数据面 STS 签发、`volumes:file-session` 唤醒以及网关层 `401`/`403`/`429` 拦截**也完全不经过 `kube-apiserver`。
2. **多数据面协议异构**：
   - 租户日常高频高危操作发生在独立数据面组件：**`sshgw`**（多租户 SSH 登录、公钥鉴权、CIDR 拦截、`failToBan` 与 `asciicast` `.cast` 会话录屏）、**`fileserver`**（HTTPS/WebDAV 数据集与模型文件上传/删除/改名）、**`gateway-authz`**（Envoy `ext_authz` 路由鉴权与 `HTTPAccessPolicy` IP 封禁）、**`observability-gateway`**（跨空间视图查询与 AST 越权阻断）以及 **`docker-nri`**（Pod 内无特权沙箱 Docker 容器操作）。
3. **身份形态碎片化与深层工作负载归属断链**：
   - 同一自然人 `alice` 在不同链路中分别表现为：`system:serviceaccount:workspace-accounts:wsa-acme-alice`、`kubeport:alice@workspace`（Impersonation）、`alice@acme`（静态 API Key）、Ed25519 STS `sub`、或 `SSHRoute` 中的 SSH 用户名 + 公钥 SHA-256 指纹。
   - K8s 原生审计记录的 `pods/exec` 仅指向底层瞬态 Pod（如 `llama3-sft-worker-0-x9z2k`），缺乏 `TrainTask -> TrainJob -> JobSet -> Job -> Pod` 的 **8 跳顶层工作负载溯源**，且控制器发出的原生 Kubernetes `Event` 默认 1 小时即从 etcd 过期消失。
4. **多租户自助合规查询与零信任安全隔离矛盾**：
   - 原始 K8s 审计日志混杂全集群所有租户事件，甚至可能在配置不当时包含 `Secret`/`TokenRequest` 敏感载荷；如何在**零 `Secret` RBAC 权限、不污染 `kp-apiserver` 无状态边界**的前提下，向租户 `workspace-admin` 安全开放本空间审计检索与 SSH 录屏回放，同时向平台 `cluster-admin` 提供防篡改（WORM + 哈希链）全局合规取证，需要专门的 L1 治理算子承接。

### 1.2 项目定位与设计红线

`scclabs/audit` 定位为 **Kubernetes 原生声明式多租户统一安全审计算子、高吞吐脱敏富化接入管道与无状态隔离查询网关**，严格遵守 KubePort 生态全部研发红线（对齐 `kubeport/AGENTS.md`）：

1. **严守 `kubeport` 零业务逻辑边界**：所有审计采集策略、脱敏富化、存储路由、留存清理与多租户隔离查询均在 `scclabs/audit` 内闭环实现；`kp-apiserver` 不新增任何审计业务数据库或重型逻辑，仅通过原生 CRD 白名单透传管理策略，并通过标准 Ed25519 STS / 原生 `workspace` SA Token 直连 `audit-gateway` 查询。
2. **控制面与数据面彻底分离**：低频 CRD 调谐与凭据签发由 `audit-manager` 负责；高频审计流写入由 `audit-ingestor` 承接；租户高频检索与录屏流回放由无状态 `audit-gateway` 承接。
3. **零集群级 `Secret` 读取权限**：与 `observability-gateway` 一致，`audit-manager` 仅在租户空间生成凭据并将单向 `sha256:` 摘要写入 `AuditTenant.status.userCredentialHashes`，`audit-gateway` 与 `audit-ingestor` 的 `ClusterRole` **零 `secrets` 权限**；Sink 外部凭据仅限读取 `audit-system` 本命名空间带显式标签 `audit.scclabs.dev/sink-secret=true` 的 Secret。
4. **核心零耦合接入**：12 个兄弟 Operator 仓库 **0 Go Module 反向依赖** `scclabs/audit`；CRD 变更经 `kube-apiserver` 审计自动捕获，算子异步治理动作经标准 Kubernetes `events.k8s.io/v1` 桥接捕获，数据面网关通过标准 HTTP JSON / CloudEvents / OTLP 或容器标准输出 JSON 接入。
5. **Fail-Closed 脱敏、隔离与防篡改**：入站敏感载荷未完成脱敏绝不落盘；租户查询未通过命名空间作用域与 AST/过滤护栏一律 `403`；归档输出支持 S3 Object Lock（WORM）与 UTC 小时窗口密码学哈希链回执（Window Manifest）。

---

## 2. 总体架构设计

### 2.1 架构拓扑图

```mermaid
flowchart TB
  subgraph Sources["全景审计数据源 · Audit Sources"]
    direction TB
    K8S["kube-apiserver<br/>K8s 原生 Audit Webhook / audit.log"]
    KP["kp-apiserver（可选网关）<br/>写透传 · :exec/:logs · STS · Harbor 代理 · 401/403/429"]
    DP["数据面接入组件<br/>sshgw (.cast 录屏 & 登录) · fileserver (WebDAV)<br/>gateway-authz · observability-gateway · infersvc"]
    OPS["L1–L4 12 个自治 Operator & L0 底座<br/>events.k8s.io/v1 治理事件 · nodehealth · docker-nri"]
  end

  subgraph Edge["可选节点采集层 · Edge"]
    AGENT["audit-agent（可选 DaemonSet / Vector Profile）<br/>控制面 audit.log 断点续传 · 容器 JSON 采集 · sshgw .cast 归档上传"]
  end

  subgraph Core["scclabs/audit 核心组件（audit-system）"]
    direction TB
    MGR["audit-manager（控制面 Operator）<br/>调谐 AuditPolicy / AuditSink / AuditTenant / AuditView / AuditExportJob<br/>签发租户 sha256 凭据 · 编译采集与脱敏规则"]
    ING["audit-ingestor（高吞吐接入富化管道）<br/>1. 源鉴权与速率保护  2. 协议归一（K8s/CloudEvents/OTLP）<br/>3. 策略降噪与采样    4. Fail-Closed 敏感字段脱敏<br/>5. Workspace 身份归一 & 8 跳根负载溯源  6. HMAC/哈希链封签<br/>+ os.Root 两阶段溢出 WAL（Spill WAL）"]
    GW["audit-gateway（无状态多租户隔离查询网关 · 零 Secret RBAC）<br/>四源鉴权（CRD Hash / Workspace SA TokenReview / Ed25519 STS / OIDC）<br/>强制 Namespace/Role 裁剪 · SSH 录屏流式回放 · 元审计留痕"]
  end

  subgraph Storage["可插拔存储与零信任外部导出 · Sinks"]
    direction TB
    HOT["热/温索引检索库（默认 VictoriaLogs，可选 ClickHouse）<br/>_stream_fields={cluster,workspace,namespace,source,category}"]
    COLD["冷归档与合规防篡改 Sink<br/>S3 Object Lock (WORM Parquet/JSONL.zst + 小时哈希链 Manifest)<br/>Kafka / OTLP / SIEM Webhook"]
  end

  subgraph Consumers["消费端 · Tenants & Admins"]
    CLI["kubectl-audit / kpctl / MCP Agent"]
    WEB["KubePort Web 控制台 / 租户合规后台"]
  end

  K8S -->|"HTTPS mTLS/Bearer Webhook"| ING
  K8S -.->|"托管 K8s 节点文件"| AGENT
  KP -->|"异步微批 Webhook + X-Request-Id"| ING
  DP -->|"异步 Webhook / stdout JSON"| AGENT
  DP -->|"直推 CloudEvents / OTLP"| ING
  OPS -->|"events.k8s.io/v1 Watch"| ING
  AGENT -->|"OTLP / JSONL + .cast 流上传"| ING

  MGR -.->|"CRD Status & 规则 ConfigMap Watch"| ING
  MGR -.->|"AuditTenant/AuditView Hash Watch"| GW

  ING -->|"微批流式写入"| HOT
  ING -->|"按 Sink 隔离并发导出"| COLD

  CLI -->|"Workspace SA / STS / aud_u_*"| GW
  WEB -->|"STS / Workspace SA"| GW
  GW -->|"强制注入租户过滤条件"| HOT
  GW -->|"流式读取 .cast 录屏 / 导出制品"| COLD
```

### 2.2 核心二进制组件职责

| 组件 | 二进制路径 | 部署形态 | 核心职责 |
| --- | --- | --- | --- |
| **`audit-manager`** | `./cmd/manager` | Deployment（Leader Election，默认 2 副本高可用） | 调谐 `AuditPolicy`、`AuditSink`、`AuditTenant`、`AuditView`、`AuditExportJob`；监听带 `audit.scclabs.dev/enabled=true`（或自动匹配 `workspace.scclabs.dev/name`）的 `Namespace` 维护单例 `AuditTenant/default` 与 `Secret/audit-credentials`；执行异步合规导出 Job 调度与索引库 TTL 生命周期编排。 |
| **`audit-ingestor`** | `./cmd/ingestor` | Deployment / StatefulSet（挂 `os.Root` 溢出 WAL PVC，可水平分片扩展） | 暴露 `/ingest/v1/{k8s-audit,events,otlp,ssh-recordings}`；内置轻量 `PartialObjectMetadata` 只读缓存完成 `workspace` 身份反解与 8 跳 `ownerReferences` 根工作负载溯源；执行两级降噪、Fail-Closed 敏感载荷脱敏、窗口哈希链签名与多 Sink 并发分流导出。 |
| **`audit-gateway`** | `./cmd/gateway` | 无状态 Deployment（2+ 副本，**零 `Secret` RBAC**） | 对租户与平台暴露结构化 REST 审计查询 API、受控 LogsQL 只读代理与 `sshgw` `asciicast` 录屏回放 API；执行四源凭据验签、四档角色字段/事件级可见性裁剪、单租户 QPS/时间跨度限流以及查询行为自身的**元审计（Self-Audit）**。 |
| **`audit-agent`** | `./cmd/agent` | 可选 DaemonSet（按需在控制面或计算节点开启） | 面向无法配置 `kube-apiserver` Webhook 的托管 K8s 集群（断点采集 `/var/log/kubernetes/audit/*.log`）、采集宿主机/容器标准输出中的结构化审计日志（含 `docker-nri`），以及监听 `sshgw` 录屏卷已封口 `.cast` 文件做流式归档上报。也可用 Chart 内置的 Vector/FluentBit 配置替代。 |
| **`kubectl-audit`** | `./cmd/kubectl-audit` | 纯客户端 CLI 插件（支持 `KP_AGENT=1`） | 提供终端与 AI Agent 友好的多维审计检索、`correlationId` 跨层全链路追踪、资源变更历史回溯、终端内 `asciicast` 录屏回放与 S3 归档哈希链完整性离线校验（`verify-manifest`）。 |

---

## 3. 全景数据源接入设计（K8s 原生 + KubePort 全栈组件）

### 3.1 Kubernetes 原生控制面审计（`kube-apiserver`）接入

#### 接入双模式

1. **Webhook 直推模式（自建集群首选）**：
   - `kube-apiserver` 配置 `--audit-webhook-config-file`（`--audit-webhook-mode=batch`、`--audit-webhook-batch-max-size=400`、`--audit-webhook-batch-max-wait=2s`）指向 `https://audit-ingestor.audit-system.svc:8443/ingest/v1/k8s-audit`（由 `cert-manager` 签发集群内 mTLS 服务端/客户端证书，或使用专用 `ServiceAccount` Token）。
   - `audit-ingestor` 在完成基本格式校验并写入内存队列（满载时秒级溢出至本地 `os.Root` WAL）后**立即返回 `200 OK`（P99 < 5ms）**，绝不因下游存储抖动阻塞 `kube-apiserver` 审计队列。
2. **文件/日志流采集模式（托管 K8s / 云厂商集群兼容）**：
   - 控制面节点部署 `audit-agent`（或云厂商日志投递组件）断点采集 `/var/log/kubernetes/audit/audit.log` 并以压缩 JSONL / OTLP 推送至 `/ingest/v1/otlp`。
   - 借助 K8s 原生 `auditID` + `stage`（`ResponseComplete` / `Panic`）做幂等去重键，防止断点重传产生重复记录。

#### K8s 审计两级智能降噪策略

原始 K8s 审计中 95% 以上为控制器 List/Watch、节点心跳与 Lease 续约。推荐提供配套最小化 K8s `audit-policy.yaml` 并在 `AuditPolicy` CRD 中执行二次精细过滤：

| 流量类别 | 采集阶段与级别 | 处置策略 |
| --- | --- | --- |
| 高频探针与系统只读噪音（`/healthz`、`/readyz`、`/livez`、`/metrics`、`discovery`） | `None` | 直接丢弃 |
| 系统控制器高频心跳（`coordination.k8s.io/leases`、`endpoints`、`endpointslices`、节点 `status` 心跳、`TokenReview`/`SubjectAccessReview` 成功读取） | `None`（仅失败 `4xx/5xx` 记 `Metadata`） | 消除 `metering` 分片租约与 kubelet 心跳风暴 |
| 敏感核心资源（`secrets`、`serviceaccounts/token`） | 强制上限 **`Metadata`** | **绝不记录 `RequestObject`/`ResponseObject`**；即便上游误传 `RequestResponse`，`audit-ingestor` 也会在内存中强制剥离载荷，仅保留“谁在何时操作了哪个 Secret 名称” |
| 全部 `*.scclabs.dev` 37+ 个 CRD 与租户核心资源（`pvc`、`configmap`、`service`、`rolebinding`、`networkpolicy`、`httproute`）写操作（`create`/`update`/`patch`/`delete`/`deletecollection`） | `RequestResponse`（提取结构化 JSON Patch 摘要后可按策略裁剪大字段 `managedFields`） | **100% 完整保留变更前后关键字段 Diff** |
| 高危交互式子资源（`pods/exec`、`pods/attach`、`pods/portforward`、`pods/ephemeralcontainers`） | `Metadata` / `Request` | **100% 保留执行参数（命令数组、容器名、来源 IP）并自动向 8 跳根工作负载归属** |
| 全部鉴权与准入拒绝（HTTP `401`、`403`、`422` 含 `workspace` Webhook / `ValidatingAdmissionPolicy` 拦截） | `Request`（脱敏后） | **100% 保留，标记 `outcome=Denied` 与安全告警标签** |

---

### 3.2 KubePort 全栈组件接入矩阵

| 层级 | 组件 | 关键可审计动作（K8s 原生审计未覆盖或需增强点） | 接入方式与零耦合机制 | 跨层关联键 |
| --- | --- | --- | --- | --- |
| **管理面** | **`kp-apiserver`** | 1. Harbor 私有镜像删除、`kp-*` 外部推送 Robot 签发与吊销<br/>2. `POST /v1/sts/token` 与 `volumes:file-session` 短期令牌签发（`jti`/`scope`/`aud`）<br/>3. `:exec`/`:logs`/`:diagnose` 请求的目标工作负载、`role`/`rank`/`replica` 参数<br/>4. 网关层拦截的 `401`/`403`/`429` 限流拒绝<br/>5. 未开 Impersonation 时的透传真实主体映射 | 1. `kp-apiserver` 增加可选 `--audit-webhook-url` 异步无阻塞环形缓冲微批推送至 `/ingest/v1/events`（兼容既有 `slog` `"apiserver: audit"` 标准输出采集）<br/>2. `k8sproxy` 转发至 `kube-apiserver` 时注入 `Audit-ID`（或 `Impersonate-Extra-Request-Id`）携带网关 `X-Request-Id` | `X-Request-Id` ↔ K8s `annotations["authorization.k8s.io/..."]` / `auditID` |
| **L1 治理** | **`workspace`** | 1. `kubectl ws access` / `platform` 编排 `workspace-accounts`/`workspace-managers` SA 创建、挂起（`suspended`）、吊销（UID 轮换）<br/>2. `Workspace` 到期自动冻结（`access-frozen`）<br/>3. Webhook 镜像规范拦截/Audit 模式告警（如 `:latest` 告警）、MIG 印章校验 | 1. SA/RoleBinding/Workspace 变更由 K8s Audit 自动捕获，`audit-ingestor` 识别 `workspace-accounts` 标签自动翻译为可读成员变更事件（如 `workspace.member.revoked`）<br/>2. Webhook `Audit` 模式注解与控制器 K8s `Events` 自动桥接 | `Workspace` 名 + `ServiceAccount.UID` |
| **L1 治理** | **`observability`** | 1. `observability-gateway` 拦截的 PromQL AST 跨租户越权尝试（`namespace!=...`）<br/>2. `MetricsView` 跨命名空间敏感聚合查询与凭据轮换（`rotateID`）<br/>3. 托管 Grafana Org 创建/数据源吊销 | `observability-gateway` 结构化审计日志（或可选异步 Webhook）+ `MetricsTenant`/`MetricsView` CRD 变更与 K8s `Events` | `MetricsTenant` / `MetricsView` + `keyID` |
| **L1 治理** | **`metering`** | `ResourceMeter` 计费策略启停（`paused`）、重叠告警（`OverlapDetected`）、`ValidatingAdmissionPolicy` 拦截租户篡改账本尝试、Namespace 删除紧急封账（`NamespaceFlushed`） | K8s Audit（含 VAP 422 拒绝）+ `metering` K8s `Events` 白名单持久化 | `ResourceMeter` + `Namespace` |
| **L2 算力** | **`devbox`**<br/>**`training`**<br/>**`infersvc`** | 1. `DevBox` 启停、闲置自动休眠、`DevBoxCommit` 在线镜像固化与推送 Digest<br/>2. `TrainTask` 提交、抢占、故障节点上报排除、失败现场保留<br/>3. `InferenceService` 扩缩、`ModelRoute` 灰度切流、`LoRABinding` 热挂载、`RolloutChannel` RL 权重同步、`TokenRateLimitPolicy` 调额 | 1. CRD 声明式 CRUD 与 `pods/exec` 由 K8s Audit 捕获并经 8 跳 `ownerReferences` 归一<br/>2. 镜像固化完成 Digest、节点排除等异步结果经 K8s `Events` 桥接 | `workloadRef`（`DevBox`/`TrainTask`/`InferenceService` UID） |
| **L3 接入** | **`sshgw`** | 1. `sshgw-proxy` SSH 公钥认证成功/失败（登录名、公钥指纹、真实客户端源 IP）<br/>2. 三层 CIDR ACL（网关 ∧ `SSHAccessPolicy` ∧ `SSHRoute`）拒绝与 `failToBan` 封禁<br/>3. `autoWake` 按需唤醒开发机、空闲断连与会话时长/流量统计<br/>4. `Secret/sshgw-identity` 三阶段密钥轮换（`prepare`/`promote`/`finalize`）<br/>5. **`asciicast` v2 (`.cast`) / `.typescript` 终端录屏索引与回放** | 1. `sshgw-proxy` 结构化 JSON 会话审计事件经 `audit-agent` 或异步 Webhook 接入，反查 `SSHRoute` 自动关联目标租户 `Namespace` 与后端 `DevBox`/`TrainTask`<br/>2. **录屏无损联动**：保持 `sshgw` 原生 `os.Root` 写本地/RWX PVC 的 fail-closed 机制不变；会话结束后由 Sidecar / `audit-agent` 计算 `.cast` SHA-256，流式归档至 S3 并向 `audit-ingestor` 注册录屏元数据索引 | `sessionId` + 公钥指纹 + `SSHRoute` |
| **L3 接入** | **`fileserver`** | 1. WebDAV 数据面文件写操作（`PUT` 上传、`DELETE` 删除、`MOVE`/`COPY` 重命名、`MKCOL` 建目录）及可选大文件下载审计<br/>2. `Basic` 模式单 IP 连续失败 `429` 封锁与 `External` STS 前向鉴权失败<br/>3. 按需后端实例拉起与空闲回收 | `fileserver` 共享路由器输出结构化文件操作审计事件（携带从 `kp-apiserver` STS JWT 解析出的真实 `sub` 与 `jti`，区分同一空间内不同成员的文件删除行为！） | STS `jti` / `sub` + `PVC` 名称 + 文件相对路径 |
| **L3 存储** | **`voltrash`** | 1. PVC 删除转入 `TrashedVolume` 回收站<br/>2. 租户自助恢复数据卷<br/>3. **保留期满物理销毁底层 PV**（不可逆高危数据生命周期存证） | K8s Audit + `voltrash` 控制器发出的销毁/恢复 K8s `Events` 永久归档 | `PVC.UID` + `PV.Name` + `TrashedVolume` |
| **L4 资产** | **`imgbuild`**<br/>**`modelhub`**<br/>**`datadock`** | 1. `ImageBuild` 构建提交、目标仓库推送结果与制品 Digest<br/>2. `ClusterModel`/`Model`、`ModelSyncJob` 外部模型同步与预热<br/>3. `ClusterDataset`/`Dataset` 公共/私有数据集向租户空间的只读 Shadow PV 投影 | K8s Audit（记录谁创建/修改了资产与同步任务）+ 控制器完成态 K8s `Events` 桥接 | 资源 GVK + OCI Digest |
| **网关鉴权** | **`gateway-authz`** | `HTTPRoute`/`GRPCRoute` 路由级 `basic`/`bearer` 鉴权失败、`HTTPAccessPolicy` CIDR 拒绝、过期白名单 fail-closed 拦截、未知 Host 拒绝 | `gateway-authz` 结构化拒绝/访问审计流接入（高频 `200` 放行可按策略聚合采样，`401`/`403` 100% 采集） | `Gateway` + `HTTPRoute` + 客户端 IP |
| **L0 底座** | **`nodehealth`**<br/>**`docker-nri`**<br/>**`loop-csi`** | 1. `nodehealth`：`NodeReport` 故障上报、GPU/RDMA 主动体检结论、计算节点自动隔离（Cordon/Taint）<br/>2. `docker-nri`：租户在 `DevBox`/Pod 内通过沙箱 Docker 代理执行的 `docker run`/`exec`/`build` 与 `--gpus` 请求及越权参数拦截<br/>3. `loop-csi`：单写者锁冲突拦截、在线扩容与快照克隆 | 1. `nodehealth` CRD + K8s `Events`（标记为平台基础设施域，仅 `cluster-admin` 可见）<br/>2. `docker-nri` DaemonSet 反向代理日志携带 Pod UID/Namespace，经节点 `audit-agent` 采集并关联至所属 `DevBox` | `Node` 名 / `Pod.UID` → `DevBox` |

---

## 4. 统一审计事件模型（Canonical Audit Event Schema）与富化脱敏引擎

### 4.1 标准化事件结构（`audit.scclabs.dev/v1` Event Envelope）

所有异构数据源进入 `audit-ingestor` 后，统一归一化为强类型不可变 JSON 事件（同时支持无损映射导出为 **CloudEvents v1.0**、**OCSF 1.3** 或 **Parquet** 列式归档）：

```json
{
  "schemaVersion": "audit.scclabs.dev/v1",
  "eventId": "019ab3e4-7c92-7d10-9a41-8b6f20c1e903",
  "correlationId": "req-8f3c2a19d04b",
  "upstreamAuditId": "6e72b9c4-31e4-4a8e-b742-19e02f3a81d1",
  "timestamp": "2026-12-21T11:35:12.418293Z",
  "cluster": "prod-gpu-bj1",

  "source": {
    "component": "kube-apiserver",
    "via": "kp-apiserver",
    "collector": "webhook",
    "node": "cp-node-01"
  },

  "category": "workload.exec",
  "action": "pods/exec.create",
  "verb": "create",
  "severity": "high",
  "outcome": {
    "result": "Success",
    "httpStatus": 101,
    "reason": "",
    "latencyMs": 14205
  },

  "actor": {
    "type": "human",
    "subject": "alice",
    "principal": "system:serviceaccount:workspace-accounts:wsa-acme-alice",
    "impersonatedBy": "system:serviceaccount:kubeport-system:kp-apiserver",
    "role": "workspace-member",
    "authChannel": "k8s-sa-token",
    "keyId": "workspace",
    "sshKeyFingerprint": "",
    "stsJti": "",
    "sourceIPs": ["203.0.113.42", "10.244.1.18"],
    "userAgent": "kpctl/0.9.0 (KP_AGENT=1)"
  },

  "tenant": {
    "workspace": "acme",
    "namespace": "acme",
    "scope": "Namespaced"
  },

  "target": {
    "apiGroup": "",
    "apiVersion": "v1",
    "resource": "pods",
    "subresource": "exec",
    "kind": "Pod",
    "namespace": "acme",
    "name": "llama3-sft-worker-0-x9z2k",
    "uid": "a11d82f0-4f9b-41d2-9c83-77a9b8012345",
    "resourceVersion": "9823411"
  },

  "workloadRef": {
    "apiGroup": "training.scclabs.dev",
    "kind": "TrainTask",
    "name": "llama3-sft",
    "uid": "c02e91b4-88e1-4c23-b12a-5541f0098712",
    "role": "worker",
    "rank": "0"
  },

  "detail": {
    "execCommand": ["nvidia-smi", "-q"],
    "container": "trainer",
    "diffSummary": null,
    "fileOp": null,
    "sshSession": null,
    "redacted": false,
    "redactionRules": []
  },

  "integrity": {
    "windowHour": "2026-12-21T11:00:00Z",
    "shard": 0,
    "seq": 48291,
    "prevHash": "sha256:9c81e4f0...",
    "eventHash": "sha256:3a7f22b9..."
  }
}
```

### 4.2 KubePort 上下文富化引擎（Identity & 8-Hop Workload Attribution）

`audit-ingestor` 复用与 `kubeport` / `metering` 相同的轻量只读 `PartialObjectMetadata` 缓存（仅缓存 `Namespace`、`Workspace`、`workspace-accounts`/`workspace-managers` 的 `ServiceAccount` 元数据，以及活跃工作负载 `ownerReferences` 图，**零 `Secret` 缓存**）：

1. **多通道身份自动归一（`IdentityResolver`）**：
   - 匹配 `system:serviceaccount:workspace-accounts:<sa>` → 读取 SA 元数据中的 `workspace.scclabs.dev/subject`、`workspace.scclabs.dev/access-role`（映射 `admin`→`workspace-admin`、`runner|edit`→`workspace-member`、`view`→`workspace-viewer`）与 `workspace.scclabs.dev/name`。
   - 匹配 `system:serviceaccount:workspace-managers:<sa>` → 归一为 `role: cluster-admin`、`subject: <sa 去除 wsm- 前缀>`。
   - 匹配 `kubeport:<user>@<keyID>`（Impersonation）或 `kp-apiserver` 关联事件 / `kubeport.scclabs.dev/created-by` → 提取真实调用方主体与角色，同时在 `actor.impersonatedBy` 忠实保留网关代理身份。
   - 匹配 `sshgw` 登录事件 → 通过 `(gateway, sshUsername)` 查 `SSHRoute` 缓存解析目标租户 `Namespace`、后端 `Service` 及关联的 `DevBox` / `TrainTask`。
   - 匹配 `fileserver` WebDAV 事件 → 从 `kp-apiserver` 签发的 Ed25519 STS JWT `sub`/`jti`/`scope` 提取真实自然人主体（解决共享 Basic Auth 账号无法区分空间内具体是谁删了文件的问题）。
2. **8 跳 `ownerReferences` 根工作负载溯源（`WorkloadResolver`）**：
   - 对底层 `Pod`、`Job`、`JobSet`、`LeaderWorkerSet`、`Deployment`、`PVC` 事件，沿同命名空间 `ownerReferences`（最多 8 跳，内置 `singleflight` 与双代 TTL 缓存）结合 `kubeport.scclabs.dev/{job,service,role,rank,replica}` 标签回溯至顶层 `DevBox`、`TrainTask`、`InferenceService`、`ImageBuild`、`ModelSyncJob` 或 `FileServer`，填充 `workloadRef`。
3. **结构化变更摘要（`DiffExtractor`）**：
   - 对 K8s CRD `create`/`update`/`patch`，自动剥离 `metadata.managedFields`、`kubectl.kubernetes.io/last-applied-configuration` 等大体积冗余噪音，生成紧凑的 RFC 6902 JSON Patch 变更字段摘要（例如 `spec.compute.guarantees[0].guaranteedGPUs: 8 -> 16`），单事件平均体积降低 75% 以上。

### 4.3 Fail-Closed 敏感数据脱敏护栏（Redaction Pipeline）

在事件离开 `audit-ingestor` 内存写入任何 WAL、索引库或外部 Sink 之前，强制串行通过不可绕过的纯函数脱敏器：

1. **资源级强制剥离**：凡 `target.resource` 属于 `secrets`、`tokenreviews`、`tokenrequests`、`subjectaccessreviews`、`selfsubjectaccessreviews`、`certificatesigningrequests`，无条件清空 `requestObject` 与 `responseObject`，仅保留对象名称、命名空间与操作元数据，并置 `detail.redacted = true`。
2. **键名与凭证正则深度擦除**：递归扫描 JSON 字段、URL Query、HTTP Header 与 `:exec` / `docker-nri` 环境变量参数，匹配 `(?i)(password|passwd|secret|token|authorization|cookie|private[_-]?key|access[_-]?key|secret[_-]?key)` 或值前缀匹配 `kp_sk_`、`obs_u_`、`obs_v_`、`aud_u_`、`aud_v_`、`eyJ`（三段式 JWT）、`-----BEGIN .* PRIVATE KEY-----`、`AKIA[0-9A-Z]{16}` 时，统一替换为 `"[REDACTED:sha256:<前8位摘要>]"`（既完全阻断凭据泄露，又支持安全人员按前 8 位哈希追踪同一泄露令牌的使用轨迹！）。
3. **异常 Fail-Closed**：若事件结构体解析异常或超出单事件最大体积阈值（默认 `256 KiB`），截断原始载荷并仅输出安全元数据信封，绝不将未脱敏原始字节流落盘。

---

## 5. 声明式 CRD 设计（`audit.scclabs.dev/v1alpha1`）

遵循 KubePort“配置与治理走 CRD、高频流水不进 etcd”的设计哲学，定义 **5 个正交 CRD**（完美对标 `observability` 的 `MetricsTenant`/`MetricsView` 与 `metering` 的 `ResourceMeter`）：

| CRD | 简称 | 作用域 | `contracts/policy.go` 归类 | 核心职责 |
| --- | --- | --- | --- | --- |
| **`AuditPolicy`** | `apol` | `Cluster` | `Writes: true, AdminWriteOnly: true`（仅 `cluster-admin`） | 声明采集源过滤规则、事件分级、自定义脱敏扩展、高频只读采样率与热/冷存储留存周期 |
| **`AuditSink`** | `asink` | `Cluster` | `Writes: true, AdminWriteOnly: true`（仅 `cluster-admin`） | 声明热索引检索库（VictoriaLogs / ClickHouse）与外部零信任导出目标（S3 WORM / Kafka / OTLP / Webhook） |
| **`AuditTenant`** | `at` | `Namespaced`（单例 `default`） | `Namespaced: true, Writes: true, AdminWriteOnly: true`（`workspace-admin` 可写，`workspace-member` 只读） | 每租户空间单例：自动签发/轮换独立审计查询凭据（`aud_u_*`）、配置空间内成员可见性策略、查询限流配额并投影查询端点 |
| **`AuditView`** | `av` | `Namespaced`（仅平台命名空间生效） | `Namespaced: true, Writes: true, AdminWriteOnly: true` | 平台受控的跨命名空间只读合规/安全审计聚合视图（支持显式 `namespaces` 或 `namespaceSelector`，如按部门/事业部授权安全审计员），签发 `aud_v_*` 凭据 |
| **`AuditExportJob`** | `aej` | `Namespaced` | `Namespaced: true, Writes: true, AdminWriteOnly: true` | 针对大时间跨度的异步合规取证导出任务（由 `workspace-admin` 或 `cluster-admin` 创建，后台流式导出为签名 Parquet/JSONL/CSV 并提供限时下载或直投指定桶） |

### 5.1 核心 CRD YAML 契约示例

#### （1）`AuditPolicy`（集群级采集与治理策略）

```yaml
apiVersion: audit.scclabs.dev/v1alpha1
kind: AuditPolicy
metadata:
  name: default
spec:
  paused: false
  sources:
    kubernetesAudit:
      enabled: true
      dropReadOnlySystemTraffic: true
      captureSubresources: ["exec", "attach", "portforward", "ephemeralcontainers", "token"]
      captureAdmissionDenials: true
    kubeportComponents:
      enabled: true
      captureK8sEventsFrom:
        - workspace
        - observability
        - metering
        - devbox
        - training
        - infersvc
        - sshgw
        - fileserver
        - voltrash
        - imgbuild
        - modelhub
        - datadock
        - nodehealth
    sshSessionRecording:
      enabled: true
      archiveSinkRef: s3-worm-archive
  redaction:
    mode: Strict # Strict (fail-closed)
    extraSensitiveKeys: ["HF_TOKEN", "WANDB_API_KEY", "OPENAI_API_KEY"]
    keepFingerprintPrefixBytes: 4
  retention:
    hotSearchDays: 30       # VictoriaLogs / ClickHouse 在线热检索保留期
    archiveDays: 365        # S3 WORM 冷归档保留期（满足等保三级 >= 180 天要求）
  sinks:
    primaryStoreRef: victorialogs-hot
    exportSinkRefs:
      - s3-worm-archive
      - secops-siem-webhook
```

#### （2）`AuditSink`（零信任存储与导出后端）

```yaml
apiVersion: audit.scclabs.dev/v1alpha1
kind: AuditSink
metadata:
  name: s3-worm-archive
spec:
  type: S3 # VictoriaLogs | ClickHouse | S3 | Kafka | OTLP | Webhook
  format: parquet # jsonl | cloudevents | ocsf | parquet
  compression: zstd
  emitWindowManifest: true # 每 UTC 整点输出带 HMAC-SHA256 哈希链的对账回执清单
  s3:
    endpoint: "https://s3.internal.example.com"
    bucket: "kubeport-audit-worm"
    prefix: "clusters/prod-gpu-bj1"
    region: "cn-north-1"
    objectLockMode: COMPLIANCE # GOVERNANCE | COMPLIANCE | None
    objectLockRetainDays: 180
    secretRef:
      # 仅允许引用 audit-system 命名空间下带 audit.scclabs.dev/sink-secret=true 标签的 Secret
      name: audit-s3-credentials
    caSecretRef:
      name: internal-root-ca
```

#### （3）`AuditTenant`（每租户空间单例，完全对齐 `MetricsTenant`）

```yaml
apiVersion: audit.scclabs.dev/v1alpha1
kind: AuditTenant
metadata:
  name: default # CEL 强制 self.metadata.name == 'default'
  namespace: acme
spec:
  suspend: false
  # 空间内细粒度可见性策略：空间管理员始终可查本空间全部审计与 SSH 录屏；
  # 普通成员（workspace-member）与只读成员（workspace-viewer）默认仅可查本人触发事件（SelfOnly）或本空间非敏感运维事件（NamespaceOperational），不可回放他人 SSH 录屏。
  memberVisibility: SelfOnly # None | SelfOnly | NamespaceOperational
  allowSSHRecordingPlayback: true # 仅对 workspace-admin / cluster-admin 开放流式回放
  rotateID: "2026-q4"
  credentialRotation:
    autoRotateInterval: "2160h" # 90 天平滑自动轮换（5m 双哈希宽限窗）
  extraCredentials:
    - name: splunk-forwarder
      expiresAt: "2027-12-31T00:00:00Z"
  limits:
    qps: 20
    burst: 40
    maxConcurrent: 4
    maxRange: "720h" # 单次查询最大跨度 30 天
status:
  phase: Ready
  auditURL: "https://audit.example.com/v1/namespaces/acme"
  credentialsSecret: "audit-credentials"
  userCredentialHashes:
    - keyID: "primary"
      hash: "sha256:4f91d8c2..."
    - keyID: "extra:splunk-forwarder"
      hash: "sha256:8e120a7b..."
```

---

## 6. 存储选型、可靠性与防篡改安全设计

### 6.1 存储分层选型（契合 `scclabs` 技术栈）

| 层级 | 默认推荐选型 | 可选替代 | 选型理由 |
| --- | --- | --- | --- |
| **写入缓冲层** | 内存有界微批队列 + **`os.Root` 沙箱化两阶段溢出 WAL** | Kafka 缓冲前置 | 复用 `scclabs/metering` 已验证的 `PeekOldest`/`Ack` 溢出 WAL 模型：常规内存直写微秒级延迟；下游索引库升级或网络抖动时自动落盘本地 PVC，零丢数且绝不反压 `kube-apiserver`。 |
| **在线热检索层** | **VictoriaLogs**（单实例或集群版） | ClickHouse | `scclabs/observability` 已采用 VictoriaMetrics / VictoriaLogs 生态。VictoriaLogs 单二进制无 JVM、内存开销极低（同等吞吐下仅为 ELK 的 1/10）、原生支持无预定义 Schema 的任意嵌套 JSON 全字段倒排索引，按 `_stream_fields={cluster,workspace,namespace,source,category}` 分流后多租户范围查询达毫秒级。超万节点集群可通过 `StorageBackend` 接口无缝切换 ClickHouse。 |
| **长期合规冷归档层** | **S3 兼容对象存储（Parquet / `jsonl.zst` + Object Lock）** | SIEM（OTLP / Kafka / Webhook） | 满足金融/政企/等保三级 180–365+ 天低成本留存，结合 S3 Object Lock `COMPLIANCE` 模式从底层存储引擎杜绝包括集群超管在内的任何人覆盖或提前删改历史日志。 |

### 6.2 密码学防篡改机制（Tamper-Evident Audit Ledger）

1. **分片单调哈希链（Hash Chaining）**：
   - `audit-ingestor` 每个分片在每个对齐的 UTC 小时窗口（`windowHour`）内维护单调递增序号 `seq` 与滚动哈希：
     $$\text{eventHash}_n = \text{HMAC-SHA256}\big(K_{\text{seal}},\ \text{windowHour} \parallel \text{shard} \parallel \text{seq}_n \parallel \text{eventHash}_{n-1} \parallel \text{CanonicalPayload}_n\big)$$
   - 窗口封口时自动向归档 Sink 输出签名的 **`WindowManifest`**（记录起止 `seq`、事件总数、各 `Namespace` 事件计数与尾哈希 `tailHash`，并将上一小时 `tailHash` 锚定为下一小时创世 `prevHash`）。
   - 审计员随时可执行 `kubectl audit verify-manifest s3://.../2026-12-21/` 离线校验是否有任何单条记录被篡改、替换或整块删除。
2. **控制面防篡改准入（`ValidatingAdmissionPolicy`）**：
   - 默认渲染 K8s 1.30+ 原生 `ValidatingAdmissionPolicy`：严禁任何非 `audit-manager` ServiceAccount 修改 `AuditTenant.status` / `AuditView.status`（防止伪造 `userCredentialHashes`），严禁租户删除或绕过 `AuditTenant/default`。
3. **Fail-Closed 录屏与自监控告警**：
   - 提供完整 Prometheus 自监控指标（`audit_ingestor_events_received_total`、`audit_ingestor_redactions_total`、`audit_ingestor_wal_spill_bytes`、`audit_ingestor_sink_errors_total`、`audit_gateway_queries_total`、`audit_gateway_denials_total`）与预置 `PrometheusRule`（WAL 积压、Sink 导出滞后、哈希链校验异常、高频 `401/403` 爆破告警）。

### 6.3 `audit-gateway` 多租户零信任隔离矩阵

`audit-gateway` 与 `observability-gateway` 保持完全一致的无状态四源鉴权链（`aud_u_*/aud_v_*` 常量时间 SHA-256 比对、`workspace` 两级 SA `TokenReview` + 实时 SA UID/冻结校验、`kp-apiserver` Ed25519 STS JWKS JWT、可选 OIDC JWT），并按四档角色严格裁剪可见范围：

| 访问主体角色 | 集群级与基础设施事件（`Workspace`/`NodeReport`/`AuditPolicy`） | 本空间 `Secret` 元数据事件 & 成员权限变更 | 本空间全部工作负载变更、`:exec`、文件与 SSH 登录事件 | 本空间 `sshgw` `.cast` 终端录屏回放 | 本人触发的操作审计 |
| --- | --- | --- | --- | --- | --- |
| **`cluster-admin`** | 可读 | 可读（无明文载荷） | 跨空间全量可读 | 可回放（强记元审计） | 可读 |
| **`workspace-admin`** | `403` 不可见 | 本空间可读（无明文载荷） | 本空间全量可读 | 本空间可回放（需 `allowSSHRecordingPlayback=true` 且强记元审计） | 可读 |
| **`workspace-member`** | `403` 不可见 | `403` 不可见 | 按 `AuditTenant.spec.memberVisibility` 控制（默认仅本人 `SelfOnly`） | `403` 禁止回放 | 可读 |
| **`workspace-viewer`** | `403` 不可见 | `403` 不可见 | 按 `AuditTenant.spec.memberVisibility` 控制（默认仅本人 `SelfOnly`） | `403` 禁止回放 | 可读 |
| **`AuditView`（`aud_v_*`）** | `403` 不可见 | `status.resolvedNamespaces` 范围内只读 | `status.resolvedNamespaces` 范围内只读 | 默认关闭（可按视图显式授权） | — |

> **元审计（Self-Audit）铁律**：任何主体调用 `audit-gateway` 执行检索、创建 `AuditExportJob` 或回放 `sshgw` `.cast` 会话录屏，网关自身都会异步生成一条不可过滤的 `category: "audit.access"` 元审计记录（记录查阅人、查询条件、访问的 `sessionId` 与来源 IP），防止审计权限被滥用。

### 6.4 `audit-gateway` 核心 REST 接口

| 方法与路径 | 鉴权与作用域 | 说明 |
| --- | --- | --- |
| `GET /healthz` / `GET /readyz` / `GET /metrics` | 公开 / 监控 | 存活探针、Informer 同步就绪探针与无锁 Prometheus 指标 |
| `GET /v1/events` | 仅 `cluster-admin` | 跨命名空间与集群级全局审计事件流分页查询（支持 `?namespace=`、`?workspace=`、`?actor=`、`?category=`、`?kind=`、`?workload=`、`?outcome=`、`?correlationId=`、`?q=`、`?from=`、`?to=`、`?limit=`、`?cursor=`） |
| `GET /v1/events/{eventId}` | `cluster-admin` 或所属空间授权主体 | 查看单条审计事件完整详情（含结构化 `diffSummary` 与关联事件线索） |
| `GET /v1/traces/{correlationId}` | `cluster-admin` 或所属空间授权主体 | 跨组件关联时间线（例如将同一次请求的 `kp-apiserver` 入口鉴权 → `kube-apiserver` CRD 写入 → Operator K8s Event 串联成完整因果链） |
| `GET /v1/namespaces/{ns}/events` | 命名空间四档角色 / `aud_u_*` | 租户本空间隔离审计查询（网关在服务端强制重写注入 `namespace == {ns}` 及角色可见性谓词，拒绝一切跨空间参数） |
| `GET /v1/namespaces/{ns}/stats` | 命名空间只读+ | 本空间审计统计直方图（按时间桶、事件类别、操作者、成功/拒绝分布聚合，供控制台图表直接渲染） |
| `GET /v1/namespaces/{ns}/sessions` | `workspace-admin` / `cluster-admin` | 列出本空间关联的 `sshgw` 终端会话及录屏索引元数据 |
| `GET /v1/namespaces/{ns}/sessions/{sessionId}/cast` | `workspace-admin` / `cluster-admin`（或短期 `audit:sessions:read` STS） | 流式返回 `asciicast` v2 `.cast` 录屏流（支持前端 `asciinema-player` 与 `kubectl audit replay` 直接播放，每次访问强制写元审计） |
| `GET /v1/views/{view}/events` | `aud_v_*` / `cluster-admin` | 平台受控跨命名空间聚合合规视图查询（服务端强制约束 `namespace IN status.resolvedNamespaces`） |

---

## 7. 与 `scclabs/kubeport` 伞状仓库的无缝集成清单

在不违反 `kubeport/AGENTS.md` 任何一条红线的前提下，`scclabs/kubeport` 侧仅需做声明式契约登记与轻量埋点：

1. **伞状 Helm Chart（`charts/kubeport/Chart.yaml` & `values.yaml`）**：
   - 新增 L1 默认启用依赖 `audit`（`repository: "oci://ghcr.io/scclabs/charts"`, `condition: audit.enabled`），支持 `--set audit.enabled=false` 按需独立裁减。
   - 在 `values.yaml` 中暴露 `audit.gateway.upstreamURL`（指向内置或外部共享 VictoriaLogs/ClickHouse）与 `audit.sinks.*`。
2. **CRD 契约锁与白名单策略（`contracts/policy.go` & `tenant-rbac*.yaml`）**：
   - 执行 `make sync-crds` 提取 `contracts/crds/audit/*.yaml`。
   - 在 `contracts/policy.go` 登记 `auditpolicies`、`auditsinks`（Cluster `AdminWriteOnly`）以及 `audittenants`、`auditviews`、`auditexportjobs`（Namespaced `AdminWriteOnly`），同步更新 `tenant-rbac.yaml`（只读 `audittenants`）与 `tenant-rbac-admin.yaml`（可读写 `audittenants`、`auditexportjobs`），通过 `test/boundary` 一致性门禁。
3. **`kp-apiserver` 轻量零状态联动**：
   - `/v1/capabilities` 自动探测 `audit.scclabs.dev` 并上报 `modules.audit = true`。
   - `apiserver/guard.go` 与 `handlers/images.go`（Harbor 审计）将现有 `slog` 审计字段升级为统一结构化 `audit.scclabs.dev/v1` 事件信封，可选配置 `--audit-webhook-url` 异步批量投递至 `audit-ingestor`。
   - `apiserver/k8sproxy` 转发请求时附带 `X-Request-Id` 关联头，实现网关审计与 `kube-apiserver` 原生审计 1:1 自动串联。
   - `POST /v1/sts/token` 原生支持签发 `aud: "audit-gateway"`、`scope: "audit:read"`（`workspace-viewer` 同样可签发只读 scope），供前端控制台直连 `AuditTenant.status.auditURL` 查询审计流与播放 `.cast` 录屏，**`kp-apiserver` 保持零数据库与零审计查询代理负载**。
4. **Web 控制台与 `kpctl` / MCP 扩展（可选）**：
   - Web 控制台新增「治理 → 操作审计（`#/audit`）」视图（时间线检索、JSON Diff 对比抽屉、内嵌 `asciinema` SSH 录屏播放器）。
   - `kpctl` 新增 `kpctl audit list/trace` 子命令及 STDIO MCP `kubeport_audit_query` 只读排障工具（支持 AI Agent 快速定位“刚才谁修改了配额导致任务 Pending”）。

---

## 8. `scclabs/audit` 仓库目录结构与分阶段落地路线图

### 8.1 仓库目录规划（对齐 `scclabs` 算子工程规范）

```text
github.com/scclabs/audit/
├── AGENTS.md                        # 研发红线（零集群 Secret 读取、Fail-Closed 脱敏、包边界门禁）
├── Makefile                         # manifests / generate / fmt / vet / test-race / fuzz / lint / helm-lint
├── Dockerfile                       # 多阶段构建 distroless nonroot (65532:65532) 镜像
├── go.mod                           # Go 1.26，pkg/ 零反向依赖 internal/
├── api/
│   └── v1alpha1/                    # AuditPolicy, AuditSink, AuditTenant, AuditView, AuditExportJob CRD 定义与 CEL 校验
├── pkg/
│   ├── event/                       # 零依赖公开契约：Canonical Audit Event v1 结构、校验与序列化（供外部可选复用）
│   ├── redact/                      # 零 IO 纯函数：Fail-Closed 敏感资源剥离与凭证指纹脱敏核（含 Fuzz 测试）
│   ├── hashchain/                   # 零 IO 纯函数：HMAC-SHA256 窗口哈希链与 WindowManifest 生成/离线校验核
│   └── client/                      # 纯标准库异步有界环形缓冲推送 SDK（零第三方依赖）
├── internal/
│   ├── controller/                  # audit-manager 控制器（Tenant 凭据签发/轮换、Policy/Sink 调谐、ExportJob）
│   ├── ingest/                      # audit-ingestor：K8s Audit / CloudEvents / OTLP 接收器与 K8s Events 桥接器
│   ├── enrich/                      # PartialObjectMetadata 缓存：Workspace 身份归一 + 8 跳 ownerReferences 溯源 + JSON Diff
│   ├── wal/                         # 基于 os.Root 沙箱的两阶段 Peek/Ack 溢出 WAL
│   ├── store/                       # StorageBackend 接口：VictoriaLogs（默认）与 ClickHouse 读写适配器
│   ├── sink/                        # 并发隔离导出管道：S3 (SigV4 + Object Lock)、Kafka、OTLP、Webhook + SSRF 拨号护栏
│   ├── gateway/                     # audit-gateway：零 Secret 四源鉴权、租户/角色裁剪、LogsQL AST 护栏、.cast 流代理、元审计
│   └── agent/                       # audit-agent：控制面 audit.log 断点续传与 sshgw .cast 文件归档监控
├── cmd/
│   ├── manager/                     # audit-manager 入口
│   ├── ingestor/                    # audit-ingestor 入口
│   ├── gateway/                     # audit-gateway 入口
│   ├── agent/                       # audit-agent 入口
│   └── kubectl-audit/               # 纯客户端运维与取证 CLI（支持 KP_AGENT=1）
├── charts/
│   └── audit/                       # 独立 OCI Helm Chart（含 CRD、VAP、RBAC、可选内置 VictoriaLogs 单节点与 PrometheusRule）
├── config/
│   ├── k8s-audit-policy/            # 推荐配套的 kube-apiserver audit-policy.yaml 最小降噪基线模板
│   └── samples/                     # CRD 最小可用样例
├── docs/
│   ├── design.md                    # 架构设计方案（本文档）
│   ├── architecture.md              # 数据流、脱敏护栏、哈希链与隔离边界详解
│   ├── crd.md                       # 5 类 CRD 字段与状态机参考
│   ├── integration.md               # kube-apiserver 与 KubePort 各组件接入配置指南
│   └── deployment.md                # Helm 参数、安全基线、Prometheus 指标与排障手册
└── test/
    ├── boundary/                    # 包导入边界、RBAC 零 Secret 权限门禁、CRD 与文档一致性校验
    ├── fuzz/                        # 脱敏引擎、K8s Audit 解析器与 LogsQL 注入防护 Fuzz 测试
    └── e2e/                         # 全链路进程级与 Kind 集群端到端测试
```

### 8.2 分阶段实施路线图

1. **Phase 1 — 核心管道、K8s 原生审计 + `kp-apiserver` 闭环（MVP）**：
   - 完成 `api/v1alpha1`（`AuditPolicy`、`AuditSink`、`AuditTenant`）、`pkg/event`、`pkg/redact`（含 Fuzz 测试）与 `internal/enrich`（`workspace` 两级 SA 身份归一 + 8 跳 `ownerReferences` 溯源 + JSON Diff）。
   - 实现 `audit-ingestor`（`/ingest/v1/k8s-audit` + `/ingest/v1/events` + K8s `Events` 白名单桥接 + `os.Root` 溢出 WAL + VictoriaLogs 存储适配）。
   - 实现 `audit-manager` 与零 `Secret` 权限的 `audit-gateway`（支持 `aud_u_*`、`workspace` SA `TokenReview` 与 `kp-apiserver` Ed25519 STS 鉴权，以及 `/v1/namespaces/{ns}/events` 与元审计）。
   - 输出 Helm Chart `charts/audit` 与配套 `kube-apiserver` `audit-policy.yaml` 基线模板。
2. **Phase 2 — KubePort 全数据面深度接入与 SSH 录屏联动**：
   - 接入 `sshgw-proxy` 登录/拦截审计及 `.cast` (`asciicast` v2) 录屏 S3 流式归档与 `audit-gateway` `/sessions/{id}/cast` 回放接口。
   - 接入 `fileserver`（WebDAV STS 主体追踪文件操作审计）、`gateway-authz`、`observability-gateway` 与 L0 `docker-nri` 容器沙箱审计。
   - 实现 `audit-agent` 节点断点采集器（覆盖托管 K8s 控制面 `audit.log` 与节点容器日志）。
3. **Phase 3 — 合规防篡改归档、跨空间视图与 CLI**：
   - 实现 S3 SigV4（支持 Object Lock WORM、Parquet / `jsonl.zst`）+ UTC 小时窗口 `HMAC-SHA256` 哈希链 `WindowManifest` 及 Kafka / OTLP / Webhook 多 Sink 并发导出。
   - 实现 `AuditView` 跨空间只读合规视图、`AuditExportJob` 异步大跨度取证导出、`ValidatingAdmissionPolicy` 防篡改护栏与 `kubectl-audit` CLI（含 `verify-manifest` 与终端 `.cast` 回放）。
4. **Phase 4 — 伞状仓库 `scclabs/kubeport` 合入与控制台体验**：
   - 发布 `oci://ghcr.io/scclabs/charts/audit`，合入 `charts/kubeport`、`contracts/policy.go` 与 `tenant-rbac*.yaml`。
   - 完成 `kp-apiserver` `X-Request-Id` 跨层关联、Web 控制台 `#/audit` 视图以及 `kpctl` / STDIO MCP 审计排障工具集成。
