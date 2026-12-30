# Helmwave 部署样本（`deploy/`）

本目录提供 `scclabs/audit` 的纯静态 [Helmwave](https://docs.helmwave.app/) 部署样本（对接集群现有的 VictoriaLogs 服务）。

## 目录结构

| 文件 | 说明 |
| --- | --- |
| [`helmwave.yml`](./helmwave.yml) | Helmwave 编排文件 |
| [`values/audit.yaml`](./values/audit.yaml) | `scclabs/audit` 部署配置样本（对接集群内 VictoriaLogs 写入与查询地址） |
| [`values/audit-managed-k8s.yaml`](./values/audit-managed-k8s.yaml) | 托管 K8s 叠加配置样本（启用 `audit-agent` DaemonSet 断点采集控制面审计文件） |
| [`k8s-apiserver/audit-policy.yaml`](./k8s-apiserver/audit-policy.yaml) | `kube-apiserver` 生产审计策略样本（已内置 `gpu-operator` / NFD / `hami` 高频状态与设备锁更新降噪） |
| [`k8s-apiserver/webhook-config.yaml.example`](./k8s-apiserver/webhook-config.yaml.example) | 自建集群 `kube-apiserver` 审计 Webhook 接入配置样本 |
| [`grafana/audit-dashboard.json`](./grafana/audit-dashboard.json) | Grafana 审计日志看板（基于 VictoriaLogs，支持多维度筛选与全文检索） |

---

## 1. 修改配置并部署

1. 按实际环境检查并修改 [`values/audit.yaml`](./values/audit.yaml) 中的镜像标签、`clusterName`、`externalGatewayURL` 及 `victoriaLogs.url`。
2. 在 `deploy/` 目录下执行部署：

```bash
cd deploy

# 1. 构建部署计划（生成至 .helmwave/）
helmwave build

# 2. 查看与集群线上状态的差异
helmwave diff

# 3. 执行部署
helmwave up
```

常用运维命令：

```bash
helmwave status     # 查看 Release 状态
helmwave rollback   # 回滚上一版本
helmwave down       # 卸载 Release
```

---

## 2. 接入 `kube-apiserver` 与开通租户

1. **获取 ClusterIP、CA 证书与接入 Token 并生成 `kube-apiserver` Webhook 配置**（自建集群 / K3s）：
   > Kubernetes `client-go` 仅在 `https://` 下才会发送 `Bearer Token`；使用 `ClusterIP` + `tls-server-name` 可直接兼容宿主机网络控制面，无需额外配置 `/etc/hosts` 或依赖集群内 DNS。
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
   连同 [`k8s-apiserver/audit-policy.yaml`](./k8s-apiserver/audit-policy.yaml) 一起放置在各控制面节点 `/etc/kubernetes/audit/`（样本见 [`k8s-apiserver/webhook-config.yaml.example`](./k8s-apiserver/webhook-config.yaml.example)；若 `gpu-operator` 或 `hami` 安装在自定义命名空间，可在 `audit-policy.yaml` 的 `userGroups` / `namespaces` 中补充对应名称）。
2. **为租户 Namespace 开通审计隔离查询**：
   ```bash
   kubectl label namespace <tenant-ns> audit.scclabs.dev/enabled=true
   kubectl -n <tenant-ns> get audittenant default
   ```
3. **CRD 升级说明**：Helm 仅在首次安装时应用 `charts/audit/crds/`；后续版本若更新了 CRD，请在 `helmwave up` 前先执行 `kubectl apply -f ../charts/audit/crds/`。
