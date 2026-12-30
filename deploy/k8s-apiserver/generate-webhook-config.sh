INGESTOR_IP=$(k3s kubectl -n audit-system get svc audit-ingestor -o jsonpath='{.spec.clusterIP}')
CA_DATA=$(k3s kubectl -n audit-system get secret audit-ingestor-tls -o jsonpath='{.data.ca\.crt}')
TOKEN=$(k3s kubectl -n audit-system get secret audit-ingestor-secrets -o jsonpath='{.data.token}' | base64 -d)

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
systemctl restart k3s