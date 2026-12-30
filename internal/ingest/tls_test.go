// Copyright 2026 The scclabs Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ingest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/scclabs/audit/internal/enrich"
	"github.com/scclabs/audit/internal/store"
	"github.com/scclabs/audit/pkg/redact"
)

func writeTestCAAndServerCert(t *testing.T, dir, cn string, dnsSANs []string, ipSANs []net.IP) (caPEM []byte, certPath, keyPath string) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ca key: %v", err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-audit-ca"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsSANs,
		IPAddresses:           ipSANs,
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	srvCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER})
	srvKeyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	srvKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER})

	certPath = filepath.Join(dir, "tls.crt")
	keyPath = filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certPath, srvCertPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, srvKeyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return caPEM, certPath, keyPath
}

// TestKubeconfigWebhookOverTLSWithBearerToken reproduces kube-apiserver's exact
// clientcmd loader behavior: client-go strips user.token over plain http://,
// whereas https:// + tls-server-name + certificate-authority-data preserves the
// Bearer token even when connecting by IP (e.g. K3s / host-network apiserver).
func TestKubeconfigWebhookOverTLSWithBearerToken(t *testing.T) {
	dir := t.TempDir()
	caPEM, certPath, keyPath := writeTestCAAndServerCert(
		t,
		dir,
		"audit-ingestor.audit-system.svc",
		[]string{"audit-ingestor.audit-system.svc"},
		nil, // Intentionally omit 127.0.0.1 to prove tls-server-name works over ClusterIP.
	)

	tlsCfg, err := BuildServerTLSConfig(TLSConfig{
		CertFile: certPath,
		KeyFile:  keyPath,
	})
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}

	mem := store.NewMemoryStore(100)
	const wantToken = "test-k8s-audit-webhook-bearer-token"
	pipe := NewPipeline(PipelineConfig{
		Cluster:                   "prod-cluster",
		FlushInterval:             15 * time.Millisecond,
		DropReadOnlySystemTraffic: true,
		IngestBearerToken:         wantToken,
	}, enrich.New("", "", nil), redact.New(redact.Config{}), mem, nil, nil)
	defer pipe.Close(context.Background())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(ln, tlsCfg)
	srv := &http.Server{Handler: pipe.Handler()}
	defer srv.Close()
	go func() { _ = srv.Serve(tlsLn) }()

	webhookURL := fmt.Sprintf("https://%s/ingest/v1/k8s-audit", ln.Addr().String())
	kubeconfigYAML := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
  - name: audit-ingestor
    cluster:
      server: %s
      tls-server-name: audit-ingestor.audit-system.svc
      certificate-authority-data: %s
contexts:
  - name: default
    context:
      cluster: audit-ingestor
      user: kube-apiserver
current-context: default
users:
  - name: kube-apiserver
    user:
      token: %q
`, webhookURL, base64.StdEncoding.EncodeToString(caPEM), wantToken)

	restCfg, err := clientcmd.RESTConfigFromKubeConfig([]byte(kubeconfigYAML))
	if err != nil {
		t.Fatalf("RESTConfigFromKubeConfig: %v", err)
	}
	if restCfg.BearerToken != wantToken {
		t.Fatalf("expected client-go to retain BearerToken over https://, got %q", restCfg.BearerToken)
	}

	hc, err := rest.HTTPClientFor(restCfg)
	if err != nil {
		t.Fatalf("rest.HTTPClientFor: %v", err)
	}

	batch := K8sAuditEventList{
		Kind:       "EventList",
		APIVersion: "audit.k8s.io/v1",
		Items: []K8sAuditEvent{{
			AuditID:        "scale-deploy-1",
			Stage:          "ResponseComplete",
			Verb:           "patch",
			RequestURI:     "/apis/apps/v1/namespaces/audit-system/deployments/audit-manager/scale",
			User:           K8sUserInfo{Username: "kubernetes-admin", Groups: []string{"system:masters"}},
			ObjectRef:      &K8sObjectRef{APIGroup: "apps", APIVersion: "v1", Resource: "deployments", Subresource: "scale", Namespace: "audit-system", Name: "audit-manager"},
			ResponseStatus: &K8sStatus{Code: 200},
		}},
	}
	payload, _ := json.Marshal(batch)
	req, err := http.NewRequest(http.MethodPost, restCfg.Host, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("webhook POST over TLS failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from TLS ingestor, got %d", resp.StatusCode)
	}

	time.Sleep(50 * time.Millisecond)
	res, err := mem.Query(context.Background(), store.QueryFilter{ClusterAllowed: true, Namespaces: []string{"audit-system"}})
	if err != nil {
		t.Fatalf("query store: %v", err)
	}
	if len(res.Items) != 1 || res.Items[0].Target.Name != "audit-manager" {
		t.Fatalf("expected scale event in store, got %+v", res.Items)
	}
}

func TestBuildServerTLSConfigValidationAndHotReload(t *testing.T) {
	if _, err := BuildServerTLSConfig(TLSConfig{CertFile: "/tmp/only-cert.pem"}); err == nil {
		t.Fatal("expected error when --tls-cert-file is set without --tls-key-file")
	}

	cfg, err := BuildServerTLSConfig(TLSConfig{})
	if err != nil || cfg != nil {
		t.Fatalf("expected nil tls.Config when TLS disabled, got (%v, %v)", cfg, err)
	}

	selfCfg, err := BuildServerTLSConfig(TLSConfig{
		SelfSigned: true,
		SANs:       []string{"10.43.136.31", "custom.ingestor.local"},
	})
	if err != nil || selfCfg == nil || len(selfCfg.Certificates) != 1 {
		t.Fatalf("SelfSigned BuildServerTLSConfig failed: (%v, %v)", selfCfg, err)
	}
	leaf, err := x509.ParseCertificate(selfCfg.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatalf("parse self-signed leaf: %v", err)
	}
	if err := leaf.VerifyHostname("custom.ingestor.local"); err != nil {
		t.Fatalf("expected DNS SAN custom.ingestor.local: %v", err)
	}
	if err := leaf.VerifyHostname("10.43.136.31"); err != nil {
		t.Fatalf("expected IP SAN 10.43.136.31: %v", err)
	}

	dir := t.TempDir()
	_, certPath, keyPath := writeTestCAAndServerCert(t, dir, "first.local", []string{"first.local"}, nil)
	reloadCfg, err := BuildServerTLSConfig(TLSConfig{CertFile: certPath, KeyFile: keyPath})
	if err != nil {
		t.Fatalf("BuildServerTLSConfig reloadable: %v", err)
	}
	c1, err := reloadCfg.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetCertificate 1: %v", err)
	}
	leaf1, _ := x509.ParseCertificate(c1.Certificate[0])
	if leaf1.Subject.CommonName != "first.local" {
		t.Fatalf("unexpected CN 1: %s", leaf1.Subject.CommonName)
	}

	// Rotate certificate files with an updated mtime.
	_, _, _ = writeTestCAAndServerCert(t, dir, "rotated.local", []string{"rotated.local"}, nil)
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(certPath, future, future)
	_ = os.Chtimes(keyPath, future, future)

	c2, err := reloadCfg.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetCertificate 2: %v", err)
	}
	leaf2, _ := x509.ParseCertificate(c2.Certificate[0])
	if leaf2.Subject.CommonName != "rotated.local" {
		t.Fatalf("expected hot-reloaded CN rotated.local, got %s", leaf2.Subject.CommonName)
	}
}
