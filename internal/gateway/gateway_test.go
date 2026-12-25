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

package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	auditv1alpha1 "github.com/scclabs/audit/api/v1alpha1"
	"github.com/scclabs/audit/internal/store"
	"github.com/scclabs/audit/pkg/event"
)

func TestGatewayIsolationSTSSelfAuditAndVisibility(t *testing.T) {
	mem := store.NewMemoryStore(100)
	_ = mem.WriteBatch(context.Background(), []event.Event{
		{
			EventID: "e1", CorrelationID: "corr-1", Timestamp: time.Now().UTC(),
			Source: event.Source{Component: "kube-apiserver"}, Category: "kubeport.write", Action: "devboxes.create",
			Actor: event.Actor{Subject: "alice"}, Tenant: event.Tenant{Namespace: "acme"},
			Target:  event.Target{Resource: "devboxes", Namespace: "acme", Name: "ml-1"},
			Outcome: event.Outcome{Result: event.OutcomeSuccess},
		},
		{
			EventID: "e2", Timestamp: time.Now().UTC(),
			Source: event.Source{Component: "kube-apiserver"}, Category: "security.credential", Action: "secrets.get",
			Actor: event.Actor{Subject: "bob"}, Tenant: event.Tenant{Namespace: "acme"},
			Target:  event.Target{Resource: "secrets", Namespace: "acme", Name: "db-pass"},
			Outcome: event.Outcome{Result: event.OutcomeSuccess},
		},
		{
			EventID: "e3", Timestamp: time.Now().UTC(),
			Source: event.Source{Component: "kube-apiserver"}, Category: "kubeport.write", Action: "devboxes.create",
			Actor: event.Actor{Subject: "charlie"}, Tenant: event.Tenant{Namespace: "beta"},
			Target:  event.Target{Resource: "devboxes", Namespace: "beta", Name: "gpu-1"},
			Outcome: event.Outcome{Result: event.OutcomeSuccess},
		},
	})

	tenantToken := "aud_u_acme_secret_token_123456"
	sum := sha256.Sum256([]byte(tenantToken))
	dir := NewDirectory()
	dir.UpsertTenant(&auditv1alpha1.AuditTenant{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "acme"},
		Spec: auditv1alpha1.AuditTenantSpec{
			MemberVisibility: auditv1alpha1.MemberVisibilitySelfOnly,
		},
		Status: auditv1alpha1.AuditTenantStatus{
			UserCredentialHashes: []auditv1alpha1.CredentialHashEntry{
				{KeyID: "primary", Hash: "sha256:" + hex.EncodeToString(sum[:])},
			},
		},
	})

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	stsJWT := signTestSTS(priv, "kid-1", "alice", "acme", "audit:read")

	var mu sync.Mutex
	var selfAudits []event.Event
	auth := NewAuthenticator(AuthConfig{
		Directory:     dir,
		STSPublicKeys: map[string]ed25519.PublicKey{"kid-1": pub},
		STSAudience:   "audit-gateway",
	})
	srv := NewServer(Config{
		Cluster: "prod",
		SelfAuditSink: func(ev event.Event) {
			mu.Lock()
			selfAudits = append(selfAudits, ev)
			mu.Unlock()
		},
	}, auth, dir, mem)

	// 1. Tenant admin token can query acme (including secret metadata), cannot query beta.
	req := httptest.NewRequest(http.MethodGet, "/v1/namespaces/acme/events", nil)
	req.Header.Set("Authorization", "Bearer "+tenantToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for acme tenant token, got %d: %s", rec.Code, rec.Body.String())
	}
	var res store.QueryResult
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if len(res.Items) != 2 {
		t.Fatalf("expected 2 acme events for workspace-admin, got %d", len(res.Items))
	}

	reqCross := httptest.NewRequest(http.MethodGet, "/v1/namespaces/beta/events", nil)
	reqCross.Header.Set("Authorization", "Bearer "+tenantToken)
	recCross := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-namespace query, got %d", recCross.Code)
	}

	// 2. Member Ed25519 STS JWT with SelfOnly sees only alice's non-secret events (1 event, not bob's secret).
	reqSTS := httptest.NewRequest(http.MethodGet, "/v1/namespaces/acme/events", nil)
	reqSTS.Header.Set("Authorization", "Bearer "+stsJWT)
	recSTS := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recSTS, reqSTS)
	if recSTS.Code != http.StatusOK {
		t.Fatalf("expected 200 for STS JWT, got %d: %s", recSTS.Code, recSTS.Body.String())
	}
	var resSTS store.QueryResult
	_ = json.Unmarshal(recSTS.Body.Bytes(), &resSTS)
	if len(resSTS.Items) != 1 || resSTS.Items[0].EventID != "e1" {
		t.Fatalf("expected only alice's event e1 under SelfOnly, got %+v", resSTS.Items)
	}

	// 3. Verify self-audit events were recorded for every query/denial.
	mu.Lock()
	defer mu.Unlock()
	if len(selfAudits) != 3 {
		t.Fatalf("expected 3 self-audit events, got %d", len(selfAudits))
	}
}

func signTestSTS(priv ed25519.PrivateKey, kid, sub, ns, scope string) string {
	hdr, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "JWT", "kid": kid})
	clm, _ := json.Marshal(map[string]any{
		"sub":       sub,
		"aud":       "audit-gateway",
		"namespace": ns,
		"scope":     scope,
		"exp":       time.Now().Add(time.Hour).Unix(),
	})
	input := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(clm)
	sig := ed25519.Sign(priv, []byte(input))
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}
