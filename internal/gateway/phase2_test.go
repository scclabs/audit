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
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	auditv1alpha1 "github.com/scclabs/audit/api/v1alpha1"
	"github.com/scclabs/audit/internal/ingest"
	"github.com/scclabs/audit/internal/store"
	"github.com/scclabs/audit/pkg/event"
)

func TestJWKSRefreshAndSSHCastPlaybackAuthZ(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{{
				"kty": "OKP",
				"crv": "Ed25519",
				"kid": "live-kid-1",
				"x":   base64.RawURLEncoding.EncodeToString(pub),
			}},
		})
	}))
	defer jwksSrv.Close()

	jwks := NewJWKSProvider(jwksSrv.URL, jwksSrv.Client(), nil)
	if err := jwks.Refresh(context.Background()); err != nil {
		t.Fatalf("jwks refresh: %v", err)
	}

	recStore, err := ingest.OpenLocalRecordingStore(t.TempDir())
	if err != nil {
		t.Fatalf("open recording store: %v", err)
	}
	defer recStore.Close()

	castData := "{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"whoami\\r\\n\"]\n"
	if _, _, _, err := recStore.Put(context.Background(), "acme", "sess-99", strings.NewReader(castData)); err != nil {
		t.Fatalf("put cast: %v", err)
	}

	adminTok := "aud_u_acme_admin_playback"
	sum := sha256.Sum256([]byte(adminTok))
	dir := NewDirectory()
	dir.UpsertTenant(&auditv1alpha1.AuditTenant{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "acme"},
		Spec:       auditv1alpha1.AuditTenantSpec{AllowSSHRecordingPlayback: true},
		Status: auditv1alpha1.AuditTenantStatus{
			UserCredentialHashes: []auditv1alpha1.CredentialHashEntry{
				{KeyID: "primary", Hash: "sha256:" + hex.EncodeToString(sum[:])},
			},
		},
	})

	var replayAudited bool
	auth := NewAuthenticator(AuthConfig{
		Directory:   dir,
		JWKS:        jwks,
		STSAudience: "audit-gateway",
	})
	srv := NewServer(Config{
		Cluster:        "prod",
		RecordingStore: recStore,
		SelfAuditSink: func(ev event.Event) {
			if ev.Action == "audit.session.replay" && ev.Outcome.Result == event.OutcomeSuccess {
				replayAudited = true
			}
		},
	}, auth, dir, store.NewMemoryStore(50))

	// 1. Live JWKS STS with scope audit:read (member) cannot replay SSH recordings -> 403.
	memberJWT := signTestSTS(priv, "live-kid-1", "alice", "acme", "audit:read")
	reqDeny := httptest.NewRequest(http.MethodGet, "/v1/namespaces/acme/sessions/sess-99/cast", nil)
	reqDeny.Header.Set("Authorization", "Bearer "+memberJWT)
	recDeny := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recDeny, reqDeny)
	if recDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin ssh replay, got %d", recDeny.Code)
	}

	// 2. Live JWKS STS with scope audit:sessions:read succeeds and triggers self-audit.
	adminJWT := signTestSTS(priv, "live-kid-1", "alice-admin", "acme", "audit:sessions:read")
	reqOK := httptest.NewRequest(http.MethodGet, "/v1/namespaces/acme/sessions/sess-99/cast", nil)
	reqOK.Header.Set("Authorization", "Bearer "+adminJWT)
	recOK := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK || !strings.Contains(recOK.Body.String(), "whoami") {
		t.Fatalf("expected 200 with cast content, got %d: %s", recOK.Code, recOK.Body.String())
	}
	if !replayAudited {
		t.Fatal("expected mandatory self-audit for SSH session replay")
	}
}
