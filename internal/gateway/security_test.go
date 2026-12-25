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
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	auditv1alpha1 "github.com/scclabs/audit/api/v1alpha1"
	"github.com/scclabs/audit/internal/ingest"
	"github.com/scclabs/audit/internal/store"
	"github.com/scclabs/audit/pkg/event"
)

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func tenantDir(ns string, spec auditv1alpha1.AuditTenantSpec, tokens ...string) *Directory {
	dir := NewDirectory()
	entries := make([]auditv1alpha1.CredentialHashEntry, 0, len(tokens))
	for i, tok := range tokens {
		entries = append(entries, auditv1alpha1.CredentialHashEntry{KeyID: "k" + string(rune('0'+i)), Hash: hashToken(tok)})
	}
	dir.UpsertTenant(&auditv1alpha1.AuditTenant{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: ns},
		Spec:       spec,
		Status:     auditv1alpha1.AuditTenantStatus{UserCredentialHashes: entries},
	})
	return dir
}

func upsertView(dir *Directory, name string, spec auditv1alpha1.AuditViewSpec, resolved []string, tokens ...string) {
	entries := make([]auditv1alpha1.CredentialHashEntry, 0, len(tokens))
	for i, tok := range tokens {
		entries = append(entries, auditv1alpha1.CredentialHashEntry{KeyID: "k" + string(rune('0'+i)), Hash: hashToken(tok)})
	}
	dir.UpsertView(&auditv1alpha1.AuditView{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       spec,
		Status: auditv1alpha1.AuditViewStatus{
			ResolvedNamespaces:   resolved,
			UserCredentialHashes: entries,
		},
	})
}

func testServer(dir *Directory, backend store.Backend, stsPub map[string]ed25519.PublicKey, rec ingest.RecordingStore) *Server {
	auth := NewAuthenticator(AuthConfig{
		Directory:     dir,
		STSPublicKeys: stsPub,
		STSAudience:   "audit-gateway",
	})
	return NewServer(Config{
		Cluster:        "prod",
		RecordingStore: rec,
	}, auth, dir, backend)
}

func TestGatewayTraceStatsVisibilityAndSuspend(t *testing.T) {
	mem := store.NewMemoryStore(100)
	now := time.Now().UTC()
	_ = mem.WriteBatch(context.Background(), []event.Event{
		{
			EventID: "e1", CorrelationID: "corr-1", Timestamp: now,
			Source: event.Source{Component: "kube-apiserver"}, Category: "kubeport.write", Action: "devboxes.create",
			Actor: event.Actor{Subject: "alice"}, Tenant: event.Tenant{Namespace: "acme"},
			Outcome: event.Outcome{Result: event.OutcomeSuccess},
		},
		{
			EventID: "e2", CorrelationID: "corr-1", Timestamp: now,
			Source: event.Source{Component: "kube-apiserver"}, Category: "kubeport.write", Action: "devboxes.create",
			Actor: event.Actor{Subject: "bob"}, Tenant: event.Tenant{Namespace: "acme"},
			Outcome: event.Outcome{Result: event.OutcomeSuccess},
		},
		{
			EventID: "e3", CorrelationID: "corr-1", Timestamp: now,
			Source: event.Source{Component: "kube-apiserver"}, Category: "kubeport.write", Action: "devboxes.create",
			Actor: event.Actor{Subject: "charlie"}, Tenant: event.Tenant{Namespace: "beta"},
			Outcome: event.Outcome{Result: event.OutcomeSuccess},
		},
	})

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := tenantDir("acme", auditv1alpha1.AuditTenantSpec{MemberVisibility: auditv1alpha1.MemberVisibilitySelfOnly})
	srv := testServer(dir, mem, map[string]ed25519.PublicKey{"kid-1": pub}, nil)
	sts := signTestSTS(priv, "kid-1", "alice", "acme", "audit:read")

	do := func(method, path, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Trace and stats must enforce SelfOnly visibility.
	rec := do(http.MethodGet, "/v1/traces/corr-1", sts)
	if rec.Code != http.StatusOK {
		t.Fatalf("trace status = %d: %s", rec.Code, rec.Body.String())
	}
	var traceRes store.QueryResult
	if err := json.Unmarshal(rec.Body.Bytes(), &traceRes); err != nil {
		t.Fatalf("decode trace: %v", err)
	}
	if len(traceRes.Items) != 1 || traceRes.Items[0].EventID != "e1" {
		t.Fatalf("trace under SelfOnly should return only e1, got %+v", traceRes.Items)
	}

	rec = do(http.MethodGet, "/v1/namespaces/acme/stats", sts)
	if rec.Code != http.StatusOK {
		t.Fatalf("stats status = %d: %s", rec.Code, rec.Body.String())
	}
	var stats store.StatsResult
	if err := json.Unmarshal(rec.Body.Bytes(), &stats); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	if stats.Total != 1 || stats.ByActor["alice"] != 1 || stats.ByActor["bob"] != 0 {
		t.Fatalf("stats under SelfOnly should count only alice, got %+v", stats)
	}

	// Suspended tenant denies trace, stats, events, and sessions for non-cluster-admin callers.
	dir.UpsertTenant(&auditv1alpha1.AuditTenant{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "acme"},
		Spec:       auditv1alpha1.AuditTenantSpec{MemberVisibility: auditv1alpha1.MemberVisibilitySelfOnly, Suspend: true},
	})
	for _, path := range []string{
		"/v1/traces/corr-1",
		"/v1/namespaces/acme/stats",
		"/v1/namespaces/acme/events",
		"/v1/namespaces/acme/sessions",
	} {
		if rec := do(http.MethodGet, path, sts); rec.Code != http.StatusForbidden {
			t.Fatalf("suspended tenant path %s status = %d, want 403", path, rec.Code)
		}
	}

	// MemberVisibilityNone denies trace and stats.
	dir.UpsertTenant(&auditv1alpha1.AuditTenant{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "acme"},
		Spec:       auditv1alpha1.AuditTenantSpec{MemberVisibility: auditv1alpha1.MemberVisibilityNone},
	})
	for _, path := range []string{"/v1/traces/corr-1", "/v1/namespaces/acme/stats", "/v1/namespaces/acme/events"} {
		if rec := do(http.MethodGet, path, sts); rec.Code != http.StatusForbidden {
			t.Fatalf("MemberVisibilityNone path %s status = %d, want 403", path, rec.Code)
		}
	}
}

func TestGatewaySTSPlaybackOnlyScope(t *testing.T) {
	recStore, err := ingest.OpenLocalRecordingStore(t.TempDir())
	if err != nil {
		t.Fatalf("open recording store: %v", err)
	}
	defer recStore.Close()
	castData := "{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"whoami\\r\\n\"]\n"
	if _, _, _, err := recStore.Put(context.Background(), "acme", "sess-1", strings.NewReader(castData)); err != nil {
		t.Fatalf("put cast: %v", err)
	}

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := tenantDir("acme", auditv1alpha1.AuditTenantSpec{
		MemberVisibility:          auditv1alpha1.MemberVisibilitySelfOnly,
		AllowSSHRecordingPlayback: true,
	})
	mem := store.NewMemoryStore(20)
	_ = mem.WriteBatch(context.Background(), []event.Event{{
		EventID: "e1", Timestamp: time.Now().UTC(),
		Source: event.Source{Component: "kube-apiserver"}, Category: "kubeport.write", Action: "devboxes.create",
		Actor: event.Actor{Subject: "alice"}, Tenant: event.Tenant{Namespace: "acme"},
		Outcome: event.Outcome{Result: event.OutcomeSuccess},
	}})
	srv := testServer(dir, mem, map[string]ed25519.PublicKey{"kid-1": pub}, recStore)

	do := func(path, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	playbackSTS := signTestSTS(priv, "kid-1", "alice", "acme", "audit:sessions:read")
	if rec := do("/v1/namespaces/acme/sessions/sess-1/cast", playbackSTS); rec.Code != http.StatusOK {
		t.Fatalf("playback scope cast status = %d: %s", rec.Code, rec.Body.String())
	}
	for _, path := range []string{
		"/v1/namespaces/acme/events",
		"/v1/namespaces/acme/stats",
		"/v1/traces/e1",
		"/v1/namespaces/acme/sessions",
	} {
		if rec := do(path, playbackSTS); rec.Code != http.StatusForbidden {
			t.Fatalf("playback-only scope path %s status = %d, want 403", path, rec.Code)
		}
	}

	// Member scope cannot replay.
	memberSTS := signTestSTS(priv, "kid-1", "alice", "acme", "audit:read")
	if rec := do("/v1/namespaces/acme/sessions/sess-1/cast", memberSTS); rec.Code != http.StatusForbidden {
		t.Fatalf("member scope cast status = %d, want 403", rec.Code)
	}

	// Empty subject must be rejected fail-closed.
	emptySub := signTestSTS(priv, "kid-1", "", "acme", "audit:read")
	if rec := do("/v1/namespaces/acme/events", emptySub); rec.Code != http.StatusForbidden {
		t.Fatalf("empty subject status = %d, want 403", rec.Code)
	}

	// Tenant disabling playback denies playback-only scope.
	dir.UpsertTenant(&auditv1alpha1.AuditTenant{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "acme"},
		Spec:       auditv1alpha1.AuditTenantSpec{AllowSSHRecordingPlayback: false},
	})
	if rec := do("/v1/namespaces/acme/sessions/sess-1/cast", playbackSTS); rec.Code != http.StatusForbidden {
		t.Fatalf("tenant playback disabled status = %d, want 403", rec.Code)
	}
}

func TestGatewayViewPlaybackRespectsViewAllowFlag(t *testing.T) {
	recStore, err := ingest.OpenLocalRecordingStore(t.TempDir())
	if err != nil {
		t.Fatalf("open recording store: %v", err)
	}
	defer recStore.Close()
	castData := "{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"whoami\\r\\n\"]\n"
	if _, _, _, err := recStore.Put(context.Background(), "acme", "sess-2", strings.NewReader(castData)); err != nil {
		t.Fatalf("put cast: %v", err)
	}

	dir := tenantDir("acme", auditv1alpha1.AuditTenantSpec{AllowSSHRecordingPlayback: true})
	viewDenyTok := "aud_v_view_deny_playback"
	viewAllowTok := "aud_v_view_allow_playback"
	upsertView(dir, "v-deny", auditv1alpha1.AuditViewSpec{AllowSSHRecordingPlayback: false}, []string{"acme"}, viewDenyTok)
	upsertView(dir, "v-allow", auditv1alpha1.AuditViewSpec{AllowSSHRecordingPlayback: true}, []string{"acme"}, viewAllowTok)
	srv := testServer(dir, store.NewMemoryStore(20), nil, recStore)

	do := func(path, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		return rec
	}

	if rec := do("/v1/namespaces/acme/sessions/sess-2/cast", viewDenyTok); rec.Code != http.StatusForbidden {
		t.Fatalf("view allow=false cast status = %d, want 403", rec.Code)
	}
	if rec := do("/v1/namespaces/acme/sessions/sess-2/cast", viewAllowTok); rec.Code != http.StatusOK {
		t.Fatalf("view allow=true cast status = %d: %s", rec.Code, rec.Body.String())
	}

	// Tenant disabling playback must also deny view playback.
	dir.UpsertTenant(&auditv1alpha1.AuditTenant{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "acme"},
		Spec:       auditv1alpha1.AuditTenantSpec{AllowSSHRecordingPlayback: false},
	})
	if rec := do("/v1/namespaces/acme/sessions/sess-2/cast", viewAllowTok); rec.Code != http.StatusForbidden {
		t.Fatalf("view playback with tenant disabled status = %d, want 403", rec.Code)
	}

	// Suspended tenant denies view playback as well.
	dir.UpsertTenant(&auditv1alpha1.AuditTenant{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "acme"},
		Spec:       auditv1alpha1.AuditTenantSpec{AllowSSHRecordingPlayback: true, Suspend: true},
	})
	if rec := do("/v1/namespaces/acme/sessions/sess-2/cast", viewAllowTok); rec.Code != http.StatusForbidden {
		t.Fatalf("view playback with tenant suspended status = %d, want 403", rec.Code)
	}

	// Suspended view is rejected.
	dir.UpsertTenant(&auditv1alpha1.AuditTenant{
		ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "acme"},
		Spec:       auditv1alpha1.AuditTenantSpec{AllowSSHRecordingPlayback: true},
	})
	dir.UpsertView(&auditv1alpha1.AuditView{
		ObjectMeta: metav1.ObjectMeta{Name: "v-allow"},
		Spec:       auditv1alpha1.AuditViewSpec{AllowSSHRecordingPlayback: true, Suspend: true},
		Status: auditv1alpha1.AuditViewStatus{
			ResolvedNamespaces: []string{"acme"},
			UserCredentialHashes: []auditv1alpha1.CredentialHashEntry{
				{KeyID: "k0", Hash: hashToken(viewAllowTok)},
			},
		},
	})
	if rec := do("/v1/namespaces/acme/sessions/sess-2/cast", viewAllowTok); rec.Code != http.StatusForbidden {
		t.Fatalf("suspended view playback status = %d, want 403", rec.Code)
	}
}

func TestParseQueryFilterRangeAndCursor(t *testing.T) {
	maxRange := 24 * time.Hour
	now := time.Now().UTC()

	req := httptest.NewRequest(http.MethodGet, "/?from="+now.Add(-48*time.Hour).Format(time.RFC3339), nil)
	if _, err := parseQueryFilter(req, maxRange); err == nil {
		t.Fatal("expected from-only query older than maxRange to fail")
	}

	req = httptest.NewRequest(http.MethodGet, "/?to="+now.Add(-time.Hour).Format(time.RFC3339), nil)
	f, err := parseQueryFilter(req, maxRange)
	if err != nil {
		t.Fatalf("to-only query should succeed: %v", err)
	}
	if !f.From.Equal(f.To.Add(-maxRange)) {
		t.Fatalf("to-only query should infer from=to-maxRange, got from=%s to=%s", f.From, f.To)
	}

	req = httptest.NewRequest(http.MethodGet, "/?from="+now.Add(-48*time.Hour).Format(time.RFC3339)+"&to="+now.Format(time.RFC3339), nil)
	if _, err := parseQueryFilter(req, maxRange); err == nil {
		t.Fatal("expected range exceeding maxRange to fail")
	}

	req = httptest.NewRequest(http.MethodGet, "/?from="+now.Add(-time.Hour).Format(time.RFC3339)+"&to="+now.Add(-2*time.Hour).Format(time.RFC3339), nil)
	if _, err := parseQueryFilter(req, maxRange); err == nil {
		t.Fatal("expected from > to to fail")
	}

	req = httptest.NewRequest(http.MethodGet, "/?cursor=100001", nil)
	if _, err := parseQueryFilter(req, maxRange); err == nil {
		t.Fatal("expected cursor over cap to fail")
	}

	req = httptest.NewRequest(http.MethodGet, "/?cursor=100000", nil)
	if _, err := parseQueryFilter(req, maxRange); err != nil {
		t.Fatalf("cursor at cap should succeed: %v", err)
	}
}

func TestGatewayDirectoryReplaceRemovesStale(t *testing.T) {
	dir := NewDirectory()
	dir.UpsertTenant(&auditv1alpha1.AuditTenant{ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "acme"}})
	dir.UpsertView(&auditv1alpha1.AuditView{ObjectMeta: metav1.ObjectMeta{Name: "v1"}})
	if _, ok := dir.GetTenant("acme"); !ok {
		t.Fatal("expected acme tenant")
	}
	if _, ok := dir.GetView("v1"); !ok {
		t.Fatal("expected v1 view")
	}
	dir.ReplaceTenants(map[string]*TenantRecord{})
	dir.ReplaceViews(map[string]*ViewRecord{})
	if _, ok := dir.GetTenant("acme"); ok {
		t.Fatal("expected stale tenant removed after ReplaceTenants")
	}
	if _, ok := dir.GetView("v1"); ok {
		t.Fatal("expected stale view removed after ReplaceViews")
	}
}
