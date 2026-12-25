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
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/scclabs/audit/internal/enrich"
	"github.com/scclabs/audit/internal/store"
	"github.com/scclabs/audit/internal/wal"
	"github.com/scclabs/audit/pkg/event"
	"github.com/scclabs/audit/pkg/redact"
)

type fakeOwnerLookup struct {
	objs map[string]*metav1.PartialObjectMetadata
}

func (f *fakeOwnerLookup) GetMeta(_ context.Context, gvr schema.GroupVersionResource, ns, name string) (*metav1.PartialObjectMetadata, error) {
	return f.objs[gvr.Resource+"/"+ns+"/"+name], nil
}

func TestPipelineK8sAuditEnrichRedactAndNoiseFilter(t *testing.T) {
	isCtrl := true
	lookup := &fakeOwnerLookup{
		objs: map[string]*metav1.PartialObjectMetadata{
			"pods/acme/llama3-worker-0": {
				ObjectMeta: metav1.ObjectMeta{
					Name: "llama3-worker-0", Namespace: "acme",
					Labels: map[string]string{enrich.LabelPodRole: "worker", enrich.LabelPodRank: "0"},
					OwnerReferences: []metav1.OwnerReference{{
						APIVersion: "batch/v1", Kind: "Job", Name: "llama3-job", Controller: &isCtrl,
					}},
				},
			},
			"jobs/acme/llama3-job": {
				ObjectMeta: metav1.ObjectMeta{
					Name: "llama3-job", Namespace: "acme",
					OwnerReferences: []metav1.OwnerReference{{
						APIVersion: "training.scclabs.dev/v1alpha1", Kind: "TrainTask", Name: "llama3-sft", UID: "uid-tt-1", Controller: &isCtrl,
					}},
				},
			},
			"traintasks/acme/llama3-sft": {
				TypeMeta:   metav1.TypeMeta{APIVersion: "training.scclabs.dev/v1alpha1", Kind: "TrainTask"},
				ObjectMeta: metav1.ObjectMeta{Name: "llama3-sft", Namespace: "acme", UID: "uid-tt-1"},
			},
		},
	}

	mem := store.NewMemoryStore(100)
	pipe := NewPipeline(PipelineConfig{
		Cluster:                   "prod-bj1",
		FlushInterval:             20 * time.Millisecond,
		DropReadOnlySystemTraffic: true,
		HashChainKey:              []byte("test-key"),
	}, enrich.New("", "", lookup), redact.New(redact.Config{}), mem, nil, nil)
	defer pipe.Close(context.Background())

	list := K8sAuditEventList{
		Items: []K8sAuditEvent{
			// 1. Noisy lease heartbeat -> MUST be dropped.
			{
				AuditID: "lease-1", Stage: "ResponseComplete", Verb: "update",
				User:      K8sUserInfo{Username: "system:kube-controller-manager"},
				ObjectRef: &K8sObjectRef{APIGroup: "coordination.k8s.io", Resource: "leases", Name: "metering-shard-0"},
			},
			// 2. Tenant pods/exec via workspace-accounts SA -> MUST enrich 8-hop TrainTask & scrub token.
			{
				AuditID:        "exec-1",
				Stage:          "ResponseComplete",
				Verb:           "create",
				RequestURI:     "/api/v1/namespaces/acme/pods/llama3-worker-0/exec?container=trainer&command=env&command=TOKEN=secret123&command=nvidia-smi",
				User:           K8sUserInfo{Username: "system:serviceaccount:workspace-accounts:wsa-acme-alice"},
				ObjectRef:      &K8sObjectRef{Resource: "pods", Subresource: "exec", Namespace: "acme", Name: "llama3-worker-0"},
				ResponseStatus: &K8sStatus{Code: 101},
			},
			// 3. Secret read -> MUST strip RequestObject/ResponseObject fail-closed.
			{
				AuditID:        "sec-1",
				Stage:          "ResponseComplete",
				Verb:           "create",
				User:           K8sUserInfo{Username: "system:serviceaccount:workspace-managers:wsm-bob"},
				ObjectRef:      &K8sObjectRef{Resource: "secrets", Namespace: "acme", Name: "my-secret"},
				RequestObject:  json.RawMessage(`{"data":{"key":"c2VjcmV0"}}`),
				ResponseStatus: &K8sStatus{Code: 201},
			},
		},
	}

	body, _ := json.Marshal(list)
	req := httptest.NewRequest(http.MethodPost, "/ingest/v1/k8s-audit", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	pipe.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	time.Sleep(100 * time.Millisecond)

	res, err := mem.Query(context.Background(), store.QueryFilter{ClusterAllowed: true, IncludeSecrets: true})
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(res.Items) != 2 {
		t.Fatalf("expected 2 kept events (lease dropped), got %d", len(res.Items))
	}

	var execEv, secEv *event.Event
	for i := range res.Items {
		if res.Items[i].UpstreamAuditID == "exec-1" {
			execEv = &res.Items[i]
		}
		if res.Items[i].UpstreamAuditID == "sec-1" {
			secEv = &res.Items[i]
		}
	}
	if execEv == nil || secEv == nil {
		t.Fatalf("missing expected events: %+v", res.Items)
	}
	if execEv.Actor.Subject != "alice" {
		t.Fatalf("expected normalized subject alice, got %q", execEv.Actor.Subject)
	}
	if execEv.WorkloadRef == nil || execEv.WorkloadRef.Kind != "TrainTask" || execEv.WorkloadRef.Name != "llama3-sft" {
		t.Fatalf("expected 8-hop TrainTask/llama3-sft, got %+v", execEv.WorkloadRef)
	}
	if !execEv.Detail.Redacted {
		t.Fatal("expected exec TOKEN=secret123 redacted")
	}
	if execEv.Integrity == nil || execEv.Integrity.EventHash == "" {
		t.Fatal("expected hash chain integrity stamped")
	}
	if secEv.Actor.Role != event.RoleClusterAdmin || len(secEv.Detail.RequestObject) != 0 {
		t.Fatalf("expected secret stripped and cluster-admin role, got role=%q req=%s", secEv.Actor.Role, string(secEv.Detail.RequestObject))
	}
}

type flakyStore struct {
	fail  atomic.Bool
	inner *store.MemoryStore
}

func (f *flakyStore) WriteBatch(ctx context.Context, events []event.Event) error {
	if f.fail.Load() {
		return errors.New("simulated victorialogs outage")
	}
	return f.inner.WriteBatch(ctx, events)
}

func (f *flakyStore) Query(ctx context.Context, q store.QueryFilter) (store.QueryResult, error) {
	return f.inner.Query(ctx, q)
}

func (f *flakyStore) Stats(ctx context.Context, q store.QueryFilter) (store.StatsResult, error) {
	return f.inner.Stats(ctx, q)
}

func TestPipelineWALSpillAndDrainOnOutage(t *testing.T) {
	flaky := &flakyStore{inner: store.NewMemoryStore(100)}
	flaky.fail.Store(true)

	spill, err := wal.Open(t.TempDir(), 1024*1024)
	if err != nil {
		t.Fatalf("open wal: %v", err)
	}
	defer spill.Close()

	pipe := NewPipeline(PipelineConfig{Cluster: "prod", FlushInterval: 20 * time.Millisecond}, nil, nil, flaky, spill, nil)
	ev := event.Event{Source: event.Source{Component: "sshgw"}, Category: "ssh.login", Action: "ssh.auth.success", Tenant: event.Tenant{Namespace: "acme"}}
	pipe.Enqueue(ev)

	time.Sleep(80 * time.Millisecond)
	if spill.UsedBytes() == 0 {
		t.Fatal("expected event spilled to WAL during store outage")
	}

	flaky.fail.Store(false)
	pipe.drainWALOnce()
	_ = pipe.Close(context.Background())

	res, _ := flaky.inner.Query(context.Background(), store.QueryFilter{ClusterAllowed: true})
	if len(res.Items) != 1 || res.Items[0].Action != "ssh.auth.success" {
		t.Fatalf("expected WAL drained to store, got %+v", res.Items)
	}
}

func TestK8sEventsBridgeConversion(t *testing.T) {
	bridge := NewK8sEventsBridge(nil, nil, "prod", nil, nil)
	ev, ok := bridge.ConvertEvent(&eventsv1.Event{
		ObjectMeta:          metav1.ObjectMeta{UID: "ev-1"},
		ReportingController: "voltrash-controller",
		Type:                "Warning",
		Reason:              "VolumePurged",
		Note:                "Expired PVC data-0 permanently purged",
		Regarding:           corev1.ObjectReference{Kind: "TrashedVolume", Namespace: "acme", Name: "tv-data-0"},
	})
	if !ok {
		t.Fatal("expected voltrash event to be captured")
	}
	if ev.Source.Component != "voltrash" || ev.Severity != event.SeverityHigh || ev.Tenant.Namespace != "acme" {
		t.Fatalf("unexpected converted event: %+v", ev)
	}
}

func TestPipelineBearerAuthOnIngestRoutes(t *testing.T) {
	pipe := NewPipeline(PipelineConfig{
		Cluster:           "prod",
		IngestBearerToken: "ingest-secret-token",
		FlushInterval:     20 * time.Millisecond,
	}, nil, nil, store.NewMemoryStore(10), nil, nil)
	defer pipe.Close(context.Background())

	do := func(path, auth string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader([]byte(`{}`)))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		pipe.Handler().ServeHTTP(rec, req)
		return rec
	}

	if rec := do("/ingest/v1/events", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing bearer token status = %d, want 401", rec.Code)
	}
	if rec := do("/ingest/v1/events", "Bearer wrong-token"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong bearer token status = %d, want 401", rec.Code)
	}
	if rec := do("/ingest/v1/events", "ingest-secret-token"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing Bearer prefix status = %d, want 401", rec.Code)
	}
	if rec := do("/ingest/v1/events", "Bearer ingest-secret-token"); rec.Code != http.StatusAccepted {
		t.Fatalf("valid bearer token status = %d, want 202", rec.Code)
	}
	if rec := do("/ingest/v1/k8s-audit", "Bearer ingest-secret-token"); rec.Code != http.StatusOK {
		t.Fatalf("valid bearer token k8s-audit status = %d, want 200", rec.Code)
	}

	// Health endpoints remain unauthenticated.
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	pipe.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("healthz status = %d, want 200", rec.Code)
	}
}

func TestRecordingStoreRejectsOverwrite(t *testing.T) {
	recStore, err := OpenLocalRecordingStore(t.TempDir())
	if err != nil {
		t.Fatalf("open recording store: %v", err)
	}
	defer recStore.Close()

	if _, _, _, err := recStore.Put(context.Background(), "acme", "sess-1", bytes.NewReader([]byte("first-recording"))); err != nil {
		t.Fatalf("first put: %v", err)
	}
	if _, _, _, err := recStore.Put(context.Background(), "acme", "sess-1", bytes.NewReader([]byte("second-recording"))); err == nil {
		t.Fatal("expected overwrite of existing recording to be rejected")
	}
	rc, err := recStore.Open(context.Background(), "acme", "sess-1")
	if err != nil {
		t.Fatalf("open recording: %v", err)
	}
	defer rc.Close()
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read recording: %v", err)
	}
	if string(got) != "first-recording" {
		t.Fatalf("recording content overwritten: %q", got)
	}

	// Path traversal style identifiers must be rejected.
	if _, _, _, err := recStore.Put(context.Background(), "../acme", "sess-2", bytes.NewReader([]byte("x"))); err == nil {
		t.Fatal("expected invalid namespace to be rejected")
	}
}

func TestPipelineQueueOverflowSpillsToWAL(t *testing.T) {
	spill, err := wal.Open(t.TempDir(), 1024*1024)
	if err != nil {
		t.Fatalf("open wal: %v", err)
	}
	defer spill.Close()

	// Block WriteBatch so QueueSize=1 fills up and forces Enqueue's overflow WAL path.
	blockCh := make(chan struct{})
	slowStore := &blockingStore{block: blockCh, inner: store.NewMemoryStore(100)}
	pipe := NewPipeline(PipelineConfig{
		Cluster:       "prod",
		QueueSize:     1,
		BatchSize:     1,
		FlushInterval: 10 * time.Millisecond,
	}, nil, nil, slowStore, spill, nil)

	for i := 0; i < 6; i++ {
		ev := event.Event{Source: event.Source{Component: "kube-apiserver"}, Category: "k8s.write", Action: "devboxes.create"}
		if !pipe.Enqueue(ev) {
			t.Fatalf("event %d should enqueue or spill to WAL, not drop", i)
		}
	}
	close(blockCh)
	_ = pipe.Close(context.Background())

	if pipe.walSpilled.Load() == 0 {
		t.Fatal("expected overflow events to spill to WAL via spillSem")
	}
	if pipe.dropped.Load() != 0 {
		t.Fatalf("expected 0 dropped events, got %d", pipe.dropped.Load())
	}
}

type blockingStore struct {
	block chan struct{}
	inner *store.MemoryStore
}

func (b *blockingStore) WriteBatch(ctx context.Context, events []event.Event) error {
	<-b.block
	return b.inner.WriteBatch(ctx, events)
}

func (b *blockingStore) Query(ctx context.Context, q store.QueryFilter) (store.QueryResult, error) {
	return b.inner.Query(ctx, q)
}

func (b *blockingStore) Stats(ctx context.Context, q store.QueryFilter) (store.StatsResult, error) {
	return b.inner.Stats(ctx, q)
}
