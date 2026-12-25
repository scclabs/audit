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

package sink

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scclabs/audit/pkg/event"
	"github.com/scclabs/audit/pkg/hashchain"
)

func TestS3SinkSigV4AndObjectLockWORM(t *testing.T) {
	var mu sync.Mutex
	var gotAuth, gotLockMode, gotMD5, gotPath string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotLockMode = r.Header.Get("x-amz-object-lock-mode")
		gotMD5 = r.Header.Get("Content-MD5")
		gotPath = r.URL.Path
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	s3 := NewS3Sink(S3Config{
		Endpoint:             srv.URL,
		Bucket:               "audit-worm",
		Prefix:               "prod",
		Region:               "cn-north-1",
		AccessKeyID:          "AKIAIOSFODNN7EXAMPLE",
		SecretAccessKey:      "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		ObjectLockMode:       "COMPLIANCE",
		ObjectLockRetainDays: 180,
		Gzip:                 true,
		HTTPClient:           srv.Client(),
	})

	ev := event.Event{Source: event.Source{Component: "kube-apiserver"}, Category: "k8s.write", Action: "devboxes.create"}
	ev.Normalize("prod")
	if err := s3.Export(context.Background(), []event.Event{ev}); err != nil {
		t.Fatalf("s3 export: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.HasPrefix(gotAuth, "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/") {
		t.Fatalf("unexpected SigV4 Authorization: %q", gotAuth)
	}
	if gotLockMode != "COMPLIANCE" || gotMD5 == "" {
		t.Fatalf("expected COMPLIANCE object lock and Content-MD5, got lock=%q md5=%q", gotLockMode, gotMD5)
	}
	if !strings.HasPrefix(gotPath, "/audit-worm/prod/date=") || !strings.HasSuffix(gotPath, ".jsonl.gz") {
		t.Fatalf("unexpected s3 object path: %q", gotPath)
	}
}

func TestWebhookSinkHMACAndSSRFGuard(t *testing.T) {
	var gotSig, gotTS string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Audit-Signature")
		gotTS = r.Header.Get("X-Audit-Timestamp")
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	// Default SSRF guard blocks 127.0.0.1 loopback.
	blocked := NewWebhookSink(WebhookConfig{Endpoint: srv.URL, HMACSecret: "s3cr3t"})
	if err := blocked.Export(context.Background(), []event.Event{{Action: "test"}}); err == nil || !strings.Contains(err.Error(), "ssrf guard") {
		t.Fatalf("expected SSRF guard to block loopback, got: %v", err)
	}

	// With explicit test client, HMAC signature headers are emitted.
	wh := NewWebhookSink(WebhookConfig{Endpoint: srv.URL, HMACSecret: "s3cr3t", HTTPClient: srv.Client()})
	if err := wh.Export(context.Background(), []event.Event{{Action: "test"}}); err != nil {
		t.Fatalf("webhook export: %v", err)
	}
	if !strings.HasPrefix(gotSig, "sha256=") || gotTS == "" {
		t.Fatalf("expected HMAC signature & timestamp, got sig=%q ts=%q", gotSig, gotTS)
	}
}

func TestFileSinkEventsAndManifest(t *testing.T) {
	dir := t.TempDir()
	fs, err := OpenFileSink("local", dir)
	if err != nil {
		t.Fatalf("open file sink: %v", err)
	}
	defer fs.Close()

	ev := event.Event{Source: event.Source{Component: "sshgw"}, Category: "ssh.login", Action: "ssh.auth.success"}
	ev.Normalize("prod")
	if err := fs.Export(context.Background(), []event.Event{ev}); err != nil {
		t.Fatalf("export event: %v", err)
	}
	m := &hashchain.WindowManifest{
		SchemaVersion: event.SchemaVersion,
		Cluster:       "prod",
		Shard:         0,
		WindowHour:    "2026-12-21T11:00:00Z",
		EventCount:    1,
		SealedAt:      time.Now().UTC(),
	}
	if err := fs.ExportManifest(context.Background(), m); err != nil {
		t.Fatalf("export manifest: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Fatalf("expected 2 files (events + manifest), got %d in %s", len(entries), filepath.Base(dir))
	}
}

func TestS3SinkDefaultSSRFGuard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ev := event.Event{Source: event.Source{Component: "kube-apiserver"}, Category: "k8s.write", Action: "devboxes.create"}
	ev.Normalize("prod")

	blocked := NewS3Sink(S3Config{
		Endpoint:        srv.URL,
		Bucket:          "audit-worm",
		Prefix:          "prod",
		Region:          "us-east-1",
		AccessKeyID:     "key",
		SecretAccessKey: "secret",
	})
	if err := blocked.Export(context.Background(), []event.Event{ev}); err == nil || !strings.Contains(err.Error(), "ssrf guard") {
		t.Fatalf("expected default S3 SSRF guard to block loopback, got: %v", err)
	}

	allowed := NewS3Sink(S3Config{
		Endpoint:        srv.URL,
		Bucket:          "audit-worm",
		Prefix:          "prod",
		Region:          "us-east-1",
		AccessKeyID:     "key",
		SecretAccessKey: "secret",
		AllowPrivateIPs: true,
	})
	if err := allowed.Export(context.Background(), []event.Event{ev}); err != nil {
		t.Fatalf("expected AllowPrivateIPs to permit loopback endpoint, got: %v", err)
	}
}
