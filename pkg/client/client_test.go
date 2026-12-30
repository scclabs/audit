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

package client

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scclabs/audit/pkg/event"
)

func TestEmitterHTTPSWithCAFileAndFailClosed(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer secret-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		hits.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	})
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatalf("write ca.crt: %v", err)
	}

	em := New(Config{
		Endpoint:      srv.URL + "/ingest/v1/events",
		BearerToken:   "secret-tok",
		Cluster:       "test-cluster",
		CAFile:        caFile,
		FlushInterval: 15 * time.Millisecond,
	})
	em.Emit(event.Event{
		Source:   event.Source{Component: "audit-gateway"},
		Category: "audit.access",
		Action:   "audit.events.query",
	})
	if err := em.Close(context.Background()); err != nil {
		t.Fatalf("Close: %v", err)
	}
	sent, _, failed := em.Stats()
	if sent != 1 || failed != 0 || hits.Load() != 1 {
		t.Fatalf("expected sent=1 failed=0 hits=1, got sent=%d failed=%d hits=%d", sent, failed, hits.Load())
	}

	// Missing CAFile must fail closed instead of silently trusting or skipping TLS verification.
	badEm := New(Config{
		Endpoint:      srv.URL + "/ingest/v1/events",
		BearerToken:   "secret-tok",
		CAFile:        filepath.Join(t.TempDir(), "nonexistent-ca.crt"),
		FlushInterval: 15 * time.Millisecond,
	})
	badEm.Emit(event.Event{
		Source:   event.Source{Component: "audit-gateway"},
		Category: "audit.access",
		Action:   "audit.events.query",
	})
	_ = badEm.Close(context.Background())
	badSent, _, badFailed := badEm.Stats()
	if badSent != 0 || badFailed != 1 {
		t.Fatalf("expected fail-closed sent=0 failed=1, got sent=%d failed=%d", badSent, badFailed)
	}
}
