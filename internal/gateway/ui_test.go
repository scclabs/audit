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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/scclabs/audit/internal/store"
)

func TestEmbeddedUIServingAndSecurityHeaders(t *testing.T) {
	dir := NewDirectory()
	auth := NewAuthenticator(AuthConfig{Directory: dir})

	// Disabled by default when EnableUI is false.
	srvOff := NewServer(Config{Cluster: "prod", EnableUI: false}, auth, dir, store.NewMemoryStore(10))
	recOff := httptest.NewRecorder()
	srvOff.Handler().ServeHTTP(recOff, httptest.NewRequest(http.MethodGet, "/", nil))
	if recOff.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when EnableUI=false, got %d", recOff.Code)
	}

	// Enabled serves HTML with strict security headers.
	srvOn := NewServer(Config{Cluster: "prod", EnableUI: true}, auth, dir, store.NewMemoryStore(10))
	for _, path := range []string{"/", "/ui"} {
		rec := httptest.NewRecorder()
		srvOn.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", path, rec.Code)
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("unexpected Content-Type: %q", rec.Header().Get("Content-Type"))
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" ||
			rec.Header().Get("X-Content-Type-Options") != "nosniff" ||
			rec.Header().Get("Referrer-Policy") != "no-referrer" ||
			!strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatalf("missing required security headers: %+v", rec.Header())
		}
		if !strings.Contains(rec.Body.String(), "KubePort Audit Console") {
			t.Fatalf("expected embedded console HTML at %s", path)
		}
	}
}
