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

package redact

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/scclabs/audit/pkg/event"
)

func TestRedactSensitiveResourceMetadataOnly(t *testing.T) {
	r := New(Config{})
	ev := &event.Event{
		Target: event.Target{Resource: "secrets", Namespace: "acme", Name: "db-creds"},
		Detail: &event.Detail{
			RequestObject:  json.RawMessage(`{"data":{"password":"c2VjcmV0"}}`),
			ResponseObject: json.RawMessage(`{"data":{"password":"c2VjcmV0"}}`),
			DiffSummary:    []event.FieldDiff{{Op: "replace", Path: "/data/password", To: "c2VjcmV0"}},
		},
	}
	if !r.Redact(ev) {
		t.Fatal("expected secret event to be redacted")
	}
	if len(ev.Detail.RequestObject) != 0 || len(ev.Detail.ResponseObject) != 0 || len(ev.Detail.DiffSummary) != 0 {
		t.Fatalf("expected secret payloads stripped, got %+v", ev.Detail)
	}
	if !ev.Detail.Redacted {
		t.Fatal("expected detail.Redacted=true")
	}
}

func TestRedactEmbeddedTokensAndExtraKeys(t *testing.T) {
	r := New(Config{ExtraSensitiveKeys: []string{"HF_TOKEN"}})
	raw := `{"apiVersion":"devbox.scclabs.dev/v1alpha1","spec":{"env":{"HF_TOKEN":"hf_secret_123","SAFE":"ok","API_KEY":"kp_sk_0123456789abcdef"},"note":"Bearer eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlMTIz"}}`
	ev := &event.Event{
		Target: event.Target{Resource: "devboxes", Namespace: "acme", Name: "ml-1"},
		Detail: &event.Detail{
			RequestObject: json.RawMessage(raw),
			ExecCommand:   []string{"env", "HF_TOKEN=hf_secret_123", "--password", "hunter2", "echo", "hello"},
		},
	}
	if !r.Redact(ev) {
		t.Fatal("expected redaction to trigger")
	}
	got := string(ev.Detail.RequestObject)
	for _, leaked := range []string{"hf_secret_123", "kp_sk_0123456789abcdef", "eyJhbGciOiJFZERTQSJ9"} {
		if strings.Contains(got, leaked) {
			t.Fatalf("secret %q leaked in requestObject: %s", leaked, got)
		}
	}
	if !strings.Contains(got, "[REDACTED:sha256:") {
		t.Fatalf("expected fingerprint redaction marker, got %s", got)
	}
	if !strings.Contains(got, `"SAFE":"ok"`) {
		t.Fatalf("expected non-sensitive field preserved, got %s", got)
	}
	cmdStr := strings.Join(ev.Detail.ExecCommand, " ")
	if strings.Contains(cmdStr, "hf_secret_123") || strings.Contains(cmdStr, "hunter2") {
		t.Fatalf("exec command leaked secret: %s", cmdStr)
	}
	if !strings.Contains(cmdStr, "echo hello") {
		t.Fatalf("expected non-sensitive exec args preserved: %s", cmdStr)
	}
}

func TestRedactOversizedAndInvalidJSONFailClosed(t *testing.T) {
	r := New(Config{MaxPayloadBytes: 32})
	ev := &event.Event{
		Target: event.Target{Resource: "devboxes"},
		Detail: &event.Detail{
			RequestObject:  json.RawMessage(`{"data":"` + strings.Repeat("a", 64) + `"}`),
			ResponseObject: json.RawMessage(`{invalid`),
		},
	}
	if !r.Redact(ev) {
		t.Fatal("expected redaction")
	}
	if ev.Detail.RequestObject != nil || ev.Detail.ResponseObject != nil {
		t.Fatalf("expected oversized and invalid JSON dropped fail-closed")
	}
}

func TestRedactNilDetailStillScrubsStructuredFields(t *testing.T) {
	r := New(Config{})
	ev := &event.Event{
		Outcome: event.Outcome{Reason: "upstream rejected token=kp_sk_0123456789abcdef"},
		Actor:   event.Actor{UserAgent: "Bearer eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlMTIz"},
	}
	if !r.Redact(ev) {
		t.Fatal("expected structured fields to be redacted even when Detail is nil")
	}
	if strings.Contains(ev.Outcome.Reason, "kp_sk_") || strings.Contains(ev.Actor.UserAgent, "eyJhbGciOiJFZERTQSJ9") {
		t.Fatalf("secret leaked when Detail was nil: reason=%q ua=%q", ev.Outcome.Reason, ev.Actor.UserAgent)
	}
	if ev.Detail == nil || !ev.Detail.Redacted {
		t.Fatalf("expected Detail.Redacted=true, got %+v", ev.Detail)
	}
}

func TestRedactMessageJSONStructuredFieldsAndSensitiveResourceMessage(t *testing.T) {
	r := New(Config{})
	ev := &event.Event{
		EventID: "ev-1",
		Actor:   event.Actor{Subject: "kp_sk_leaked_subject"},
		Target:  event.Target{Resource: "devboxes", Namespace: "acme", Name: "aud_u_leaked_name"},
		Outcome: event.Outcome{Reason: "token=plain_reason_secret"},
		Detail: &event.Detail{
			Message: `{"password":"hunter2","api_key":"plain_api_key","safe":"ok"}`,
			FileOp:  &event.FileOpDetail{Method: "PUT", Path: "/home/kp_sk_leaked_path"},
			SSHSession: &event.SSHDetail{
				SessionID: "sess-1",
				SSHUser:   "aud_u_leaked_user",
			},
			ExecCommand: []string{"mysql", "-p", "hunter2", "--token", "plain_token", "echo", "ok"},
		},
	}
	if !r.Redact(ev) {
		t.Fatal("expected redaction to trigger")
	}
	checks := []string{
		ev.Detail.Message,
		ev.Actor.Subject,
		ev.Target.Name,
		ev.Outcome.Reason,
		ev.Detail.FileOp.Path,
		ev.Detail.SSHSession.SSHUser,
		strings.Join(ev.Detail.ExecCommand, " "),
	}
	for _, got := range checks {
		for _, leaked := range []string{"hunter2", "plain_api_key", "plain_reason_secret", "plain_token", "kp_sk_leaked", "aud_u_leaked"} {
			if strings.Contains(got, leaked) {
				t.Fatalf("secret %q leaked in %q", leaked, got)
			}
		}
	}
	if !strings.Contains(ev.Detail.Message, "[REDACTED:sha256:") || !strings.Contains(ev.Detail.Message, `"safe":"ok"`) {
		t.Fatalf("expected message JSON scrubbed with safe field preserved, got %s", ev.Detail.Message)
	}
	if !strings.Contains(ev.Detail.Message, `"password":"[REDACTED:sha256:`) || !strings.Contains(ev.Detail.Message, `"api_key":"[REDACTED:sha256:`) {
		t.Fatalf("expected password/api_key masked in message JSON, got %s", ev.Detail.Message)
	}

	// Sensitive resources must clear Detail.Message and Extra as well.
	ev2 := &event.Event{
		Target: event.Target{Resource: "secrets", Namespace: "acme", Name: "db"},
		Detail: &event.Detail{
			Message: "password=hunter2",
			Extra:   map[string]any{"token": "plain_token"},
		},
	}
	if !r.Redact(ev2) {
		t.Fatal("expected sensitive resource redaction")
	}
	if ev2.Detail.Message != "" || len(ev2.Detail.Extra) != 0 {
		t.Fatalf("expected sensitive resource message/extra cleared, got message=%q extra=%v", ev2.Detail.Message, ev2.Detail.Extra)
	}
}

func TestRedactAuthorizationHeaderAndCredentialKV(t *testing.T) {
	r := New(Config{})
	ev := &event.Event{
		Target: event.Target{Resource: "devboxes"},
		Detail: &event.Detail{
			Message: "Authorization: Bearer abcdef123456",
			Extra:   map[string]any{"note": "api_key=plain_api_key"},
		},
	}
	if !r.Redact(ev) {
		t.Fatal("expected redaction")
	}
	if strings.Contains(ev.Detail.Message, "abcdef123456") {
		t.Fatalf("bearer token leaked: %s", ev.Detail.Message)
	}
	if strings.Contains(ev.Detail.Extra["note"].(string), "plain_api_key") {
		t.Fatalf("api_key leaked: %v", ev.Detail.Extra["note"])
	}
	if !strings.Contains(ev.Detail.Message, "[REDACTED:sha256:") || !strings.Contains(ev.Detail.Extra["note"].(string), "[REDACTED:sha256:") {
		t.Fatalf("expected redaction markers, got message=%s note=%v", ev.Detail.Message, ev.Detail.Extra["note"])
	}
}
