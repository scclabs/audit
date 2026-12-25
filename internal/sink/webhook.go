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
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/scclabs/audit/pkg/event"
	"github.com/scclabs/audit/pkg/hashchain"
)

// WebhookConfig configures a SIEM/external Webhook export sink with optional
// Bearer auth and timestamp-bound HMAC-SHA256 signing.
type WebhookConfig struct {
	Name        string
	Endpoint    string
	BearerToken string
	HMACSecret  string
	HTTPClient  *http.Client
}

type WebhookSink struct {
	cfg WebhookConfig
}

func NewWebhookSink(cfg WebhookConfig) *WebhookSink {
	if cfg.Name == "" {
		cfg.Name = "webhook"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = NewSafeHTTPClient(10*time.Second, true)
	}
	return &WebhookSink{cfg: cfg}
}

func (w *WebhookSink) Name() string { return w.cfg.Name }

func (w *WebhookSink) Export(ctx context.Context, events []event.Event) error {
	payload, err := json.Marshal(event.Batch{Events: events})
	if err != nil {
		return err
	}
	return w.post(ctx, payload, "events")
}

func (w *WebhookSink) ExportManifest(ctx context.Context, m *hashchain.WindowManifest) error {
	payload, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return w.post(ctx, payload, "manifest")
}

func (w *WebhookSink) post(ctx context.Context, payload []byte, kind string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.cfg.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Audit-Payload-Type", kind)
	if w.cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+w.cfg.BearerToken)
	}
	if w.cfg.HMACSecret != "" {
		ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
		mac := hmac.New(sha256.New, []byte(w.cfg.HMACSecret))
		mac.Write([]byte(ts))
		mac.Write([]byte{'.'})
		mac.Write(payload)
		req.Header.Set("X-Audit-Timestamp", ts)
		req.Header.Set("X-Audit-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := w.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("webhook %s failed (%d): %s", w.cfg.Name, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}
