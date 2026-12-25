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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// JWKSProvider fetches and caches RFC 8037 OKP Ed25519 public keys from
// kp-apiserver's /.well-known/jwks.json endpoint using pure stdlib.
type JWKSProvider struct {
	url        string
	httpClient *http.Client
	log        *slog.Logger

	mu   sync.RWMutex
	keys map[string]ed25519.PublicKey
}

func NewJWKSProvider(jwksURL string, hc *http.Client, log *slog.Logger) *JWKSProvider {
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	if log == nil {
		log = slog.Default()
	}
	return &JWKSProvider{
		url:        strings.TrimSpace(jwksURL),
		httpClient: hc,
		log:        log,
		keys:       make(map[string]ed25519.PublicKey),
	}
}

func (j *JWKSProvider) Lookup(kid string) (ed25519.PublicKey, bool) {
	j.mu.RLock()
	defer j.mu.RUnlock()
	k, ok := j.keys[kid]
	return k, ok
}

func (j *JWKSProvider) Refresh(ctx context.Context) error {
	if j == nil || j.url == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, j.url, nil)
	if err != nil {
		return err
	}
	resp, err := j.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("jwks fetch failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			Kid string `json:"kid"`
			X   string `json:"x"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return err
	}
	next := make(map[string]ed25519.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" || k.Kid == "" || k.X == "" {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		next[k.Kid] = ed25519.PublicKey(raw)
	}
	j.mu.Lock()
	j.keys = next
	j.mu.Unlock()
	return nil
}

func (j *JWKSProvider) Run(ctx context.Context, interval time.Duration) {
	if j == nil || j.url == "" {
		return
	}
	if interval <= 0 {
		interval = time.Minute
	}
	if err := j.Refresh(ctx); err != nil {
		j.log.Warn("initial JWKS refresh failed", "url", j.url, "err", err)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := j.Refresh(ctx); err != nil {
				j.log.Warn("periodic JWKS refresh failed", "url", j.url, "err", err)
			}
		}
	}
}
