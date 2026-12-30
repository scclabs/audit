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

// Package client provides a zero-dependency, non-blocking async micro-batch
// emitter for KubePort gateways and data-plane components (kp-apiserver,
// sshgw-proxy, fileserver, gateway-authz, observability-gateway).
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scclabs/audit/pkg/event"
)

// Config configures the async audit event emitter.
type Config struct {
	Endpoint           string // e.g. https://audit-ingestor.audit-system.svc:8443/ingest/v1/events
	BearerToken        string
	Cluster            string
	CAFile             string        // optional PEM CA bundle path for HTTPS endpoints
	InsecureSkipVerify bool          // skip TLS verification (development only)
	BufferSize         int           // default 4096
	BatchSize          int           // default 100
	FlushInterval      time.Duration // default 1s
	HTTPClient         *http.Client
}

type errRoundTripper struct {
	err error
}

func (e errRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, e.err
}

// NewHTTPClient constructs an *http.Client with TLS 1.2+ and optional custom CA
// trust bundle using only the Go standard library.
func NewHTTPClient(caFile string, insecureSkipVerify bool, timeout time.Duration) (*http.Client, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	caFile = strings.TrimSpace(caFile)
	if caFile == "" && !insecureSkipVerify {
		return &http.Client{Timeout: timeout}, nil
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // opt-in for local/dev self-signed testing
	}
	if caFile != "" {
		pemBytes, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("audit client: read ca file %q: %w", caFile, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("audit client: ca file contains no valid PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}

	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		transport = base.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.TLSClientConfig = tlsCfg

	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}, nil
}

// Emitter asynchronously batches and delivers audit events without blocking callers.
type Emitter struct {
	endpoint      string
	bearerToken   string
	cluster       string
	batchSize     int
	flushInterval time.Duration
	httpClient    *http.Client

	ch      chan event.Event
	stopCh  chan struct{}
	doneCh  chan struct{}
	once    sync.Once
	dropped atomic.Uint64
	sent    atomic.Uint64
	failed  atomic.Uint64
}

// New creates and starts a background Emitter.
func New(cfg Config) *Emitter {
	buf := cfg.BufferSize
	if buf <= 0 {
		buf = 4096
	}
	batch := cfg.BatchSize
	if batch <= 0 {
		batch = 100
	}
	flush := cfg.FlushInterval
	if flush <= 0 {
		flush = time.Second
	}
	hc := cfg.HTTPClient
	if hc == nil {
		var err error
		hc, err = NewHTTPClient(cfg.CAFile, cfg.InsecureSkipVerify, 5*time.Second)
		if err != nil {
			// Fail closed: never fall back to an unverified or unintended root pool
			// when an explicit CAFile failed to load.
			hc = &http.Client{
				Timeout:   5 * time.Second,
				Transport: errRoundTripper{err: err},
			}
		}
	}
	e := &Emitter{
		endpoint:      strings.TrimSpace(cfg.Endpoint),
		bearerToken:   strings.TrimSpace(cfg.BearerToken),
		cluster:       cfg.Cluster,
		batchSize:     batch,
		flushInterval: flush,
		httpClient:    hc,
		ch:            make(chan event.Event, buf),
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
	}
	go e.loop()
	return e
}

// Emit enqueues ev without blocking. Returns false if the buffer is full.
func (e *Emitter) Emit(ev event.Event) bool {
	if e == nil || e.endpoint == "" {
		return false
	}
	ev.Normalize(e.cluster)
	select {
	case e.ch <- ev:
		return true
	default:
		e.dropped.Add(1)
		return false
	}
}

// Stats returns cumulative emitter counters.
func (e *Emitter) Stats() (sent, dropped, failed uint64) {
	return e.sent.Load(), e.dropped.Load(), e.failed.Load()
}

// Close flushes pending buffered events up to ctx deadline and stops the worker.
func (e *Emitter) Close(ctx context.Context) error {
	if e == nil {
		return nil
	}
	e.once.Do(func() { close(e.stopCh) })
	select {
	case <-e.doneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *Emitter) loop() {
	defer close(e.doneCh)
	ticker := time.NewTicker(e.flushInterval)
	defer ticker.Stop()

	buf := make([]event.Event, 0, e.batchSize)
	flush := func() {
		if len(buf) == 0 {
			return
		}
		e.sendBatch(buf)
		buf = buf[:0]
	}

	for {
		select {
		case ev := <-e.ch:
			buf = append(buf, ev)
			if len(buf) >= e.batchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-e.stopCh:
			for {
				select {
				case ev := <-e.ch:
					buf = append(buf, ev)
					if len(buf) >= e.batchSize {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func (e *Emitter) sendBatch(events []event.Event) {
	payload, err := json.Marshal(event.Batch{Events: events})
	if err != nil {
		e.failed.Add(uint64(len(events)))
		return
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, e.endpoint, bytes.NewReader(payload))
	if err != nil {
		e.failed.Add(uint64(len(events)))
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if e.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+e.bearerToken)
	}
	resp, err := e.httpClient.Do(req)
	if err != nil {
		e.failed.Add(uint64(len(events)))
		return
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		e.sent.Add(uint64(len(events)))
	} else {
		e.failed.Add(uint64(len(events)))
	}
}
