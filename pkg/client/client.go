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
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scclabs/audit/pkg/event"
)

// Config configures the async audit event emitter.
type Config struct {
	Endpoint      string // e.g. https://audit-ingestor.audit-system.svc:8443/ingest/v1/events
	BearerToken   string
	Cluster       string
	BufferSize    int           // default 4096
	BatchSize     int           // default 100
	FlushInterval time.Duration // default 1s
	HTTPClient    *http.Client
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
		hc = &http.Client{Timeout: 5 * time.Second}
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
