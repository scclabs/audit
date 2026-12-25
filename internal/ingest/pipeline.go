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
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/scclabs/audit/internal/enrich"
	"github.com/scclabs/audit/internal/store"
	"github.com/scclabs/audit/internal/wal"
	"github.com/scclabs/audit/pkg/event"
	"github.com/scclabs/audit/pkg/hashchain"
	"github.com/scclabs/audit/pkg/redact"
)

// PipelineConfig configures the asynchronous audit ingestion pipeline.
type PipelineConfig struct {
	Cluster                   string
	Shard                     int
	QueueSize                 int
	BatchSize                 int
	FlushInterval             time.Duration
	DropReadOnlySystemTraffic bool
	IngestBearerToken         string // optional bearer token protecting /ingest/v1/*
	HashChainKey              []byte
	ManifestCallback          func(*hashchain.WindowManifest)
	RecordingStore            RecordingStore
	ExportCallback            func(context.Context, []event.Event)
}

// Pipeline executes Enrich -> Fail-Closed Redact -> HashChain -> Store (+ Spill WAL fallback).
type Pipeline struct {
	cfg        PipelineConfig
	enricher   *enrich.Enricher
	redactor   *redact.Redactor
	chain      *hashchain.Chain
	store      store.Backend
	wal        *wal.SpillWAL
	recordings RecordingStore
	log        *slog.Logger

	ch       chan event.Event
	spillSem chan struct{}
	spillWG  sync.WaitGroup
	stopCh   chan struct{}
	doneCh   chan struct{}
	once     sync.Once

	received   atomic.Uint64
	dropped    atomic.Uint64
	redacted   atomic.Uint64
	written    atomic.Uint64
	walSpilled atomic.Uint64
	walDrained atomic.Uint64
	storeErrs  atomic.Uint64
}

func NewPipeline(
	cfg PipelineConfig,
	enricher *enrich.Enricher,
	redactor *redact.Redactor,
	backend store.Backend,
	spillWAL *wal.SpillWAL,
	log *slog.Logger,
) *Pipeline {
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 8192
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 200
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 500 * time.Millisecond
	}
	if redactor == nil {
		redactor = redact.New(redact.Config{})
	}
	if log == nil {
		log = slog.Default()
	}
	var chain *hashchain.Chain
	if len(cfg.HashChainKey) > 0 {
		chain = hashchain.NewChain(cfg.Cluster, cfg.Shard, cfg.HashChainKey, "")
	}
	p := &Pipeline{
		cfg:        cfg,
		enricher:   enricher,
		redactor:   redactor,
		chain:      chain,
		store:      backend,
		wal:        spillWAL,
		recordings: cfg.RecordingStore,
		log:        log,
		ch:         make(chan event.Event, cfg.QueueSize),
		spillSem:   make(chan struct{}, 64),
		stopCh:     make(chan struct{}),
		doneCh:     make(chan struct{}),
	}
	go p.run()
	return p
}

// Enqueue submits an event asynchronously. If the memory queue is full, it spills
// directly to the os.Root WAL instead of blocking callers (such as kube-apiserver).
func (p *Pipeline) Enqueue(ev event.Event) bool {
	p.received.Add(1)
	ev.Normalize(p.cfg.Cluster)
	select {
	case p.ch <- ev:
		return true
	default:
		if p.wal == nil {
			p.dropped.Add(1)
			return false
		}
		// Overflow path is asynchronous and bounded so kube-apiserver never
		// blocks on enrichment, hash chaining, or WAL I/O.
		select {
		case p.spillSem <- struct{}{}:
			p.spillWG.Add(1)
			go func(ev event.Event) {
				defer p.spillWG.Done()
				defer func() { <-p.spillSem }()
				if !p.processOne(context.Background(), &ev) {
					return
				}
				if _, err := p.wal.Append([]event.Event{ev}); err == nil {
					p.walSpilled.Add(1)
				} else {
					p.dropped.Add(1)
				}
			}(ev)
			return true
		default:
			p.dropped.Add(1)
			return false
		}
	}
}

// Close drains pending buffered events and seals the active hash chain window.
func (p *Pipeline) Close(ctx context.Context) error {
	p.once.Do(func() { close(p.stopCh) })
	select {
	case <-p.doneCh:
		p.spillWG.Wait()
		if p.chain != nil {
			if m := p.chain.SealCurrent(); m != nil && p.cfg.ManifestCallback != nil {
				p.cfg.ManifestCallback(m)
			}
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *Pipeline) run() {
	defer close(p.doneCh)
	flushTicker := time.NewTicker(p.cfg.FlushInterval)
	walTicker := time.NewTicker(3 * time.Second)
	defer flushTicker.Stop()
	defer walTicker.Stop()

	batch := make([]event.Event, 0, p.cfg.BatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		p.flushBatch(batch)
		batch = batch[:0]
	}

	for {
		select {
		case ev := <-p.ch:
			if p.processOne(context.Background(), &ev) {
				batch = append(batch, ev)
				if len(batch) >= p.cfg.BatchSize {
					flush()
				}
			}
		case <-flushTicker.C:
			flush()
		case <-walTicker.C:
			p.drainWALOnce()
		case <-p.stopCh:
			for {
				select {
				case ev := <-p.ch:
					if p.processOne(context.Background(), &ev) {
						batch = append(batch, ev)
						if len(batch) >= p.cfg.BatchSize {
							flush()
						}
					}
				default:
					flush()
					p.drainWALOnce()
					return
				}
			}
		}
	}
}

func (p *Pipeline) processOne(ctx context.Context, ev *event.Event) bool {
	ev.Normalize(p.cfg.Cluster)
	if p.enricher != nil {
		p.enricher.Enrich(ctx, ev)
	}
	if p.redactor.Redact(ev) {
		p.redacted.Add(1)
	}
	if p.chain != nil {
		sealed, err := p.chain.Stamp(ev)
		if err != nil {
			p.log.Error("hashchain stamp failed, dropping event fail-closed", "err", err)
			p.dropped.Add(1)
			return false
		}
		if sealed != nil && p.cfg.ManifestCallback != nil {
			p.cfg.ManifestCallback(sealed)
		}
	}
	return true
}

func (p *Pipeline) flushBatch(batch []event.Event) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := p.store.WriteBatch(ctx, batch); err != nil {
		p.storeErrs.Add(1)
		p.log.Warn("audit store write failed, spilling to WAL", "count", len(batch), "err", err)
		if p.wal != nil {
			if _, wErr := p.wal.Append(batch); wErr != nil {
				p.log.Error("wal spill failed", "err", wErr)
				p.dropped.Add(uint64(len(batch)))
			} else {
				p.walSpilled.Add(uint64(len(batch)))
			}
		} else {
			p.dropped.Add(uint64(len(batch)))
		}
		return
	}
	p.written.Add(uint64(len(batch)))
	if p.cfg.ExportCallback != nil {
		p.cfg.ExportCallback(ctx, batch)
	}
}

func (p *Pipeline) drainWALOnce() {
	if p.wal == nil {
		return
	}
	for i := 0; i < 8; i++ {
		seg, events, err := p.wal.PeekOldest()
		if err != nil || seg == "" {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		wErr := p.store.WriteBatch(ctx, events)
		if wErr != nil {
			cancel()
			p.storeErrs.Add(1)
			return
		}
		if p.cfg.ExportCallback != nil {
			p.cfg.ExportCallback(ctx, events)
		}
		cancel()
		if err := p.wal.Ack(seg); err != nil {
			p.log.Error("wal ack failed", "segment", seg, "err", err)
			return
		}
		p.walDrained.Add(uint64(len(events)))
		p.written.Add(uint64(len(events)))
	}
}

// Handler builds the HTTP router for audit-ingestor.
func (p *Pipeline) Handler() http.Handler {
	r := chi.NewRouter()
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	r.Get("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	r.Get("/metrics", p.handleMetrics)

	r.Group(func(r chi.Router) {
		if p.cfg.IngestBearerToken != "" {
			r.Use(p.requireBearer)
		}
		r.Post("/ingest/v1/k8s-audit", p.handleK8sAudit)
		r.Post("/ingest/v1/events", p.handleCanonicalEvents)
		r.Post("/ingest/v1/otlp", p.handleOTLP)
		r.Post("/ingest/v1/ssh-recordings", p.handleSSHRecordingUpload)
	})
	return r
}

func (p *Pipeline) requireBearer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		token := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		if !strings.HasPrefix(authz, "Bearer ") || subtle.ConstantTimeCompare([]byte(p.cfg.IngestBearerToken), []byte(token)) != 1 {
			http.Error(w, `{"code":"UNAUTHENTICATED","message":"invalid ingest bearer token"}`, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (p *Pipeline) handleK8sAudit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<20) // 16 MiB batch cap
	var list K8sAuditEventList
	if err := json.NewDecoder(r.Body).Decode(&list); err != nil {
		http.Error(w, `{"code":"BAD_REQUEST","message":"invalid k8s audit EventList"}`, http.StatusBadRequest)
		return
	}
	accepted := 0
	for i := range list.Items {
		item := &list.Items[i]
		if !ShouldKeepK8sAuditEvent(item, p.cfg.DropReadOnlySystemTraffic) {
			continue
		}
		ev := ConvertK8sAuditEvent(item, p.cfg.Cluster)
		if p.Enqueue(ev) {
			accepted++
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]int{"accepted": accepted, "received": len(list.Items)})
}

func (p *Pipeline) handleCanonicalEvents(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
	var batch event.Batch
	if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
		http.Error(w, `{"code":"BAD_REQUEST","message":"invalid canonical event batch"}`, http.StatusBadRequest)
		return
	}
	accepted := 0
	for i := range batch.Events {
		ev := batch.Events[i]
		ev.Normalize(p.cfg.Cluster)
		if err := ev.Validate(); err != nil {
			continue
		}
		if p.Enqueue(ev) {
			accepted++
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]int{"accepted": accepted, "received": len(batch.Events)})
}

func (p *Pipeline) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var walBytes int64
	if p.wal != nil {
		walBytes = p.wal.UsedBytes()
	}
	fmt.Fprintf(w, "# TYPE audit_ingestor_events_received_total counter\naudit_ingestor_events_received_total %d\n", p.received.Load())
	fmt.Fprintf(w, "# TYPE audit_ingestor_events_written_total counter\naudit_ingestor_events_written_total %d\n", p.written.Load())
	fmt.Fprintf(w, "# TYPE audit_ingestor_events_dropped_total counter\naudit_ingestor_events_dropped_total %d\n", p.dropped.Load())
	fmt.Fprintf(w, "# TYPE audit_ingestor_redactions_total counter\naudit_ingestor_redactions_total %d\n", p.redacted.Load())
	fmt.Fprintf(w, "# TYPE audit_ingestor_wal_spilled_total counter\naudit_ingestor_wal_spilled_total %d\n", p.walSpilled.Load())
	fmt.Fprintf(w, "# TYPE audit_ingestor_wal_drained_total counter\naudit_ingestor_wal_drained_total %d\n", p.walDrained.Load())
	fmt.Fprintf(w, "# TYPE audit_ingestor_wal_bytes gauge\naudit_ingestor_wal_bytes %d\n", walBytes)
	fmt.Fprintf(w, "# TYPE audit_ingestor_store_errors_total counter\naudit_ingestor_store_errors_total %d\n", p.storeErrs.Load())
}
