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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"golang.org/x/time/rate"

	auditv1alpha1 "github.com/scclabs/audit/api/v1alpha1"
	"github.com/scclabs/audit/internal/ingest"
	"github.com/scclabs/audit/internal/store"
	"github.com/scclabs/audit/pkg/event"
	"github.com/scclabs/audit/pkg/version"
)

// Config configures the stateless multi-tenant audit-gateway.
type Config struct {
	Cluster         string
	DefaultMaxRange time.Duration // default 30d (720h)
	DefaultQPS      float64       // default 20
	DefaultBurst    int           // default 40
	SelfAuditSink   func(event.Event)
	RecordingStore  ingest.RecordingStore
	ReadyCheck      func() bool
	EnableUI        bool
}

// Server serves isolated audit query endpoints with zero Secret RBAC.
type Server struct {
	cfg       Config
	auth      *Authenticator
	dir       *Directory
	store     store.Backend
	mu        sync.Mutex
	limiters  map[string]*rate.Limiter
	queries   atomic.Uint64
	denials   atomic.Uint64
	rateLimit atomic.Uint64
}

func NewServer(cfg Config, auth *Authenticator, dir *Directory, backend store.Backend) *Server {
	if cfg.DefaultMaxRange <= 0 {
		cfg.DefaultMaxRange = 720 * time.Hour
	}
	if cfg.DefaultQPS <= 0 {
		cfg.DefaultQPS = 20
	}
	if cfg.DefaultBurst <= 0 {
		cfg.DefaultBurst = 40
	}
	return &Server{
		cfg:      cfg,
		auth:     auth,
		dir:      dir,
		store:    backend,
		limiters: make(map[string]*rate.Limiter),
	}
}

type tenantPolicy struct {
	vis       auditv1alpha1.MemberVisibility
	maxRange  time.Duration
	qps       float64
	burst     int
	suspended bool
}

func (s *Server) tenantPolicy(ns string) tenantPolicy {
	p := tenantPolicy{
		vis:      auditv1alpha1.MemberVisibilitySelfOnly,
		maxRange: s.cfg.DefaultMaxRange,
		qps:      s.cfg.DefaultQPS,
		burst:    s.cfg.DefaultBurst,
	}
	if s.dir != nil {
		if rec, found := s.dir.GetTenant(ns); found {
			p.vis = rec.MemberVisibility
			p.suspended = rec.Suspend
			if rec.MaxRange > 0 {
				p.maxRange = rec.MaxRange
			}
			if rec.QPS > 0 {
				p.qps = rec.QPS
			}
			if rec.Burst > 0 {
				p.burst = rec.Burst
			}
		}
	}
	return p
}

func (s *Server) callerViewSuspended(caller *Caller) bool {
	if caller == nil || caller.ViewName == "" || s.dir == nil || caller.IsClusterAdmin() {
		return false
	}
	if view, ok := s.dir.GetView(caller.ViewName); ok && view.Suspend {
		return true
	}
	return false
}

func applyMemberVisibility(filter *store.QueryFilter, caller *Caller, vis auditv1alpha1.MemberVisibility) bool {
	if caller.Role == event.RoleClusterAdmin || caller.Role == event.RoleWorkspaceAdmin {
		filter.IncludeSecrets = true
		return true
	}
	filter.IncludeSecrets = false
	switch vis {
	case auditv1alpha1.MemberVisibilityNone:
		return false
	case auditv1alpha1.MemberVisibilitySelfOnly:
		if caller.Subject == "" {
			return false
		}
		filter.ActorSubject = caller.Subject
	}
	return true
}

func (s *Server) Handler() http.Handler {
	r := chi.NewRouter()
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	r.Get("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if s.cfg.ReadyCheck != nil && !s.cfg.ReadyCheck() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("syncing\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	r.Get("/v1/version", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, version.Get())
	})
	r.Get("/metrics", s.handleMetrics)
	if s.cfg.EnableUI {
		r.Get("/", s.handleUI)
		r.Get("/ui", s.handleUI)
	}

	r.Get("/v1/events", s.handleClusterEvents)
	r.Get("/v1/traces/{correlationId}", s.handleTrace)
	r.Get("/v1/namespaces/{namespace}/events", s.handleNamespaceEvents)
	r.Get("/v1/namespaces/{namespace}/stats", s.handleNamespaceStats)
	r.Get("/v1/namespaces/{namespace}/sessions", s.handleNamespaceSessions)
	r.Get("/v1/namespaces/{namespace}/sessions/{sessionId}/cast", s.handleSessionCastPlayback)
	r.Get("/v1/views/{view}/events", s.handleViewEvents)
	return r
}

func (s *Server) handleClusterEvents(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	if !caller.IsClusterAdmin() {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, "", "audit.query.cluster", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "cluster-wide audit query requires cluster-admin role")
		return
	}
	filter, err := parseQueryFilter(r, s.cfg.DefaultMaxRange)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return
	}
	filter.ClusterAllowed = true
	filter.IncludeSecrets = true
	if ns := strings.TrimSpace(r.URL.Query().Get("namespace")); ns != "" {
		filter.Namespaces = []string{ns}
	}
	s.queries.Add(1)
	res, err := s.store.Query(r.Context(), filter)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "STORE_ERROR", err.Error())
		return
	}
	s.emitSelfAudit(caller, r, "", "audit.query.cluster", event.OutcomeSuccess, http.StatusOK)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleNamespaceEvents(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	ns := strings.TrimSpace(chi.URLParam(r, "namespace"))
	if !caller.AllowsNamespace(ns) {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.query.namespace", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "caller is not authorized for namespace "+ns)
		return
	}
	if caller.PlaybackOnly {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.query.namespace", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "credential scope is restricted to ssh recording playback")
		return
	}
	if s.callerViewSuspended(caller) {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.query.namespace", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "VIEW_SUSPENDED", "audit view "+caller.ViewName+" is suspended")
		return
	}

	policy := s.tenantPolicy(ns)
	if policy.suspended && !caller.IsClusterAdmin() {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.query.namespace", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "TENANT_SUSPENDED", "audit queries for namespace "+ns+" are suspended")
		return
	}
	if !s.allowRate("ns:"+ns, policy.qps, policy.burst) {
		s.rateLimit.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.query.namespace", event.OutcomeDenied, http.StatusTooManyRequests)
		writeErr(w, http.StatusTooManyRequests, "RATE_LIMITED", "namespace audit query rate limit exceeded")
		return
	}

	filter, err := parseQueryFilter(r, policy.maxRange)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return
	}
	// Server-enforced hard tenant boundary.
	filter.ClusterAllowed = false
	filter.Namespaces = []string{ns}
	if !applyMemberVisibility(&filter, caller, policy.vis) {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.query.namespace", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "member audit visibility is disabled for namespace "+ns)
		return
	}

	s.queries.Add(1)
	res, err := s.store.Query(r.Context(), filter)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "STORE_ERROR", err.Error())
		return
	}
	s.emitSelfAudit(caller, r, ns, "audit.query.namespace", event.OutcomeSuccess, http.StatusOK)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleNamespaceStats(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	ns := strings.TrimSpace(chi.URLParam(r, "namespace"))
	if !caller.AllowsNamespace(ns) {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.stats.namespace", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "caller is not authorized for namespace "+ns)
		return
	}
	if caller.PlaybackOnly {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.stats.namespace", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "credential scope is restricted to ssh recording playback")
		return
	}
	if s.callerViewSuspended(caller) {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.stats.namespace", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "VIEW_SUSPENDED", "audit view "+caller.ViewName+" is suspended")
		return
	}
	policy := s.tenantPolicy(ns)
	if policy.suspended && !caller.IsClusterAdmin() {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.stats.namespace", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "TENANT_SUSPENDED", "audit queries for namespace "+ns+" are suspended")
		return
	}
	if !s.allowRate("ns:"+ns, policy.qps, policy.burst) {
		s.rateLimit.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.stats.namespace", event.OutcomeDenied, http.StatusTooManyRequests)
		writeErr(w, http.StatusTooManyRequests, "RATE_LIMITED", "namespace audit query rate limit exceeded")
		return
	}
	filter, err := parseQueryFilter(r, policy.maxRange)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return
	}
	filter.ClusterAllowed = false
	filter.Namespaces = []string{ns}
	if !applyMemberVisibility(&filter, caller, policy.vis) {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.stats.namespace", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "member audit visibility is disabled for namespace "+ns)
		return
	}

	s.queries.Add(1)
	stats, err := s.store.Stats(r.Context(), filter)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "STORE_ERROR", err.Error())
		return
	}
	s.emitSelfAudit(caller, r, ns, "audit.stats.namespace", event.OutcomeSuccess, http.StatusOK)
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleTrace(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	corrID := strings.TrimSpace(chi.URLParam(r, "correlationId"))
	if corrID == "" {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "correlationId is required")
		return
	}
	if caller.PlaybackOnly {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, "", "audit.trace", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "credential scope is restricted to ssh recording playback")
		return
	}

	rateKey := "cluster:" + caller.Subject
	qps, burst := s.cfg.DefaultQPS, s.cfg.DefaultBurst
	vis := auditv1alpha1.MemberVisibilitySelfOnly
	if s.callerViewSuspended(caller) {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, "", "audit.trace", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "VIEW_SUSPENDED", "audit view "+caller.ViewName+" is suspended")
		return
	}
	if caller.ViewName != "" && s.dir != nil {
		if view, found := s.dir.GetView(caller.ViewName); found {
			rateKey = "view:" + caller.ViewName
			if view.QPS > 0 {
				qps = view.QPS
			}
			if view.Burst > 0 {
				burst = view.Burst
			}
		}
	} else if !caller.IsClusterAdmin() && len(caller.Namespaces) > 0 {
		ns := caller.Namespaces[0]
		policy := s.tenantPolicy(ns)
		if policy.suspended {
			s.denials.Add(1)
			s.emitSelfAudit(caller, r, ns, "audit.trace", event.OutcomeDenied, http.StatusForbidden)
			writeErr(w, http.StatusForbidden, "TENANT_SUSPENDED", "audit queries for namespace "+ns+" are suspended")
			return
		}
		rateKey = "ns:" + ns
		qps, burst = policy.qps, policy.burst
		vis = policy.vis
	}
	if !s.allowRate(rateKey, qps, burst) {
		s.rateLimit.Add(1)
		s.emitSelfAudit(caller, r, "", "audit.trace", event.OutcomeDenied, http.StatusTooManyRequests)
		writeErr(w, http.StatusTooManyRequests, "RATE_LIMITED", "audit query rate limit exceeded")
		return
	}

	filter := store.QueryFilter{
		CorrelationID:  corrID,
		Limit:          200,
		ClusterAllowed: caller.IsClusterAdmin(),
	}
	if !caller.IsClusterAdmin() {
		filter.Namespaces = caller.Namespaces
	}
	if !applyMemberVisibility(&filter, caller, vis) {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, "", "audit.trace", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "member audit visibility is disabled")
		return
	}
	s.queries.Add(1)
	res, err := s.store.Query(r.Context(), filter)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "STORE_ERROR", err.Error())
		return
	}
	s.emitSelfAudit(caller, r, "", "audit.trace", event.OutcomeSuccess, http.StatusOK)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleViewEvents(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	viewName := strings.TrimSpace(chi.URLParam(r, "view"))
	if s.dir == nil {
		writeErr(w, http.StatusNotFound, "NOT_FOUND", "audit view not found")
		return
	}
	view, found := s.dir.GetView(viewName)
	if !found {
		writeErr(w, http.StatusNotFound, "NOT_FOUND", "audit view "+viewName+" not found")
		return
	}
	if caller.PlaybackOnly {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, "", "audit.query.view", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "credential scope is restricted to ssh recording playback")
		return
	}
	if view.Suspend && !caller.IsClusterAdmin() {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, "", "audit.query.view", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "VIEW_SUSPENDED", "audit view "+viewName+" is suspended")
		return
	}
	if !caller.IsClusterAdmin() && caller.ViewName != viewName {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, "", "audit.query.view", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "caller is not authorized for view "+viewName)
		return
	}
	maxRange := s.cfg.DefaultMaxRange
	if view.MaxRange > 0 {
		maxRange = view.MaxRange
	}
	qps, burst := s.cfg.DefaultQPS, s.cfg.DefaultBurst
	if view.QPS > 0 {
		qps = view.QPS
	}
	if view.Burst > 0 {
		burst = view.Burst
	}
	if !s.allowRate("view:"+viewName, qps, burst) {
		s.rateLimit.Add(1)
		s.emitSelfAudit(caller, r, "", "audit.query.view", event.OutcomeDenied, http.StatusTooManyRequests)
		writeErr(w, http.StatusTooManyRequests, "RATE_LIMITED", "audit view query rate limit exceeded")
		return
	}
	filter, err := parseQueryFilter(r, maxRange)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", err.Error())
		return
	}
	filter.ClusterAllowed = false
	filter.Namespaces = view.ResolvedNamespaces
	filter.IncludeSecrets = true

	s.queries.Add(1)
	res, err := s.store.Query(r.Context(), filter)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "STORE_ERROR", err.Error())
		return
	}
	s.emitSelfAudit(caller, r, "", "audit.query.view", event.OutcomeSuccess, http.StatusOK)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (*Caller, bool) {
	caller, err := s.auth.Authenticate(r.Context(), r)
	if err != nil {
		s.denials.Add(1)
		if errors.Is(err, ErrForbidden) {
			writeErr(w, http.StatusForbidden, "FORBIDDEN", "credential is suspended or forbidden")
		} else {
			writeErr(w, http.StatusUnauthorized, "UNAUTHENTICATED", "missing or invalid audit credential")
		}
		return nil, false
	}
	return caller, true
}

func (s *Server) allowRate(key string, qps float64, burst int) bool {
	s.mu.Lock()
	lim, ok := s.limiters[key]
	if !ok {
		lim = rate.NewLimiter(rate.Limit(qps), burst)
		s.limiters[key] = lim
	}
	s.mu.Unlock()
	return lim.Allow()
}

func (s *Server) emitSelfAudit(caller *Caller, r *http.Request, ns, action string, result event.OutcomeResult, status int) {
	if s.cfg.SelfAuditSink == nil {
		return
	}
	subj := "anonymous"
	var role event.Role
	channel := ""
	if caller != nil {
		subj = caller.Subject
		role = caller.Role
		channel = caller.AuthChannel
	}
	ev := event.Event{
		Timestamp: time.Now().UTC(),
		Cluster:   s.cfg.Cluster,
		Source: event.Source{
			Component: "audit-gateway",
			Collector: "self-audit",
		},
		Category: "audit.access",
		Action:   action,
		Verb:     "get",
		Outcome: event.Outcome{
			Result:     result,
			HTTPStatus: status,
		},
		Actor: event.Actor{
			Type:        "human",
			Subject:     subj,
			Role:        role,
			AuthChannel: channel,
			SourceIPs:   []string{r.RemoteAddr},
			UserAgent:   r.UserAgent(),
		},
		Tenant: event.Tenant{Namespace: ns},
		Target: event.Target{
			APIGroup:  auditv1alpha1.Group,
			Resource:  "auditlogs",
			Namespace: ns,
			Name:      r.URL.Path,
		},
		Detail: &event.Detail{
			Message: r.URL.RawQuery,
		},
	}
	ev.Normalize(s.cfg.Cluster)
	s.cfg.SelfAuditSink(ev)
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintf(w, "# TYPE audit_gateway_queries_total counter\naudit_gateway_queries_total %d\n", s.queries.Load())
	fmt.Fprintf(w, "# TYPE audit_gateway_denials_total counter\naudit_gateway_denials_total %d\n", s.denials.Load())
	fmt.Fprintf(w, "# TYPE audit_gateway_rate_limited_total counter\naudit_gateway_rate_limited_total %d\n", s.rateLimit.Load())
}

func parseQueryFilter(r *http.Request, maxRange time.Duration) (store.QueryFilter, error) {
	q := r.URL.Query()
	f := store.QueryFilter{
		ActorSubject:  strings.TrimSpace(q.Get("actor")),
		Category:      strings.TrimSpace(q.Get("category")),
		Action:        strings.TrimSpace(q.Get("action")),
		Verb:          strings.TrimSpace(q.Get("verb")),
		Kind:          strings.TrimSpace(q.Get("kind")),
		WorkloadName:  strings.TrimSpace(q.Get("workload")),
		Outcome:       strings.TrimSpace(q.Get("outcome")),
		CorrelationID: strings.TrimSpace(q.Get("correlationId")),
		EventID:       strings.TrimSpace(q.Get("eventId")),
		TextQuery:     strings.TrimSpace(q.Get("q")),
	}
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 || n > 1000 {
			return f, errors.New("limit must be between 1 and 1000")
		}
		f.Limit = n
	}
	if raw := strings.TrimSpace(q.Get("cursor")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > 100000 {
			return f, errors.New("invalid cursor")
		}
		f.Offset = n
	}
	if raw := strings.TrimSpace(q.Get("from")); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return f, errors.New("from must be RFC3339")
		}
		f.From = t.UTC()
	}
	if raw := strings.TrimSpace(q.Get("to")); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return f, errors.New("to must be RFC3339")
		}
		f.To = t.UTC()
	}
	if !f.From.IsZero() || !f.To.IsZero() {
		now := time.Now().UTC()
		if f.To.IsZero() {
			f.To = now
		}
		if f.From.IsZero() && maxRange > 0 {
			f.From = f.To.Add(-maxRange)
		}
		if !f.From.IsZero() && f.From.After(f.To) {
			return f, errors.New("from must be before to")
		}
		if maxRange > 0 && !f.From.IsZero() && f.To.Sub(f.From) > maxRange {
			return f, fmt.Errorf("requested time range exceeds maxRange (%s)", maxRange)
		}
	}
	return f, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{
		"code":    code,
		"message": msg,
	})
}
