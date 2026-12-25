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
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/scclabs/audit/pkg/event"
)

func (s *Server) handleNamespaceSessions(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	ns := strings.TrimSpace(chi.URLParam(r, "namespace"))
	if !caller.AllowsNamespace(ns) || (caller.Role != event.RoleClusterAdmin && caller.Role != event.RoleWorkspaceAdmin) || caller.PlaybackOnly {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.sessions.list", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "listing ssh recordings requires workspace-admin or cluster-admin role")
		return
	}
	if s.callerViewSuspended(caller) {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.sessions.list", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "VIEW_SUSPENDED", "audit view "+caller.ViewName+" is suspended")
		return
	}
	policy := s.tenantPolicy(ns)
	if policy.suspended && !caller.IsClusterAdmin() {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.sessions.list", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "TENANT_SUSPENDED", "audit queries for namespace "+ns+" are suspended")
		return
	}
	if !s.allowRate("ns:"+ns, policy.qps, policy.burst) {
		s.rateLimit.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.sessions.list", event.OutcomeDenied, http.StatusTooManyRequests)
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
	filter.Category = "ssh.recording"
	filter.IncludeSecrets = false

	s.queries.Add(1)
	res, err := s.store.Query(r.Context(), filter)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "STORE_ERROR", err.Error())
		return
	}
	s.emitSelfAudit(caller, r, ns, "audit.sessions.list", event.OutcomeSuccess, http.StatusOK)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSessionCastPlayback(w http.ResponseWriter, r *http.Request) {
	caller, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	ns := strings.TrimSpace(chi.URLParam(r, "namespace"))
	sessionID := strings.TrimSpace(chi.URLParam(r, "sessionId"))

	if !caller.AllowsNamespace(ns) || !s.canPlaybackSSH(caller, ns) || s.callerViewSuspended(caller) {
		s.denials.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.session.replay", event.OutcomeDenied, http.StatusForbidden)
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "ssh session recording playback is forbidden for caller")
		return
	}
	policy := s.tenantPolicy(ns)
	if !caller.IsClusterAdmin() && !s.allowRate("ns:"+ns, policy.qps, policy.burst) {
		s.rateLimit.Add(1)
		s.emitSelfAudit(caller, r, ns, "audit.session.replay", event.OutcomeDenied, http.StatusTooManyRequests)
		writeErr(w, http.StatusTooManyRequests, "RATE_LIMITED", "namespace audit query rate limit exceeded")
		return
	}
	if s.cfg.RecordingStore == nil {
		writeErr(w, http.StatusServiceUnavailable, "CAPABILITY_DISABLED", "ssh recording storage is not configured")
		return
	}
	rc, err := s.cfg.RecordingStore.Open(r.Context(), ns, sessionID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "NOT_FOUND", "ssh recording "+sessionID+" not found")
		return
	}
	defer rc.Close()

	// Mandatory self-audit for every SSH recording playback.
	s.emitSelfAudit(caller, r, ns, "audit.session.replay", event.OutcomeSuccess, http.StatusOK)

	w.Header().Set("Content-Type", "application/x-asciicast")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

func (s *Server) canPlaybackSSH(caller *Caller, ns string) bool {
	if caller.IsClusterAdmin() {
		return true
	}
	if caller.Role != event.RoleWorkspaceAdmin || !caller.AllowSSHPlayback {
		return false
	}
	if s.dir != nil {
		rec, ok := s.dir.GetTenant(ns)
		if !ok || rec.Suspend || !rec.AllowSSHRecordingPlayback {
			return false
		}
	}
	return true
}
