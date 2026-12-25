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

// Package redact implements a zero-IO, fail-closed sensitive payload scrubber
// for canonical audit events. It guarantees that Kubernetes Secrets, token
// endpoints, and embedded credentials never leave ingestor memory in plaintext.
package redact

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/scclabs/audit/pkg/event"
)

const DefaultMaxPayloadBytes = 256 * 1024 // 256 KiB

// Config tunes the fail-closed redaction pipeline.
type Config struct {
	ExtraSensitiveKeys         []string
	MaxPayloadBytes            int
	KeepFingerprintPrefixBytes int // default 4 bytes (8 hex chars)
}

// Redactor scrubs sensitive objects, keys, and credential values in place.
type Redactor struct {
	maxPayloadBytes int
	fpBytes         int
	sensitiveKeys   map[string]struct{}
}

var defaultSensitiveResources = map[string]struct{}{
	"secrets":                    {},
	"tokenreviews":               {},
	"tokenrequests":              {},
	"subjectaccessreviews":       {},
	"selfsubjectaccessreviews":   {},
	"localsubjectaccessreviews":  {},
	"certificatesigningrequests": {},
}

var defaultSensitiveKeyFragments = []string{
	"password",
	"passwd",
	"secret",
	"token",
	"authorization",
	"cookie",
	"private_key",
	"privatekey",
	"private-key",
	"access_key",
	"accesskey",
	"access-key",
	"api_key",
	"apikey",
	"api-key",
	"client_secret",
	"credential",
	"kubeconfig",
	"bearer",
	"jwt",
	"signature",
	"certificate",
}

var (
	jwtPattern          = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	pemPattern          = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	awsKeyRegexp        = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	authHeaderPattern   = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{4,}`)
	credentialKVPattern = regexp.MustCompile(`(?i)\b(password|passwd|secret|token|authorization|cookie|api[_-]?key|access[_-]?key|private[_-]?key)\s*[:=]\s*["']?([^\s"',}]+)`)
	scclabsPref         = []string{"kp_sk_", "obs_u_", "obs_v_", "obs_g_", "aud_u_", "aud_v_"}
)

// New constructs a Redactor with fail-closed defaults.
func New(cfg Config) *Redactor {
	maxBytes := cfg.MaxPayloadBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxPayloadBytes
	}
	fp := cfg.KeepFingerprintPrefixBytes
	if fp <= 0 || fp > 16 {
		fp = 4
	}
	keys := make(map[string]struct{}, len(cfg.ExtraSensitiveKeys))
	for _, k := range cfg.ExtraSensitiveKeys {
		norm := strings.ToLower(strings.TrimSpace(k))
		if norm != "" {
			keys[norm] = struct{}{}
		}
	}
	return &Redactor{
		maxPayloadBytes: maxBytes,
		fpBytes:         fp,
		sensitiveKeys:   keys,
	}
}

// Redact sanitizes ev in place. It returns true if any field was stripped or redacted.
func (r *Redactor) Redact(ev *event.Event) bool {
	if ev == nil {
		return false
	}
	var rules []string
	addRule := func(name string) {
		if !slices.Contains(rules, name) {
			rules = append(rules, name)
		}
	}

	// 1. Force metadata-only for sensitive Kubernetes resources or subresources.
	res := strings.ToLower(strings.TrimSpace(ev.Target.Resource))
	sub := strings.ToLower(strings.TrimSpace(ev.Target.Subresource))
	if _, sensitive := defaultSensitiveResources[res]; sensitive || sub == "token" {
		if ev.Detail != nil && (len(ev.Detail.RequestObject) > 0 || len(ev.Detail.ResponseObject) > 0 || len(ev.Detail.DiffSummary) > 0 || ev.Detail.Message != "" || len(ev.Detail.Extra) > 0) {
			ev.Detail.RequestObject = nil
			ev.Detail.ResponseObject = nil
			ev.Detail.DiffSummary = nil
			ev.Detail.Message = ""
			ev.Detail.Extra = nil
			addRule("sensitive-resource-metadata-only")
		}
	}

	if ev.Detail == nil {
		if r.scrubStructured(ev) {
			ev.Detail = &event.Detail{
				Redacted:       true,
				RedactionRules: []string{"sensitive-structured-field"},
			}
			return true
		}
		return len(rules) > 0
	}

	// 2. Scrub raw request/response JSON objects (fail-closed on oversized or invalid JSON).
	if len(ev.Detail.RequestObject) > 0 {
		scrubbed, hit := r.scrubJSON(ev.Detail.RequestObject)
		ev.Detail.RequestObject = scrubbed
		if hit != "" {
			addRule(hit)
		}
	}
	if len(ev.Detail.ResponseObject) > 0 {
		scrubbed, hit := r.scrubJSON(ev.Detail.ResponseObject)
		ev.Detail.ResponseObject = scrubbed
		if hit != "" {
			addRule(hit)
		}
	}

	// 3. Scrub diff summary values.
	for i := range ev.Detail.DiffSummary {
		d := &ev.Detail.DiffSummary[i]
		if r.isSensitiveKey(d.Path) {
			if d.From != nil {
				d.From = r.maskAny(d.From)
				addRule("sensitive-diff-key")
			}
			if d.To != nil {
				d.To = r.maskAny(d.To)
				addRule("sensitive-diff-key")
			}
			continue
		}
		if v, changed := r.scrubValue(d.From); changed {
			d.From = v
			addRule("sensitive-diff-value")
		}
		if v, changed := r.scrubValue(d.To); changed {
			d.To = v
			addRule("sensitive-diff-value")
		}
	}

	// 4. Scrub exec command arguments (e.g. KEY=secret or --token=xxx).
	if len(ev.Detail.ExecCommand) > 0 {
		if r.scrubExecCommand(ev.Detail.ExecCommand) {
			addRule("sensitive-exec-arg")
		}
	}

	// 5. Scrub detail.Message and detail.Extra.
	if ev.Detail.Message != "" {
		if scrubbed, changed := r.scrubMessage(ev.Detail.Message); changed {
			ev.Detail.Message = scrubbed
			addRule("sensitive-message")
		}
	}
	if len(ev.Detail.Extra) > 0 {
		if v, changed := r.scrubMap(ev.Detail.Extra); changed {
			ev.Detail.Extra = v
			addRule("sensitive-extra")
		}
	}
	if r.scrubStructured(ev) {
		addRule("sensitive-structured-field")
	}

	if len(rules) > 0 {
		ev.Detail.Redacted = true
		for _, rule := range rules {
			if !slices.Contains(ev.Detail.RedactionRules, rule) {
				ev.Detail.RedactionRules = append(ev.Detail.RedactionRules, rule)
			}
		}
		return true
	}
	return false
}

func (r *Redactor) scrubJSON(raw json.RawMessage) (json.RawMessage, string) {
	if len(raw) > r.maxPayloadBytes {
		return nil, "payload-size-limit-dropped"
	}
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		// Fail-closed: never retain unparseable raw bytes that might contain secrets.
		return nil, "invalid-json-dropped"
	}
	scrubbed, changed := r.scrubValue(parsed)
	if !changed {
		return raw, ""
	}
	out, err := json.Marshal(scrubbed)
	if err != nil {
		return nil, "marshal-failed-dropped"
	}
	return out, "sensitive-json-field"
}

func (r *Redactor) scrubValue(v any) (any, bool) {
	switch x := v.(type) {
	case map[string]any:
		return r.scrubMap(x)
	case []any:
		changed := false
		out := make([]any, len(x))
		for i, elem := range x {
			nv, c := r.scrubValue(elem)
			out[i] = nv
			if c {
				changed = true
			}
		}
		if !changed {
			return x, false
		}
		return out, true
	case string:
		return r.scrubString(x)
	default:
		return v, false
	}
}

func (r *Redactor) scrubMap(m map[string]any) (map[string]any, bool) {
	changed := false
	out := make(map[string]any, len(m))
	for k, v := range m {
		if r.isSensitiveKey(k) {
			out[k] = r.maskAny(v)
			changed = true
			continue
		}
		nv, c := r.scrubValue(v)
		out[k] = nv
		if c {
			changed = true
		}
	}
	if !changed {
		return m, false
	}
	return out, true
}

func (r *Redactor) scrubExecCommand(cmd []string) bool {
	changed := false
	for i := 0; i < len(cmd); i++ {
		arg := cmd[i]
		// Check KEY=VALUE or --flag=VALUE
		if eq := strings.IndexByte(arg, '='); eq > 0 {
			key := strings.TrimLeft(arg[:eq], "-")
			val := arg[eq+1:]
			if r.isSensitiveKey(key) {
				cmd[i] = arg[:eq+1] + r.maskString(val)
				changed = true
				continue
			}
			if sv, c := r.scrubString(val); c {
				cmd[i] = arg[:eq+1] + sv
				changed = true
				continue
			}
		}
		// Check "--token <next>" / "-p <next>" style pairs
		if strings.HasPrefix(arg, "--") && i+1 < len(cmd) {
			flag := strings.TrimPrefix(arg, "--")
			if r.isSensitiveKey(flag) {
				cmd[i+1] = r.maskString(cmd[i+1])
				changed = true
				i++
				continue
			}
		}
		if arg == "-p" && i+1 < len(cmd) {
			cmd[i+1] = r.maskString(cmd[i+1])
			changed = true
			i++
			continue
		}
		if sv, c := r.scrubString(arg); c {
			cmd[i] = sv
			changed = true
		}
	}
	return changed
}

func (r *Redactor) scrubString(s string) (string, bool) {
	if s == "" {
		return s, false
	}
	trimmed := strings.TrimSpace(s)
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "bearer ") || strings.HasPrefix(lower, "basic ") {
		return r.maskString(trimmed), true
	}
	for _, pref := range scclabsPref {
		if strings.Contains(s, pref) {
			return r.maskString(s), true
		}
	}
	changed := false
	res := s
	if pemPattern.MatchString(res) {
		res = pemPattern.ReplaceAllStringFunc(res, func(m string) string {
			changed = true
			return r.maskString(m)
		})
	}
	if jwtPattern.MatchString(res) {
		res = jwtPattern.ReplaceAllStringFunc(res, func(m string) string {
			changed = true
			return r.maskString(m)
		})
	}
	if awsKeyRegexp.MatchString(res) {
		res = awsKeyRegexp.ReplaceAllStringFunc(res, func(m string) string {
			changed = true
			return r.maskString(m)
		})
	}
	if authHeaderPattern.MatchString(res) {
		res = authHeaderPattern.ReplaceAllStringFunc(res, func(m string) string {
			changed = true
			return r.maskString(m)
		})
	}
	if credentialKVPattern.MatchString(res) {
		res = credentialKVPattern.ReplaceAllStringFunc(res, func(m string) string {
			changed = true
			return r.maskString(m)
		})
	}
	return res, changed
}

func (r *Redactor) scrubMessage(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var parsed any
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
			nv, changed := r.scrubValue(parsed)
			if !changed {
				return s, false
			}
			out, err := json.Marshal(nv)
			if err != nil {
				return r.maskString(s), true
			}
			return string(out), true
		}
	}
	return r.scrubString(s)
}

func (r *Redactor) scrubStructured(ev *event.Event) bool {
	changed := false
	scrub := func(dst *string) {
		if *dst == "" {
			return
		}
		if v, c := r.scrubString(*dst); c {
			*dst = v
			changed = true
		}
	}
	scrubSlice := func(dst []string) {
		for i := range dst {
			if v, c := r.scrubString(dst[i]); c {
				dst[i] = v
				changed = true
			}
		}
	}

	scrub(&ev.CorrelationID)
	scrub(&ev.UpstreamAuditID)
	scrub(&ev.Cluster)
	scrub(&ev.Category)
	scrub(&ev.Action)
	scrub(&ev.Verb)
	scrub(&ev.Source.Component)
	scrub(&ev.Source.Via)
	scrub(&ev.Source.Collector)
	scrub(&ev.Source.Node)
	scrub(&ev.Outcome.Reason)
	scrub(&ev.Actor.Type)
	scrub(&ev.Actor.Subject)
	scrub(&ev.Actor.Principal)
	scrub(&ev.Actor.ImpersonatedBy)
	scrub(&ev.Actor.AuthChannel)
	scrub(&ev.Actor.KeyID)
	scrub(&ev.Actor.SSHKeyFingerprint)
	scrub(&ev.Actor.STSJTI)
	scrub(&ev.Actor.UserAgent)
	scrubSlice(ev.Actor.SourceIPs)
	scrub(&ev.Tenant.Workspace)
	scrub(&ev.Tenant.Namespace)
	scrub(&ev.Tenant.Scope)
	scrub(&ev.Target.APIGroup)
	scrub(&ev.Target.APIVersion)
	scrub(&ev.Target.Resource)
	scrub(&ev.Target.Subresource)
	scrub(&ev.Target.Kind)
	scrub(&ev.Target.Namespace)
	scrub(&ev.Target.Name)
	scrub(&ev.Target.UID)
	scrub(&ev.Target.ResourceVersion)
	if ev.WorkloadRef != nil {
		scrub(&ev.WorkloadRef.APIGroup)
		scrub(&ev.WorkloadRef.Kind)
		scrub(&ev.WorkloadRef.Name)
		scrub(&ev.WorkloadRef.UID)
		scrub(&ev.WorkloadRef.Role)
		scrub(&ev.WorkloadRef.Rank)
		scrub(&ev.WorkloadRef.Replica)
	}
	if ev.Detail != nil {
		scrub(&ev.Detail.Container)
		if ev.Detail.FileOp != nil {
			scrub(&ev.Detail.FileOp.Method)
			scrub(&ev.Detail.FileOp.PVC)
			scrub(&ev.Detail.FileOp.Path)
			scrub(&ev.Detail.FileOp.DestPath)
		}
		if ev.Detail.SSHSession != nil {
			scrub(&ev.Detail.SSHSession.SessionID)
			scrub(&ev.Detail.SSHSession.Gateway)
			scrub(&ev.Detail.SSHSession.Route)
			scrub(&ev.Detail.SSHSession.SSHUser)
			scrub(&ev.Detail.SSHSession.RecordingKey)
			scrub(&ev.Detail.SSHSession.RecordingSHA)
			scrub(&ev.Detail.SSHSession.Format)
		}
		if ev.Detail.HarborOp != nil {
			scrub(&ev.Detail.HarborOp.Project)
			scrub(&ev.Detail.HarborOp.Repository)
			scrub(&ev.Detail.HarborOp.Reference)
			scrub(&ev.Detail.HarborOp.RobotName)
			scrub(&ev.Detail.HarborOp.Access)
		}
	}
	return changed
}

func (r *Redactor) isSensitiveKey(key string) bool {
	k := strings.ToLower(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	// Check the leaf segment of JSON pointer paths like /spec/env/0/HF_TOKEN
	if idx := strings.LastIndexByte(k, '/'); idx >= 0 && idx+1 < len(k) {
		k = k[idx+1:]
	}
	if _, ok := r.sensitiveKeys[k]; ok {
		return true
	}
	for _, frag := range defaultSensitiveKeyFragments {
		if strings.Contains(k, frag) {
			return true
		}
	}
	return false
}

func (r *Redactor) maskAny(v any) string {
	switch x := v.(type) {
	case string:
		return r.maskString(x)
	default:
		b, _ := json.Marshal(x)
		return r.maskString(string(b))
	}
}

func (r *Redactor) maskString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "[REDACTED:sha256:" + hex.EncodeToString(sum[:r.fpBytes]) + "]"
}
