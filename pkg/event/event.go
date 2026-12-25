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

// Package event defines the zero-dependency canonical audit event schema
// (audit.scclabs.dev/v1) shared across KubePort components, audit-ingestor,
// audit-gateway, and kubectl-audit.
package event

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const SchemaVersion = "audit.scclabs.dev/v1"

// Role aligns with KubePort's four-tier platform identity model plus controller/system.
type Role string

const (
	RoleClusterAdmin    Role = "cluster-admin"
	RoleWorkspaceAdmin  Role = "workspace-admin"
	RoleWorkspaceMember Role = "workspace-member"
	RoleWorkspaceViewer Role = "workspace-viewer"
	RoleController      Role = "controller"
	RoleSystem          Role = "system"
)

// OutcomeResult classifies the security/operational result of an audited action.
type OutcomeResult string

const (
	OutcomeSuccess OutcomeResult = "Success"
	OutcomeDenied  OutcomeResult = "Denied"
	OutcomeFailure OutcomeResult = "Failure"
)

// Severity classifies event importance for alerting and triage.
type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Event is the canonical immutable audit log record.
type Event struct {
	SchemaVersion   string     `json:"schemaVersion"`
	EventID         string     `json:"eventId"`
	CorrelationID   string     `json:"correlationId,omitempty"`
	UpstreamAuditID string     `json:"upstreamAuditId,omitempty"`
	Timestamp       time.Time  `json:"timestamp"`
	Cluster         string     `json:"cluster,omitempty"`
	Source          Source     `json:"source"`
	Category        string     `json:"category"`
	Action          string     `json:"action"`
	Verb            string     `json:"verb,omitempty"`
	Severity        Severity   `json:"severity,omitempty"`
	Outcome         Outcome    `json:"outcome"`
	Actor           Actor      `json:"actor"`
	Tenant          Tenant     `json:"tenant"`
	Target          Target     `json:"target,omitempty"`
	WorkloadRef     *Workload  `json:"workloadRef,omitempty"`
	Detail          *Detail    `json:"detail,omitempty"`
	Integrity       *Integrity `json:"integrity,omitempty"`
}

// Source identifies where and how the event was captured.
type Source struct {
	Component string `json:"component"`
	Via       string `json:"via,omitempty"`
	Collector string `json:"collector,omitempty"`
	Node      string `json:"node,omitempty"`
}

// Outcome records the execution status and latency.
type Outcome struct {
	Result     OutcomeResult `json:"result"`
	HTTPStatus int           `json:"httpStatus,omitempty"`
	Reason     string        `json:"reason,omitempty"`
	LatencyMs  int64         `json:"latencyMs,omitempty"`
}

// Actor captures the normalized identity performing the action.
type Actor struct {
	Type              string   `json:"type,omitempty"` // human | api_key | service_account | operator | system | anonymous
	Subject           string   `json:"subject"`
	Principal         string   `json:"principal,omitempty"`
	ImpersonatedBy    string   `json:"impersonatedBy,omitempty"`
	Role              Role     `json:"role,omitempty"`
	AuthChannel       string   `json:"authChannel,omitempty"`
	KeyID             string   `json:"keyId,omitempty"`
	SSHKeyFingerprint string   `json:"sshKeyFingerprint,omitempty"`
	STSJTI            string   `json:"stsJti,omitempty"`
	SourceIPs         []string `json:"sourceIPs,omitempty"`
	UserAgent         string   `json:"userAgent,omitempty"`
}

// Tenant captures multi-tenant isolation boundaries.
type Tenant struct {
	Workspace string `json:"workspace,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Scope     string `json:"scope,omitempty"` // Namespaced | Cluster
}

// Target identifies the Kubernetes or platform resource affected.
type Target struct {
	APIGroup        string `json:"apiGroup,omitempty"`
	APIVersion      string `json:"apiVersion,omitempty"`
	Resource        string `json:"resource,omitempty"`
	Subresource     string `json:"subresource,omitempty"`
	Kind            string `json:"kind,omitempty"`
	Namespace       string `json:"namespace,omitempty"`
	Name            string `json:"name,omitempty"`
	UID             string `json:"uid,omitempty"`
	ResourceVersion string `json:"resourceVersion,omitempty"`
}

// Workload records the 8-hop resolved root workload (e.g. DevBox, TrainTask, InferenceService).
type Workload struct {
	APIGroup string `json:"apiGroup,omitempty"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	UID      string `json:"uid,omitempty"`
	Role     string `json:"role,omitempty"`
	Rank     string `json:"rank,omitempty"`
	Replica  string `json:"replica,omitempty"`
}

// Detail holds sanitized action-specific metadata and compact change diffs.
type Detail struct {
	ExecCommand    []string        `json:"execCommand,omitempty"`
	Container      string          `json:"container,omitempty"`
	DiffSummary    []FieldDiff     `json:"diffSummary,omitempty"`
	RequestObject  json.RawMessage `json:"requestObject,omitempty"`
	ResponseObject json.RawMessage `json:"responseObject,omitempty"`
	FileOp         *FileOpDetail   `json:"fileOp,omitempty"`
	SSHSession     *SSHDetail      `json:"sshSession,omitempty"`
	HarborOp       *HarborDetail   `json:"harborOp,omitempty"`
	Message        string          `json:"message,omitempty"`
	Extra          map[string]any  `json:"extra,omitempty"`
	Redacted       bool            `json:"redacted,omitempty"`
	RedactionRules []string        `json:"redactionRules,omitempty"`
}

// FieldDiff represents a compact RFC 6902-style field delta.
type FieldDiff struct {
	Op   string `json:"op"` // add | replace | remove
	Path string `json:"path"`
	From any    `json:"from,omitempty"`
	To   any    `json:"to,omitempty"`
}

// FileOpDetail records fileserver WebDAV mutations.
type FileOpDetail struct {
	Method   string `json:"method"`
	PVC      string `json:"pvc,omitempty"`
	Path     string `json:"path"`
	DestPath string `json:"destPath,omitempty"`
	Bytes    int64  `json:"bytes,omitempty"`
}

// SSHDetail records sshgw connection, ACL, and asciicast recording metadata.
type SSHDetail struct {
	SessionID     string `json:"sessionId,omitempty"`
	Gateway       string `json:"gateway,omitempty"`
	Route         string `json:"route,omitempty"`
	SSHUser       string `json:"sshUser,omitempty"`
	RecordingKey  string `json:"recordingKey,omitempty"`
	RecordingSHA  string `json:"recordingSha256,omitempty"`
	Format        string `json:"format,omitempty"`
	DurationMs    int64  `json:"durationMs,omitempty"`
	BytesSent     int64  `json:"bytesSent,omitempty"`
	BytesReceived int64  `json:"bytesReceived,omitempty"`
}

// HarborDetail records kp-apiserver stateless Harbor proxy mutations.
type HarborDetail struct {
	Project    string `json:"project,omitempty"`
	Repository string `json:"repository,omitempty"`
	Reference  string `json:"reference,omitempty"`
	RobotName  string `json:"robotName,omitempty"`
	RobotID    int64  `json:"robotId,omitempty"`
	Access     string `json:"access,omitempty"`
}

// Integrity binds the event into a per-shard UTC-hour HMAC-SHA256 hash chain.
type Integrity struct {
	WindowHour string `json:"windowHour"`
	Shard      int    `json:"shard"`
	Seq        uint64 `json:"seq"`
	PrevHash   string `json:"prevHash"`
	EventHash  string `json:"eventHash"`
}

// Batch is the wire envelope for POST /ingest/v1/events.
type Batch struct {
	Events []Event `json:"events"`
}

// NewEventID generates a time-ordered UUIDv7 string using crypto/rand.
func NewEventID() string {
	var b [16]byte
	ms := uint64(time.Now().UTC().UnixMilli())
	b[0] = byte(ms >> 40)
	b[1] = byte(ms >> 32)
	b[2] = byte(ms >> 24)
	b[3] = byte(ms >> 16)
	b[4] = byte(ms >> 8)
	b[5] = byte(ms)
	if _, err := rand.Read(b[6:]); err != nil {
		// Fail closed to a non-zero, time-mixed fallback if the entropy source fails.
		now := uint64(time.Now().UTC().UnixNano())
		binary.BigEndian.PutUint64(b[8:], now)
	}
	b[6] = (b[6] & 0x0f) | 0x70 // version 7
	b[8] = (b[8] & 0x3f) | 0x80 // variant RFC 4122
	var buf [36]byte
	hex.Encode(buf[0:8], b[0:4])
	buf[8] = '-'
	hex.Encode(buf[9:13], b[4:6])
	buf[13] = '-'
	hex.Encode(buf[14:18], b[6:8])
	buf[18] = '-'
	hex.Encode(buf[19:23], b[8:10])
	buf[23] = '-'
	hex.Encode(buf[24:36], b[10:16])
	return string(buf[:])
}

// Normalize fills mandatory defaults (schemaVersion, eventId, timestamp, scope, severity).
func (e *Event) Normalize(cluster string) {
	if e.SchemaVersion == "" {
		e.SchemaVersion = SchemaVersion
	}
	if e.EventID == "" {
		e.EventID = NewEventID()
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	} else {
		e.Timestamp = e.Timestamp.UTC()
	}
	if e.Cluster == "" && cluster != "" {
		e.Cluster = cluster
	}
	if e.Tenant.Namespace == "" && e.Target.Namespace != "" {
		e.Tenant.Namespace = e.Target.Namespace
	}
	if e.Tenant.Scope == "" {
		if e.Tenant.Namespace != "" {
			e.Tenant.Scope = "Namespaced"
		} else {
			e.Tenant.Scope = "Cluster"
		}
	}
	if e.Outcome.Result == "" {
		switch {
		case e.Outcome.HTTPStatus == 401 || e.Outcome.HTTPStatus == 403 || e.Outcome.HTTPStatus == 422 || e.Outcome.HTTPStatus == 429:
			e.Outcome.Result = OutcomeDenied
		case e.Outcome.HTTPStatus >= 400:
			e.Outcome.Result = OutcomeFailure
		default:
			e.Outcome.Result = OutcomeSuccess
		}
	}
	if e.Severity == "" {
		e.Severity = inferSeverity(e)
	}
	if e.Actor.Subject == "" {
		if e.Actor.Principal != "" {
			e.Actor.Subject = e.Actor.Principal
		} else {
			e.Actor.Subject = "anonymous"
		}
	}
}

func inferSeverity(e *Event) Severity {
	if e.Outcome.Result == OutcomeDenied {
		return SeverityHigh
	}
	switch {
	case strings.HasPrefix(e.Category, "workload.exec"),
		e.Target.Subresource == "exec",
		e.Target.Subresource == "attach",
		e.Target.Subresource == "portforward",
		e.Target.Subresource == "ephemeralcontainers",
		e.Target.Resource == "secrets",
		e.Category == "ssh.recording",
		e.Category == "volume.purge":
		return SeverityHigh
	case e.Verb == "delete" || e.Verb == "deletecollection":
		return SeverityMedium
	default:
		return SeverityLow
	}
}

// Validate verifies required structural invariants before ingestion.
func (e *Event) Validate() error {
	if strings.TrimSpace(e.Source.Component) == "" {
		return errors.New("event: source.component is required")
	}
	if strings.TrimSpace(e.Category) == "" {
		return errors.New("event: category is required")
	}
	if strings.TrimSpace(e.Action) == "" {
		return errors.New("event: action is required")
	}
	if e.Timestamp.IsZero() {
		return errors.New("event: timestamp is required")
	}
	return nil
}

// CanonicalBytes serializes the event deterministically without the Integrity
// block so HMAC-SHA256 hash chains remain reproducible across verifiers.
func (e *Event) CanonicalBytes() ([]byte, error) {
	cp := *e
	cp.Integrity = nil
	cp.Timestamp = cp.Timestamp.UTC().Truncate(time.Microsecond)
	data, err := json.Marshal(&cp)
	if err != nil {
		return nil, fmt.Errorf("event: canonical marshal: %w", err)
	}
	return data, nil
}

// DedupKey returns a stable deduplication key when upstreamAuditId is present.
func (e *Event) DedupKey() string {
	if e.UpstreamAuditID != "" {
		return e.Source.Component + ":" + e.UpstreamAuditID
	}
	return e.EventID
}

// FNV1a64 computes a zero-allocation 64-bit FNV-1a hash for deterministic sharding.
func FNV1a64(s string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return h
}

// EncodeUint64LE is a helper for deterministic hash inputs.
func EncodeUint64LE(v uint64) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return b[:]
}
