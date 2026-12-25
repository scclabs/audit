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

package v1alpha1

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// MemberVisibility controls what non-admin namespace members may query via audit-gateway.
type MemberVisibility string

const (
	MemberVisibilityNone                 MemberVisibility = "None"
	MemberVisibilitySelfOnly             MemberVisibility = "SelfOnly"
	MemberVisibilityNamespaceOperational MemberVisibility = "NamespaceOperational"
)

// CredentialHashEntry stores a single SHA-256 credential digest verified by audit-gateway
// without needing Kubernetes Secret read permissions.
type CredentialHashEntry struct {
	KeyID     string       `json:"keyID,omitempty"`
	Hash      string       `json:"hash"`
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`
}

// QueryLimits bounds per-tenant or per-view query rate and time span.
type QueryLimits struct {
	QPS           int32  `json:"qps,omitempty"`
	Burst         int32  `json:"burst,omitempty"`
	MaxConcurrent int32  `json:"maxConcurrent,omitempty"`
	MaxRange      string `json:"maxRange,omitempty"`
}

// ExtraCredentialSpec defines an additional independently revocable read-only credential.
type ExtraCredentialSpec struct {
	Name      string       `json:"name"`
	RotateID  string       `json:"rotateID,omitempty"`
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`
}

// ExtraCredentialStatus reports the provisioned state of an extra credential.
type ExtraCredentialStatus struct {
	Name           string       `json:"name"`
	SecretName     string       `json:"secretName"`
	ActiveRotateID string       `json:"activeRotateID,omitempty"`
	LastRotatedAt  *metav1.Time `json:"lastRotatedAt,omitempty"`
	ExpiresAt      *metav1.Time `json:"expiresAt,omitempty"`
}

// AuditTenant is the per-namespace singleton (metadata.name == "default") that
// provisions namespace-scoped audit query credentials, visibility rules, and limits.
type AuditTenant struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              AuditTenantSpec   `json:"spec,omitempty"`
	Status            AuditTenantStatus `json:"status,omitempty"`
}

type AuditTenantSpec struct {
	Suspend                   bool                  `json:"suspend,omitempty"`
	MemberVisibility          MemberVisibility      `json:"memberVisibility,omitempty"`
	AllowSSHRecordingPlayback bool                  `json:"allowSSHRecordingPlayback,omitempty"`
	RotateID                  string                `json:"rotateID,omitempty"`
	ExtraCredentials          []ExtraCredentialSpec `json:"extraCredentials,omitempty"`
	Limits                    *QueryLimits          `json:"limits,omitempty"`
}

type AuditTenantStatus struct {
	Phase                string                  `json:"phase,omitempty"` // Provisioning | Ready | Suspended | Failed
	AuditURL             string                  `json:"auditURL,omitempty"`
	CredentialsSecret    string                  `json:"credentialsSecret,omitempty"`
	ActiveRotateID       string                  `json:"activeRotateID,omitempty"`
	LastRotatedAt        *metav1.Time            `json:"lastRotatedAt,omitempty"`
	UserCredentialHashes []CredentialHashEntry   `json:"userCredentialHashes,omitempty"`
	ExtraCredentials     []ExtraCredentialStatus `json:"extraCredentials,omitempty"`
	ObservedGeneration   int64                   `json:"observedGeneration,omitempty"`
	Conditions           []metav1.Condition      `json:"conditions,omitempty"`
}

// AuditView provisions a platform-controlled multi-namespace read-only compliance view.
type AuditView struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              AuditViewSpec   `json:"spec,omitempty"`
	Status            AuditViewStatus `json:"status,omitempty"`
}

type AuditViewSpec struct {
	Namespaces                []string              `json:"namespaces,omitempty"`
	NamespaceSelector         *metav1.LabelSelector `json:"namespaceSelector,omitempty"`
	ExcludeNamespaces         []string              `json:"excludeNamespaces,omitempty"`
	AllowSSHRecordingPlayback bool                  `json:"allowSSHRecordingPlayback,omitempty"`
	Suspend                   bool                  `json:"suspend,omitempty"`
	RotateID                  string                `json:"rotateID,omitempty"`
	Limits                    *QueryLimits          `json:"limits,omitempty"`
}

type AuditViewStatus struct {
	Phase                string                `json:"phase,omitempty"`
	AuditURL             string                `json:"auditURL,omitempty"`
	CredentialsSecret    string                `json:"credentialsSecret,omitempty"`
	ActiveRotateID       string                `json:"activeRotateID,omitempty"`
	ResolvedNamespaces   []string              `json:"resolvedNamespaces,omitempty"`
	UserCredentialHashes []CredentialHashEntry `json:"userCredentialHashes,omitempty"`
	ObservedGeneration   int64                 `json:"observedGeneration,omitempty"`
	Conditions           []metav1.Condition    `json:"conditions,omitempty"`
}

// AuditPolicy configures cluster-wide ingestion filtering, redaction, retention, and sink routing.
type AuditPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              AuditPolicySpec   `json:"spec,omitempty"`
	Status            AuditPolicyStatus `json:"status,omitempty"`
}

type AuditPolicySpec struct {
	Paused    bool                 `json:"paused,omitempty"`
	Sources   AuditSourcesSpec     `json:"sources,omitempty"`
	Redaction AuditRedactionSpec   `json:"redaction,omitempty"`
	Retention AuditRetentionSpec   `json:"retention,omitempty"`
	Sinks     AuditPolicySinksSpec `json:"sinks,omitempty"`
}

type AuditSourcesSpec struct {
	KubernetesAudit    K8sAuditSourceSpec     `json:"kubernetesAudit,omitempty"`
	KubePortComponents KubePortSourceSpec     `json:"kubeportComponents,omitempty"`
	SSHRecording       SSHRecordingSourceSpec `json:"sshSessionRecording,omitempty"`
}

type K8sAuditSourceSpec struct {
	Enabled                   bool     `json:"enabled,omitempty"`
	DropReadOnlySystemTraffic bool     `json:"dropReadOnlySystemTraffic,omitempty"`
	CaptureSubresources       []string `json:"captureSubresources,omitempty"`
	CaptureAdmissionDenials   bool     `json:"captureAdmissionDenials,omitempty"`
}

type KubePortSourceSpec struct {
	Enabled              bool     `json:"enabled,omitempty"`
	CaptureK8sEventsFrom []string `json:"captureK8sEventsFrom,omitempty"`
}

type SSHRecordingSourceSpec struct {
	Enabled        bool   `json:"enabled,omitempty"`
	ArchiveSinkRef string `json:"archiveSinkRef,omitempty"`
}

type AuditRedactionSpec struct {
	Mode                       string   `json:"mode,omitempty"` // Strict
	ExtraSensitiveKeys         []string `json:"extraSensitiveKeys,omitempty"`
	KeepFingerprintPrefixBytes int      `json:"keepFingerprintPrefixBytes,omitempty"`
}

type AuditRetentionSpec struct {
	HotSearchDays int32 `json:"hotSearchDays,omitempty"`
	ArchiveDays   int32 `json:"archiveDays,omitempty"`
}

type AuditPolicySinksSpec struct {
	PrimaryStoreRef string   `json:"primaryStoreRef,omitempty"`
	ExportSinkRefs  []string `json:"exportSinkRefs,omitempty"`
}

type AuditPolicyStatus struct {
	ObservedGeneration int64              `json:"observedGeneration,omitempty"`
	Conditions         []metav1.Condition `json:"conditions,omitempty"`
}

// AuditSink defines a hot query backend or zero-trust external compliance sink.
type AuditSink struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              AuditSinkSpec   `json:"spec,omitempty"`
	Status            AuditSinkStatus `json:"status,omitempty"`
}

type AuditSinkSpec struct {
	Type               string          `json:"type"` // VictoriaLogs | ClickHouse | S3 | Kafka | OTLP | Webhook | File
	Format             string          `json:"format,omitempty"`
	Compression        string          `json:"compression,omitempty"`
	EmitWindowManifest bool            `json:"emitWindowManifest,omitempty"`
	Endpoint           string          `json:"endpoint,omitempty"`
	SecretRef          *LocalSecretRef `json:"secretRef,omitempty"`
	CASecretRef        *LocalSecretRef `json:"caSecretRef,omitempty"`
	S3                 *S3SinkSpec     `json:"s3,omitempty"`
}

type LocalSecretRef struct {
	Name string `json:"name"`
}

type S3SinkSpec struct {
	Endpoint             string          `json:"endpoint"`
	Bucket               string          `json:"bucket"`
	Prefix               string          `json:"prefix,omitempty"`
	Region               string          `json:"region,omitempty"`
	ObjectLockMode       string          `json:"objectLockMode,omitempty"` // COMPLIANCE | GOVERNANCE | None
	ObjectLockRetainDays int32           `json:"objectLockRetainDays,omitempty"`
	SecretRef            *LocalSecretRef `json:"secretRef,omitempty"`
	CASecretRef          *LocalSecretRef `json:"caSecretRef,omitempty"`
}

type AuditSinkStatus struct {
	Phase              string             `json:"phase,omitempty"`
	ObservedGeneration int64              `json:"observedGeneration,omitempty"`
	Conditions         []metav1.Condition `json:"conditions,omitempty"`
}

// AuditExportJob requests an asynchronous compliance forensic export for a time range.
type AuditExportJob struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              AuditExportJobSpec   `json:"spec,omitempty"`
	Status            AuditExportJobStatus `json:"status,omitempty"`
}

type AuditExportJobSpec struct {
	From     metav1.Time `json:"from"`
	To       metav1.Time `json:"to"`
	Format   string      `json:"format,omitempty"` // jsonl | parquet | csv
	SinkRef  string      `json:"sinkRef,omitempty"`
	Category string      `json:"category,omitempty"`
	Actor    string      `json:"actor,omitempty"`
}

type AuditExportJobStatus struct {
	Phase       string             `json:"phase,omitempty"` // Pending | Running | Completed | Failed
	RecordCount int64              `json:"recordCount,omitempty"`
	ArtifactURI string             `json:"artifactURI,omitempty"`
	ArtifactSHA string             `json:"artifactSha256,omitempty"`
	CompletedAt *metav1.Time       `json:"completedAt,omitempty"`
	Conditions  []metav1.Condition `json:"conditions,omitempty"`
}
