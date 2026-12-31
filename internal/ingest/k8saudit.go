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
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/scclabs/audit/pkg/event"
)

// K8sAuditEventList matches Kubernetes audit.k8s.io/v1 EventList without pulling
// in the heavy k8s.io/apiserver dependency tree.
type K8sAuditEventList struct {
	Kind       string          `json:"kind"`
	APIVersion string          `json:"apiVersion"`
	Items      []K8sAuditEvent `json:"items"`
}

// K8sAuditEvent matches Kubernetes audit.k8s.io/v1 Event.
type K8sAuditEvent struct {
	Level                    string            `json:"level"`
	AuditID                  string            `json:"auditID"`
	Stage                    string            `json:"stage"`
	RequestURI               string            `json:"requestURI"`
	Verb                     string            `json:"verb"`
	User                     K8sUserInfo       `json:"user"`
	ImpersonatedUser         *K8sUserInfo      `json:"impersonatedUser,omitempty"`
	SourceIPs                []string          `json:"sourceIPs,omitempty"`
	UserAgent                string            `json:"userAgent,omitempty"`
	ObjectRef                *K8sObjectRef     `json:"objectRef,omitempty"`
	ResponseStatus           *K8sStatus        `json:"responseStatus,omitempty"`
	RequestObject            json.RawMessage   `json:"requestObject,omitempty"`
	ResponseObject           json.RawMessage   `json:"responseObject,omitempty"`
	RequestReceivedTimestamp time.Time         `json:"requestReceivedTimestamp"`
	StageTimestamp           time.Time         `json:"stageTimestamp"`
	Annotations              map[string]string `json:"annotations,omitempty"`
}

type K8sUserInfo struct {
	Username string              `json:"username"`
	UID      string              `json:"uid,omitempty"`
	Groups   []string            `json:"groups,omitempty"`
	Extra    map[string][]string `json:"extra,omitempty"`
}

type K8sObjectRef struct {
	Resource        string `json:"resource,omitempty"`
	Namespace       string `json:"namespace,omitempty"`
	Name            string `json:"name,omitempty"`
	UID             string `json:"uid,omitempty"`
	APIGroup        string `json:"apiGroup,omitempty"`
	APIVersion      string `json:"apiVersion,omitempty"`
	ResourceVersion string `json:"resourceVersion,omitempty"`
	Subresource     string `json:"subresource,omitempty"`
}

type K8sStatus struct {
	Status  string `json:"status,omitempty"`
	Message string `json:"message,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Code    int    `json:"code,omitempty"`
}

// ShouldKeepK8sAuditEvent applies KubePort's two-level noise filter:
// drops high-frequency system read/heartbeat noise while always retaining
// denials (401/403/422), interactive subresources (exec/attach/portforward/token),
// all *.scclabs.dev writes, and tenant/human actions.
func ShouldKeepK8sAuditEvent(in *K8sAuditEvent, dropReadOnlySystem bool) bool {
	if in == nil {
		return false
	}
	// Only process terminal stages to avoid duplicate RequestReceived + ResponseComplete records.
	if in.Stage != "" && in.Stage != "ResponseComplete" && in.Stage != "Panic" && in.Stage != "ResponseStarted" {
		return false
	}
	if in.Stage == "ResponseStarted" {
		// Only keep ResponseStarted for streaming interactive subresources like pods/exec.
		if in.ObjectRef == nil || (in.ObjectRef.Subresource != "exec" && in.ObjectRef.Subresource != "attach" && in.ObjectRef.Subresource != "portforward") {
			return false
		}
	}

	// Always retain authn/authz/admission denials.
	if in.ResponseStatus != nil {
		code := in.ResponseStatus.Code
		if code == 401 || code == 403 || code == 422 {
			return true
		}
	}

	// Drop health probes and discovery endpoints.
	if strings.HasPrefix(in.RequestURI, "/healthz") ||
		strings.HasPrefix(in.RequestURI, "/readyz") ||
		strings.HasPrefix(in.RequestURI, "/livez") ||
		strings.HasPrefix(in.RequestURI, "/metrics") {
		return false
	}

	if !dropReadOnlySystem {
		return true
	}

	// Drop noisy lease heartbeats and endpoint churn from system components.
	if in.ObjectRef != nil {
		if in.ObjectRef.Resource == "leases" && in.ObjectRef.APIGroup == "coordination.k8s.io" {
			return false
		}
		if (in.ObjectRef.Resource == "tokenreviews" ||
			in.ObjectRef.Resource == "subjectaccessreviews" ||
			in.ObjectRef.Resource == "selfsubjectaccessreviews" ||
			in.ObjectRef.Resource == "localsubjectaccessreviews") && in.Verb == "create" {
			return false
		}
		// Always keep interactive subresources and token requests.
		switch in.ObjectRef.Subresource {
		case "exec", "attach", "portforward", "ephemeralcontainers", "token":
			return true
		}
	}

	isRead := in.Verb == "get" || in.Verb == "list" || in.Verb == "watch"
	isSystemUser := strings.HasPrefix(in.User.Username, "system:kube-") ||
		strings.HasPrefix(in.User.Username, "system:node:") ||
		in.User.Username == "system:apiserver"
	if isRead && isSystemUser && in.ImpersonatedUser == nil {
		return false
	}
	// Drop controller read-only informer traffic unless it's a Secret read by a non-system user.
	if isRead && strings.HasPrefix(in.User.Username, "system:serviceaccount:") &&
		!strings.HasPrefix(in.User.Username, "system:serviceaccount:workspace-accounts:") &&
		!strings.HasPrefix(in.User.Username, "system:serviceaccount:workspace-managers:") &&
		in.ImpersonatedUser == nil {
		return false
	}
	return true
}

// ConvertK8sAuditEvent normalizes an audit.k8s.io/v1 Event into a canonical event.Event.
func ConvertK8sAuditEvent(in *K8sAuditEvent, cluster string) event.Event {
	ts := in.StageTimestamp
	if ts.IsZero() {
		ts = in.RequestReceivedTimestamp
	}
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	var latencyMs int64
	if !in.RequestReceivedTimestamp.IsZero() && !in.StageTimestamp.IsZero() {
		latencyMs = in.StageTimestamp.Sub(in.RequestReceivedTimestamp).Milliseconds()
	}

	actor := event.Actor{
		Principal: in.User.Username,
		Subject:   in.User.Username,
		SourceIPs: in.SourceIPs,
		UserAgent: in.UserAgent,
	}
	via := ""
	if in.ImpersonatedUser != nil && in.ImpersonatedUser.Username != "" {
		actor.ImpersonatedBy = in.User.Username
		actor.Principal = in.ImpersonatedUser.Username
		actor.Subject = in.ImpersonatedUser.Username
		actor.Role = roleFromGroups(in.ImpersonatedUser.Groups)
		if strings.Contains(in.User.Username, "kp-apiserver") {
			via = "kp-apiserver"
		}
	}

	var target event.Target
	if in.ObjectRef != nil {
		target = event.Target{
			APIGroup:        in.ObjectRef.APIGroup,
			APIVersion:      in.ObjectRef.APIVersion,
			Resource:        in.ObjectRef.Resource,
			Subresource:     in.ObjectRef.Subresource,
			Namespace:       in.ObjectRef.Namespace,
			Name:            in.ObjectRef.Name,
			UID:             in.ObjectRef.UID,
			ResourceVersion: in.ObjectRef.ResourceVersion,
		}
	}

	statusCode := 200
	reason := ""
	if in.ResponseStatus != nil {
		if in.ResponseStatus.Code > 0 {
			statusCode = in.ResponseStatus.Code
		}
		reason = in.ResponseStatus.Reason
		if reason == "" {
			reason = in.ResponseStatus.Message
		}
	}

	detail := &event.Detail{
		RequestObject:  in.RequestObject,
		ResponseObject: in.ResponseObject,
	}
	if target.Subresource == "exec" || target.Subresource == "attach" {
		cmd, container := parseExecQuery(in.RequestURI)
		detail.ExecCommand = cmd
		detail.Container = container
	}

	corrID := in.AuditID
	if in.ImpersonatedUser != nil {
		if ids := in.ImpersonatedUser.Extra["request-id"]; len(ids) > 0 && ids[0] != "" {
			corrID = ids[0]
		}
	}

	action := target.Resource
	if target.Subresource != "" {
		action += "/" + target.Subresource
	}
	if action == "" {
		action = in.RequestURI
	}
	action = action + "." + in.Verb

	category := classifyK8sCategory(&target, in.Verb, statusCode)

	ev := event.Event{
		SchemaVersion:   event.SchemaVersion,
		CorrelationID:   corrID,
		UpstreamAuditID: in.AuditID,
		Timestamp:       ts.UTC(),
		Cluster:         cluster,
		Source: event.Source{
			Component: "kube-apiserver",
			Via:       via,
			Collector: "webhook",
		},
		Category: category,
		Action:   action,
		Verb:     in.Verb,
		Outcome: event.Outcome{
			HTTPStatus: statusCode,
			Reason:     reason,
			LatencyMs:  latencyMs,
		},
		Actor:  actor,
		Tenant: event.Tenant{Namespace: target.Namespace},
		Target: target,
		Detail: detail,
	}
	ev.Normalize(cluster)
	return ev
}

func roleFromGroups(groups []string) event.Role {
	hasAdmin, hasView, hasMember := false, false, false
	for _, g := range groups {
		switch {
		case strings.HasPrefix(g, "kubeport:ns-admin:"):
			hasAdmin = true
		case strings.HasPrefix(g, "kubeport:ns-view:"):
			hasView = true
		case strings.HasPrefix(g, "kubeport:ns:"):
			hasMember = true
		}
	}
	switch {
	case hasAdmin:
		return event.RoleWorkspaceAdmin
	case hasMember:
		return event.RoleWorkspaceMember
	case hasView:
		return event.RoleWorkspaceViewer
	default:
		return ""
	}
}

func parseExecQuery(rawURI string) (command []string, container string) {
	u, err := url.Parse(rawURI)
	if err != nil {
		return nil, ""
	}
	q := u.Query()
	return q["command"], q.Get("container")
}

func classifyK8sCategory(target *event.Target, verb string, status int) string {
	if status == 401 || status == 403 || status == 422 {
		return "security.denied"
	}
	if target.Subresource == "exec" || target.Subresource == "attach" || target.Subresource == "portforward" {
		return "workload." + target.Subresource
	}
	if target.Resource == "secrets" || target.Subresource == "token" {
		return "security.credential"
	}
	if strings.HasSuffix(target.APIGroup, ".scclabs.dev") {
		if verb == "get" || verb == "list" || verb == "watch" {
			return "kubeport.read"
		}
		return "kubeport.write"
	}
	if verb == "get" || verb == "list" || verb == "watch" {
		return "k8s.read"
	}
	return "k8s.write"
}
