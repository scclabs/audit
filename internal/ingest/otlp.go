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
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/scclabs/audit/pkg/event"
)

// otlpLogsRequest models the standard OTLP/HTTP JSON ExportLogsServiceRequest
// without external protobuf dependencies.
type otlpLogsRequest struct {
	ResourceLogs []struct {
		Resource struct {
			Attributes []otlpKV `json:"attributes"`
		} `json:"resource"`
		ScopeLogs []struct {
			LogRecords []struct {
				TimeUnixNano string   `json:"timeUnixNano"`
				SeverityText string   `json:"severityText"`
				Body         otlpVal  `json:"body"`
				Attributes   []otlpKV `json:"attributes"`
			} `json:"logRecords"`
		} `json:"scopeLogs"`
	} `json:"resourceLogs"`
}

type otlpKV struct {
	Key   string  `json:"key"`
	Value otlpVal `json:"value"`
}

type otlpVal struct {
	StringValue string `json:"stringValue"`
	IntValue    any    `json:"intValue"`
	BoolValue   *bool  `json:"boolValue"`
}

func (p *Pipeline) handleOTLP(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
	var req otlpLogsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"code":"BAD_REQUEST","message":"invalid OTLP JSON ExportLogsServiceRequest"}`, http.StatusBadRequest)
		return
	}

	accepted := 0
	received := 0
	for _, rl := range req.ResourceLogs {
		resAttrs := otlpAttrsToMap(rl.Resource.Attributes)
		resService := firstNonEmpty(resAttrs["service.name"], resAttrs["k8s.container.name"], "otlp-source")
		resNS := resAttrs["k8s.namespace.name"]
		resNode := resAttrs["k8s.node.name"]

		for _, sl := range rl.ScopeLogs {
			for _, lr := range sl.LogRecords {
				received++
				recAttrs := otlpAttrsToMap(lr.Attributes)
				ev, ok := parseOTLPRecord(lr.Body.StringValue, lr.TimeUnixNano, resService, resNS, resNode, recAttrs, p.cfg.Cluster, p.cfg.DropReadOnlySystemTraffic)
				if !ok {
					continue
				}
				if p.Enqueue(ev) {
					accepted++
				}
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"partialSuccess": map[string]int{
			"rejectedLogRecords": received - accepted,
		},
		"accepted": accepted,
		"received": received,
	})
}

func parseOTLPRecord(body, timeUnixNano, resService, resNS, resNode string, attrs map[string]string, cluster string, dropSysRead bool) (event.Event, bool) {
	trimmed := strings.TrimSpace(body)

	// 1. If body is already a canonical audit.scclabs.dev/v1 event, unmarshal directly.
	if strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed, `"schemaVersion"`) {
		var ev event.Event
		if err := json.Unmarshal([]byte(trimmed), &ev); err == nil && ev.Source.Component != "" && ev.Action != "" {
			if ev.Source.Collector == "" {
				ev.Source.Collector = "otlp"
			}
			if ev.Source.Node == "" {
				ev.Source.Node = resNode
			}
			ev.Normalize(cluster)
			return ev, true
		}
	}

	// 2. If body is a raw Kubernetes audit.k8s.io/v1 Event (from control-plane audit.log tailer).
	if strings.HasPrefix(trimmed, "{") && strings.Contains(trimmed, `"auditID"`) && strings.Contains(trimmed, `"verb"`) {
		var k8sEv K8sAuditEvent
		if err := json.Unmarshal([]byte(trimmed), &k8sEv); err == nil && k8sEv.AuditID != "" {
			if !ShouldKeepK8sAuditEvent(&k8sEv, dropSysRead) {
				return event.Event{}, false
			}
			ev := ConvertK8sAuditEvent(&k8sEv, cluster)
			ev.Source.Collector = "otlp-file"
			ev.Source.Node = resNode
			return ev, true
		}
	}

	// 3. Generic structured data-plane audit record (docker-nri, fileserver, gateway-authz, sshgw, observability-gateway).
	ts := time.Now().UTC()
	if ns, err := strconv.ParseInt(timeUnixNano, 10, 64); err == nil && ns > 0 {
		ts = time.Unix(0, ns).UTC()
	}
	component := firstNonEmpty(attrs["audit.component"], attrs["component"], resService)
	category := firstNonEmpty(attrs["audit.category"], attrs["category"], component+".event")
	action := firstNonEmpty(attrs["audit.action"], attrs["action"], "log")
	ns := firstNonEmpty(attrs["audit.namespace"], attrs["k8s.namespace.name"], resNS)
	subject := firstNonEmpty(attrs["audit.actor"], attrs["user"], "unknown")
	httpStatus, _ := strconv.Atoi(attrs["http.status_code"])

	ev := event.Event{
		SchemaVersion: event.SchemaVersion,
		CorrelationID: attrs["audit.correlation_id"],
		Timestamp:     ts,
		Cluster:       cluster,
		Source: event.Source{
			Component: component,
			Collector: "otlp",
			Node:      resNode,
		},
		Category: category,
		Action:   action,
		Verb:     attrs["audit.verb"],
		Outcome: event.Outcome{
			HTTPStatus: httpStatus,
			Reason:     attrs["audit.reason"],
		},
		Actor: event.Actor{
			Subject:           subject,
			Principal:         firstNonEmpty(attrs["audit.principal"], subject),
			SSHKeyFingerprint: attrs["ssh.key_fingerprint"],
			STSJTI:            attrs["sts.jti"],
		},
		Tenant: event.Tenant{Namespace: ns},
		Target: event.Target{
			Resource:  attrs["target.resource"],
			Kind:      attrs["target.kind"],
			Namespace: ns,
			Name:      firstNonEmpty(attrs["target.name"], attrs["k8s.pod.name"]),
		},
		Detail: &event.Detail{
			Message: trimmed,
		},
	}
	if ip := attrs["client.address"]; ip != "" {
		ev.Actor.SourceIPs = []string{ip}
	}
	ev.Normalize(cluster)
	return ev, true
}

func otlpAttrsToMap(kvs []otlpKV) map[string]string {
	m := make(map[string]string, len(kvs))
	for _, kv := range kvs {
		if kv.Value.StringValue != "" {
			m[kv.Key] = kv.Value.StringValue
		} else if kv.Value.IntValue != nil {
			switch v := kv.Value.IntValue.(type) {
			case string:
				m[kv.Key] = v
			case float64:
				m[kv.Key] = strconv.FormatInt(int64(v), 10)
			}
		} else if kv.Value.BoolValue != nil {
			m[kv.Key] = strconv.FormatBool(*kv.Value.BoolValue)
		}
	}
	return m
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
