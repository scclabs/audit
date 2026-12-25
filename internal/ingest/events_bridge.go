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
	"log/slog"
	"strings"
	"time"

	eventsv1 "k8s.io/api/events/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/scclabs/audit/pkg/event"
)

// DefaultKubePortEventComponents lists the 13 KubePort operators whose governance
// and security Kubernetes Events are promoted into durable audit records.
var DefaultKubePortEventComponents = []string{
	"workspace",
	"observability",
	"metering",
	"devbox",
	"training",
	"infersvc",
	"sshgw",
	"fileserver",
	"voltrash",
	"imgbuild",
	"modelhub",
	"datadock",
	"nodehealth",
}

// K8sEventsBridge watches events.k8s.io/v1 from allowlisted KubePort operators
// and forwards them to the audit Pipeline (zero Go-module coupling to operators).
type K8sEventsBridge struct {
	cs      kubernetes.Interface
	pipe    *Pipeline
	cluster string
	allowed map[string]struct{}
	log     *slog.Logger
}

func NewK8sEventsBridge(cs kubernetes.Interface, pipe *Pipeline, cluster string, components []string, log *slog.Logger) *K8sEventsBridge {
	if len(components) == 0 {
		components = DefaultKubePortEventComponents
	}
	allowed := make(map[string]struct{}, len(components))
	for _, c := range components {
		allowed[strings.ToLower(strings.TrimSpace(c))] = struct{}{}
	}
	if log == nil {
		log = slog.Default()
	}
	return &K8sEventsBridge{
		cs:      cs,
		pipe:    pipe,
		cluster: cluster,
		allowed: allowed,
		log:     log,
	}
}

// Run watches Kubernetes events until ctx is canceled.
func (b *K8sEventsBridge) Run(ctx context.Context) {
	if b.cs == nil || b.pipe == nil {
		return
	}
	for {
		if ctx.Err() != nil {
			return
		}
		w, err := b.cs.EventsV1().Events(metav1.NamespaceAll).Watch(ctx, metav1.ListOptions{})
		if err != nil {
			b.log.Warn("k8s events watch failed, retrying", "err", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
				continue
			}
		}
		for ev := range w.ResultChan() {
			k8sEv, ok := ev.Object.(*eventsv1.Event)
			if !ok || k8sEv == nil {
				continue
			}
			if converted, keep := b.ConvertEvent(k8sEv); keep {
				b.pipe.Enqueue(converted)
			}
		}
		w.Stop()
	}
}

// ConvertEvent filters and normalizes a single Kubernetes events.k8s.io/v1 Event.
func (b *K8sEventsBridge) ConvertEvent(k8sEv *eventsv1.Event) (event.Event, bool) {
	comp := strings.ToLower(strings.TrimSpace(k8sEv.ReportingController))
	if comp == "" {
		comp = strings.ToLower(strings.TrimSpace(k8sEv.DeprecatedSource.Component))
	}
	matched := ""
	for allow := range b.allowed {
		if comp == allow || strings.HasPrefix(comp, allow+"-") || strings.HasPrefix(comp, allow+"/") {
			matched = allow
			break
		}
	}
	if matched == "" {
		return event.Event{}, false
	}

	ts := k8sEv.EventTime.Time
	if ts.IsZero() {
		ts = k8sEv.CreationTimestamp.Time
	}
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	sev := event.SeverityLow
	outcome := event.OutcomeSuccess
	if strings.EqualFold(k8sEv.Type, "Warning") {
		sev = event.SeverityMedium
		if strings.Contains(strings.ToLower(k8sEv.Reason), "reject") ||
			strings.Contains(strings.ToLower(k8sEv.Reason), "denied") ||
			strings.Contains(strings.ToLower(k8sEv.Reason), "purge") {
			sev = event.SeverityHigh
		}
	}

	out := event.Event{
		SchemaVersion:   event.SchemaVersion,
		UpstreamAuditID: string(k8sEv.UID),
		Timestamp:       ts.UTC(),
		Cluster:         b.cluster,
		Source: event.Source{
			Component: matched,
			Collector: "k8s-events-bridge",
		},
		Category: "operator.event",
		Action:   matched + "." + k8sEv.Reason,
		Severity: sev,
		Outcome: event.Outcome{
			Result: outcome,
			Reason: k8sEv.Reason,
		},
		Actor: event.Actor{
			Type:        "operator",
			Subject:     matched + "-controller",
			Principal:   k8sEv.ReportingController,
			Role:        event.RoleController,
			AuthChannel: "k8s-event",
		},
		Tenant: event.Tenant{
			Namespace: k8sEv.Regarding.Namespace,
		},
		Target: event.Target{
			APIVersion: k8sEv.Regarding.APIVersion,
			Kind:       k8sEv.Regarding.Kind,
			Namespace:  k8sEv.Regarding.Namespace,
			Name:       k8sEv.Regarding.Name,
			UID:        string(k8sEv.Regarding.UID),
		},
		Detail: &event.Detail{
			Message: k8sEv.Note,
		},
	}
	out.Normalize(b.cluster)
	return out, true
}
