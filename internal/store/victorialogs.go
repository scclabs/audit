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

package store

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/scclabs/audit/pkg/event"
)

// VictoriaLogsStore integrates with VictoriaLogs HTTP JSONL ingestion and LogsQL query API.
type VictoriaLogsStore struct {
	baseURL    string
	httpClient *http.Client
}

type vlRecord struct {
	Timestamp       string `json:"timestamp"`
	Action          string `json:"action"`
	Verb            string `json:"verb,omitempty"`
	Cluster         string `json:"cluster"`
	Workspace       string `json:"workspace"`
	Namespace       string `json:"namespace"`
	SourceComponent string `json:"source_component"`
	Category        string `json:"category"`
	ActorSubject    string `json:"actor_subject"`
	TargetResource  string `json:"target_resource"`
	TargetKind      string `json:"target_kind"`
	WorkloadName    string `json:"workload_name,omitempty"`
	OutcomeResult   string `json:"outcome_result"`
	CorrelationID   string `json:"correlation_id,omitempty"`
	EventID         string `json:"event_id"`
	RawEvent        string `json:"raw_event"`
}

func NewVictoriaLogsStore(baseURL string, hc *http.Client) *VictoriaLogsStore {
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	return &VictoriaLogsStore{
		baseURL:    strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		httpClient: hc,
	}
}

func (v *VictoriaLogsStore) WriteBatch(ctx context.Context, events []event.Event) error {
	if len(events) == 0 {
		return nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for i := range events {
		ev := &events[i]
		raw, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		wl := ""
		if ev.WorkloadRef != nil {
			wl = ev.WorkloadRef.Name
		}
		ns := ev.Tenant.Namespace
		if ns == "" {
			ns = "_cluster"
		}
		ws := ev.Tenant.Workspace
		if ws == "" {
			ws = ns
		}
		rec := vlRecord{
			Timestamp:       ev.Timestamp.UTC().Format(time.RFC3339Nano),
			Action:          ev.Action,
			Verb:            ev.Verb,
			Cluster:         ev.Cluster,
			Workspace:       ws,
			Namespace:       ns,
			SourceComponent: ev.Source.Component,
			Category:        ev.Category,
			ActorSubject:    ev.Actor.Subject,
			TargetResource:  ev.Target.Resource,
			TargetKind:      ev.Target.Kind,
			WorkloadName:    wl,
			OutcomeResult:   string(ev.Outcome.Result),
			CorrelationID:   ev.CorrelationID,
			EventID:         ev.EventID,
			RawEvent:        string(raw),
		}
		if err := enc.Encode(&rec); err != nil {
			return err
		}
	}

	u := v.baseURL + "/insert/jsonline?_stream_fields=cluster,workspace,namespace,source_component,category&_msg_field=action&_time_field=timestamp"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/stream+json")
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("victorialogs write failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (v *VictoriaLogsStore) Query(ctx context.Context, f QueryFilter) (QueryResult, error) {
	if !f.ClusterAllowed && len(f.Namespaces) == 0 {
		return QueryResult{Items: []event.Event{}}, nil
	}
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	q := buildLogsQL(f)
	form := url.Values{}
	form.Set("query", q)
	form.Set("limit", strconv.Itoa(limit))
	if !f.From.IsZero() {
		form.Set("start", f.From.UTC().Format(time.RFC3339Nano))
	}
	if !f.To.IsZero() {
		form.Set("end", f.To.UTC().Format(time.RFC3339Nano))
	}
	if f.Offset > 0 {
		form.Set("offset", strconv.Itoa(f.Offset))
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.baseURL+"/select/logsql/query", strings.NewReader(form.Encode()))
	if err != nil {
		return QueryResult{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return QueryResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return QueryResult{}, fmt.Errorf("victorialogs query failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	items := make([]event.Event, 0, limit)
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row struct {
			RawEvent string `json:"raw_event"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil || row.RawEvent == "" {
			continue
		}
		var ev event.Event
		if err := json.Unmarshal([]byte(row.RawEvent), &ev); err != nil {
			continue
		}
		items = append(items, ev)
	}
	if err := sc.Err(); err != nil {
		return QueryResult{}, err
	}
	return QueryResult{Items: items, Total: len(items)}, nil
}

func (v *VictoriaLogsStore) Stats(ctx context.Context, f QueryFilter) (StatsResult, error) {
	f.Limit = 1000
	res, err := v.Query(ctx, f)
	if err != nil {
		return StatsResult{}, err
	}
	out := StatsResult{
		Total:       len(res.Items),
		ByCategory:  make(map[string]int),
		ByOutcome:   make(map[string]int),
		ByActor:     make(map[string]int),
		ByComponent: make(map[string]int),
	}
	for i := range res.Items {
		ev := &res.Items[i]
		out.ByCategory[ev.Category]++
		out.ByOutcome[string(ev.Outcome.Result)]++
		out.ByActor[ev.Actor.Subject]++
		out.ByComponent[ev.Source.Component]++
	}
	return out, nil
}

// buildLogsQL constructs an injection-safe LogsQL query with mandatory server-side
// tenant namespace and role predicates.
func buildLogsQL(f QueryFilter) string {
	var parts []string
	if len(f.Namespaces) > 0 {
		quoted := make([]string, len(f.Namespaces))
		for i, ns := range f.Namespaces {
			quoted[i] = strconv.Quote(ns)
		}
		parts = append(parts, "namespace:in("+strings.Join(quoted, ",")+")")
	}
	if !f.IncludeSecrets {
		parts = append(parts, `NOT target_resource:="secrets"`)
	}
	if f.EventID != "" {
		parts = append(parts, "event_id:="+strconv.Quote(f.EventID))
	}
	if f.CorrelationID != "" {
		parts = append(parts, "correlation_id:="+strconv.Quote(f.CorrelationID))
	}
	if f.ActorSubject != "" {
		parts = append(parts, "actor_subject:="+strconv.Quote(f.ActorSubject))
	}
	if f.Action != "" {
		parts = append(parts, "action:="+strconv.Quote(f.Action))
	}
	if f.Verb != "" {
		parts = append(parts, "verb:="+strconv.Quote(f.Verb))
	}
	if f.Category != "" {
		parts = append(parts, "category:="+strconv.Quote(f.Category))
	}
	if f.Kind != "" {
		parts = append(parts, "target_kind:="+strconv.Quote(f.Kind))
	}
	if f.WorkloadName != "" {
		parts = append(parts, "workload_name:="+strconv.Quote(f.WorkloadName))
	}
	if f.Outcome != "" {
		parts = append(parts, "outcome_result:="+strconv.Quote(f.Outcome))
	}
	if f.TextQuery != "" {
		parts = append(parts, strconv.Quote(f.TextQuery))
	}
	if len(parts) == 0 {
		return "*"
	}
	return strings.Join(parts, " AND ")
}
