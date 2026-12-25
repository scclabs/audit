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
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/scclabs/audit/pkg/event"
)

// MemoryStore is an in-memory bounded ring store for testing and single-binary dev runs.
type MemoryStore struct {
	mu       sync.RWMutex
	capacity int
	items    []event.Event
}

func NewMemoryStore(capacity int) *MemoryStore {
	if capacity <= 0 {
		capacity = 10000
	}
	return &MemoryStore{
		capacity: capacity,
		items:    make([]event.Event, 0, min(capacity, 1024)),
	}
}

func (m *MemoryStore) WriteBatch(_ context.Context, events []event.Event) error {
	if len(events) == 0 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items = append(m.items, events...)
	if len(m.items) > m.capacity {
		drop := len(m.items) - m.capacity
		m.items = append([]event.Event(nil), m.items[drop:]...)
	}
	return nil
}

func (m *MemoryStore) Query(_ context.Context, f QueryFilter) (QueryResult, error) {
	// Fail-closed: if not cluster-allowed and no namespaces provided, return empty.
	if !f.ClusterAllowed && len(f.Namespaces) == 0 {
		return QueryResult{Items: []event.Event{}}, nil
	}
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}

	m.mu.RLock()
	matched := make([]event.Event, 0, limit)
	total := 0
	for i := len(m.items) - 1; i >= 0; i-- {
		ev := m.items[i]
		if !matchesFilter(&ev, &f) {
			continue
		}
		if total >= f.Offset && len(matched) < limit {
			matched = append(matched, ev)
		}
		total++
	}
	m.mu.RUnlock()

	var nextCursor string
	if f.Offset+len(matched) < total {
		nextCursor = strconv.Itoa(f.Offset + len(matched))
	}
	return QueryResult{
		Items:      matched,
		Total:      total,
		NextCursor: nextCursor,
	}, nil
}

func (m *MemoryStore) Stats(_ context.Context, f QueryFilter) (StatsResult, error) {
	out := StatsResult{
		ByCategory:  make(map[string]int),
		ByOutcome:   make(map[string]int),
		ByActor:     make(map[string]int),
		ByComponent: make(map[string]int),
	}
	if !f.ClusterAllowed && len(f.Namespaces) == 0 {
		return out, nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for i := range m.items {
		ev := &m.items[i]
		if !matchesFilter(ev, &f) {
			continue
		}
		out.Total++
		out.ByCategory[ev.Category]++
		out.ByOutcome[string(ev.Outcome.Result)]++
		out.ByActor[ev.Actor.Subject]++
		out.ByComponent[ev.Source.Component]++
	}
	return out, nil
}

func matchesFilter(ev *event.Event, f *QueryFilter) bool {
	if !f.ClusterAllowed {
		if ev.Tenant.Namespace == "" || !slices.Contains(f.Namespaces, ev.Tenant.Namespace) {
			return false
		}
	} else if len(f.Namespaces) > 0 {
		if !slices.Contains(f.Namespaces, ev.Tenant.Namespace) {
			return false
		}
	}
	if !f.IncludeSecrets && strings.EqualFold(ev.Target.Resource, "secrets") {
		return false
	}
	if f.EventID != "" && ev.EventID != f.EventID {
		return false
	}
	if f.CorrelationID != "" && ev.CorrelationID != f.CorrelationID {
		return false
	}
	if f.ActorSubject != "" && ev.Actor.Subject != f.ActorSubject {
		return false
	}
	if f.Category != "" && !strings.HasPrefix(ev.Category, f.Category) {
		return false
	}
	if f.Action != "" && ev.Action != f.Action {
		return false
	}
	if f.Verb != "" && ev.Verb != f.Verb {
		return false
	}
	if f.Kind != "" && !strings.EqualFold(ev.Target.Kind, f.Kind) {
		return false
	}
	if f.WorkloadName != "" {
		if ev.WorkloadRef == nil || ev.WorkloadRef.Name != f.WorkloadName {
			return false
		}
	}
	if f.Outcome != "" && !strings.EqualFold(string(ev.Outcome.Result), f.Outcome) {
		return false
	}
	if !f.From.IsZero() && ev.Timestamp.Before(f.From) {
		return false
	}
	if !f.To.IsZero() && ev.Timestamp.After(f.To) {
		return false
	}
	if f.TextQuery != "" {
		q := strings.ToLower(f.TextQuery)
		hay := strings.ToLower(ev.Action + " " + ev.Category + " " + ev.Actor.Subject + " " + ev.Target.Name + " " + ev.Target.Resource + " " + ev.Outcome.Reason)
		if !strings.Contains(hay, q) {
			return false
		}
	}
	return true
}
