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
	"time"

	"github.com/scclabs/audit/pkg/event"
)

// QueryFilter carries server-enforced tenant bounds and user search filters.
type QueryFilter struct {
	// Namespaces restricts results to these namespaces. Nil/empty with ClusterAllowed=false fails closed.
	Namespaces     []string
	ClusterAllowed bool
	IncludeSecrets bool // false strips target.resource=="secrets" metadata events for non-admins

	ActorSubject  string
	Category      string
	Action        string
	Verb          string
	Kind          string
	WorkloadName  string
	Outcome       string
	CorrelationID string
	EventID       string
	TextQuery     string

	From   time.Time
	To     time.Time
	Limit  int
	Offset int
}

// QueryResult is a paginated audit event response.
type QueryResult struct {
	Items      []event.Event `json:"items"`
	Total      int           `json:"total"`
	NextCursor string        `json:"nextCursor,omitempty"`
}

// StatsResult summarizes event counts across key dimensions.
type StatsResult struct {
	Total       int            `json:"total"`
	ByCategory  map[string]int `json:"byCategory"`
	ByOutcome   map[string]int `json:"byOutcome"`
	ByActor     map[string]int `json:"byActor"`
	ByComponent map[string]int `json:"byComponent"`
}

// Backend abstracts the hot/warm indexed audit store (VictoriaLogs, ClickHouse, or Memory).
type Backend interface {
	WriteBatch(ctx context.Context, events []event.Event) error
	Query(ctx context.Context, filter QueryFilter) (QueryResult, error)
	Stats(ctx context.Context, filter QueryFilter) (StatsResult, error)
}
