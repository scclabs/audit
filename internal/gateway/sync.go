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
	"context"
	"encoding/json"
	"log/slog"
	"sync/atomic"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"

	auditv1alpha1 "github.com/scclabs/audit/api/v1alpha1"
)

// DirectorySyncer keeps audit-gateway's in-memory zero-Secret Directory synchronized
// with AuditTenant and AuditView CRDs, gating /readyz until the first sync succeeds.
type DirectorySyncer struct {
	dyn        dynamic.Interface
	dir        *Directory
	platformNS string
	interval   time.Duration
	log        *slog.Logger
	synced     atomic.Bool
}

func NewDirectorySyncer(dyn dynamic.Interface, dir *Directory, platformNS string, interval time.Duration, log *slog.Logger) *DirectorySyncer {
	if platformNS == "" {
		platformNS = "audit-system"
	}
	if interval <= 0 {
		interval = 15 * time.Second
	}
	if log == nil {
		log = slog.Default()
	}
	return &DirectorySyncer{
		dyn:        dyn,
		dir:        dir,
		platformNS: platformNS,
		interval:   interval,
		log:        log,
	}
}

func (s *DirectorySyncer) Ready() bool {
	if s == nil || s.dyn == nil {
		return true
	}
	return s.synced.Load()
}

func (s *DirectorySyncer) SyncOnce(ctx context.Context) error {
	if s == nil || s.dyn == nil {
		return nil
	}
	tenants, err := s.dyn.Resource(auditv1alpha1.GVRAuditTenants).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	tenantRecs := make(map[string]*TenantRecord, len(tenants.Items))
	for i := range tenants.Items {
		raw, err := json.Marshal(tenants.Items[i].Object)
		if err != nil {
			continue
		}
		var t auditv1alpha1.AuditTenant
		if err := json.Unmarshal(raw, &t); err == nil {
			if rec := tenantRecordFrom(&t); rec != nil {
				tenantRecs[rec.Namespace] = rec
			}
		}
	}
	s.dir.ReplaceTenants(tenantRecs)

	views, err := s.dyn.Resource(auditv1alpha1.GVRAuditViews).Namespace(s.platformNS).List(ctx, metav1.ListOptions{})
	if err == nil {
		viewRecs := make(map[string]*ViewRecord, len(views.Items))
		for i := range views.Items {
			raw, err := json.Marshal(views.Items[i].Object)
			if err != nil {
				continue
			}
			var v auditv1alpha1.AuditView
			if err := json.Unmarshal(raw, &v); err == nil {
				if rec := viewRecordFrom(&v); rec != nil {
					viewRecs[rec.Name] = rec
				}
			}
		}
		s.dir.ReplaceViews(viewRecs)
	}
	s.synced.Store(true)
	return nil
}

func (s *DirectorySyncer) Run(ctx context.Context) {
	if s == nil || s.dyn == nil {
		return
	}
	if err := s.SyncOnce(ctx); err != nil {
		s.log.Warn("initial directory sync failed", "err", err)
	}
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.SyncOnce(ctx); err != nil {
				s.log.Warn("periodic directory sync failed", "err", err)
			}
		}
	}
}
