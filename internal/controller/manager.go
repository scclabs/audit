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

// Package controller implements the audit-manager control-plane reconciler:
// it watches enabled tenant Namespaces, provisions singleton AuditTenant/default
// credentials Secrets, and projects one-way SHA-256 digests into CRD status so
// audit-gateway operates with zero Secret RBAC.
package controller

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	auditv1alpha1 "github.com/scclabs/audit/api/v1alpha1"
	"github.com/scclabs/audit/internal/store"
)

const RotationGracePeriod = 5 * time.Minute

type ManagerConfig struct {
	ExternalGatewayURL string
	PlatformNamespace  string
	AutoEnableLabel    string // e.g. audit.scclabs.dev/enabled=true
	ReconcileInterval  time.Duration
	Store              store.Backend // optional: enables AuditExportJob execution
	ExportDir          string        // optional: os.Root directory for AuditExportJob artifacts
}

// Manager reconciles AuditTenant credentials and status projections.
type Manager struct {
	cfg ManagerConfig
	cs  kubernetes.Interface
	dyn dynamic.Interface
	log *slog.Logger
}

func NewManager(cfg ManagerConfig, cs kubernetes.Interface, dyn dynamic.Interface, log *slog.Logger) *Manager {
	if cfg.ReconcileInterval <= 0 {
		cfg.ReconcileInterval = 30 * time.Second
	}
	if cfg.AutoEnableLabel == "" {
		cfg.AutoEnableLabel = auditv1alpha1.LabelAuditEnabled + "=true"
	}
	if log == nil {
		log = slog.Default()
	}
	return &Manager{cfg: cfg, cs: cs, dyn: dyn, log: log}
}

// Run executes the periodic reconciliation loop until ctx is canceled.
func (m *Manager) Run(ctx context.Context) error {
	ticker := time.NewTicker(m.cfg.ReconcileInterval)
	defer ticker.Stop()

	if err := m.ReconcileOnce(ctx); err != nil {
		m.log.Warn("initial reconcile completed with warnings", "err", err)
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := m.ReconcileOnce(ctx); err != nil {
				m.log.Warn("reconcile pass completed with warnings", "err", err)
			}
		}
	}
}

// ReconcileOnce ensures every labeled Namespace has a ready AuditTenant/default
// and synced SHA-256 credential hashes.
func (m *Manager) ReconcileOnce(ctx context.Context) error {
	nsList, err := m.cs.CoreV1().Namespaces().List(ctx, metav1.ListOptions{
		LabelSelector: m.cfg.AutoEnableLabel,
	})
	if err != nil {
		return fmt.Errorf("list namespaces: %w", err)
	}
	for i := range nsList.Items {
		ns := &nsList.Items[i]
		if ns.DeletionTimestamp != nil || isProtectedNamespace(ns.Name) {
			continue
		}
		if err := m.ReconcileNamespace(ctx, ns.Name); err != nil {
			m.log.Error("reconcile tenant failed", "namespace", ns.Name, "err", err)
		}
	}
	if err := m.ReconcileAuditViews(ctx); err != nil {
		m.log.Warn("reconcile AuditViews failed", "err", err)
	}
	if err := m.ReconcileExportJobs(ctx); err != nil {
		m.log.Warn("reconcile AuditExportJobs failed", "err", err)
	}
	return nil
}

// ReconcileNamespace ensures AuditTenant/default and Secret/audit-credentials in ns.
func (m *Manager) ReconcileNamespace(ctx context.Context, ns string) error {
	tenant, err := m.ensureAuditTenant(ctx, ns)
	if err != nil {
		return err
	}

	needRotate := tenant.Spec.RotateID != "" && tenant.Spec.RotateID != tenant.Status.ActiveRotateID
	sec, secErr := m.cs.CoreV1().Secrets(ns).Get(ctx, auditv1alpha1.DefaultCredSecret, metav1.GetOptions{})
	if secErr != nil && !apierrors.IsNotFound(secErr) {
		return secErr
	}

	var rawToken string
	if apierrors.IsNotFound(secErr) || needRotate {
		rawToken, err = mintToken(auditv1alpha1.TenantTokenPrefix)
		if err != nil {
			return err
		}
		auditURL := strings.TrimRight(m.cfg.ExternalGatewayURL, "/") + "/v1/namespaces/" + ns
		desired := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      auditv1alpha1.DefaultCredSecret,
				Namespace: ns,
				Labels: map[string]string{
					auditv1alpha1.LabelManagedBy: auditv1alpha1.ManagedByAudit,
				},
			},
			Type: corev1.SecretTypeOpaque,
			StringData: map[string]string{
				"token":    rawToken,
				"username": ns,
				"password": rawToken,
				"auditURL": auditURL,
			},
		}
		if apierrors.IsNotFound(secErr) {
			if _, err := m.cs.CoreV1().Secrets(ns).Create(ctx, desired, metav1.CreateOptions{}); err != nil {
				return err
			}
		} else {
			if _, err := m.cs.CoreV1().Secrets(ns).Update(ctx, desired, metav1.UpdateOptions{}); err != nil {
				return err
			}
		}
	} else {
		rawToken = string(sec.Data["token"])
	}

	now := metav1.Now()
	newHash := hashToken(rawToken)
	hashes := buildUpdatedHashes(tenant.Status.UserCredentialHashes, "primary", newHash, now.Time)

	phase := "Ready"
	if tenant.Spec.Suspend {
		phase = "Suspended"
	}
	tenant.Status.Phase = phase
	tenant.Status.AuditURL = strings.TrimRight(m.cfg.ExternalGatewayURL, "/") + "/v1/namespaces/" + ns
	tenant.Status.CredentialsSecret = auditv1alpha1.DefaultCredSecret
	tenant.Status.ActiveRotateID = tenant.Spec.RotateID
	tenant.Status.UserCredentialHashes = hashes
	tenant.Status.ObservedGeneration = tenant.Generation
	if needRotate || tenant.Status.LastRotatedAt == nil {
		tenant.Status.LastRotatedAt = &now
	}

	return m.updateTenantStatus(ctx, tenant)
}

func (m *Manager) ensureAuditTenant(ctx context.Context, ns string) (*auditv1alpha1.AuditTenant, error) {
	u, err := m.dyn.Resource(auditv1alpha1.GVRAuditTenants).Namespace(ns).Get(ctx, auditv1alpha1.TenantSingletonName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		obj := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": auditv1alpha1.Group + "/" + auditv1alpha1.Version,
				"kind":       "AuditTenant",
				"metadata": map[string]any{
					"name":      auditv1alpha1.TenantSingletonName,
					"namespace": ns,
					"labels": map[string]any{
						auditv1alpha1.LabelManagedBy: auditv1alpha1.ManagedByAudit,
					},
				},
				"spec": map[string]any{
					"memberVisibility": string(auditv1alpha1.MemberVisibilitySelfOnly),
				},
			},
		}
		u, err = m.dyn.Resource(auditv1alpha1.GVRAuditTenants).Namespace(ns).Create(ctx, obj, metav1.CreateOptions{})
	}
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(u.Object)
	if err != nil {
		return nil, err
	}
	var out auditv1alpha1.AuditTenant
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (m *Manager) updateTenantStatus(ctx context.Context, t *auditv1alpha1.AuditTenant) error {
	raw, err := json.Marshal(t)
	if err != nil {
		return err
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return err
	}
	_, err = m.dyn.Resource(auditv1alpha1.GVRAuditTenants).Namespace(t.Namespace).UpdateStatus(
		ctx,
		&unstructured.Unstructured{Object: obj},
		metav1.UpdateOptions{},
	)
	return err
}

func buildUpdatedHashes(prev []auditv1alpha1.CredentialHashEntry, keyID, activeHash string, now time.Time) []auditv1alpha1.CredentialHashEntry {
	out := make([]auditv1alpha1.CredentialHashEntry, 0, len(prev)+1)
	grace := metav1.NewTime(now.Add(RotationGracePeriod))
	for _, entry := range prev {
		if entry.KeyID != keyID {
			if entry.ExpiresAt == nil || now.Before(entry.ExpiresAt.Time) {
				out = append(out, entry)
			}
			continue
		}
		if entry.Hash == activeHash {
			continue
		}
		// Keep previous active hash for a short grace period during rotation.
		if entry.ExpiresAt == nil {
			entry.ExpiresAt = &grace
			out = append(out, entry)
		} else if now.Before(entry.ExpiresAt.Time) {
			out = append(out, entry)
		}
	}
	out = append(out, auditv1alpha1.CredentialHashEntry{
		KeyID: keyID,
		Hash:  activeHash,
	})
	return out
}

func mintToken(prefix string) (string, error) {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func isProtectedNamespace(ns string) bool {
	switch ns {
	case "kube-system", "kube-public", "kube-node-lease", "audit-system", "workspace-accounts", "workspace-managers":
		return true
	default:
		return false
	}
}
