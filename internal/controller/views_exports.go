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

package controller

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"

	auditv1alpha1 "github.com/scclabs/audit/api/v1alpha1"
	"github.com/scclabs/audit/internal/store"
)

// ReconcileAuditViews reconciles all AuditView CRs in the platform namespace.
func (m *Manager) ReconcileAuditViews(ctx context.Context) error {
	platformNS := m.cfg.PlatformNamespace
	if platformNS == "" {
		platformNS = "audit-system"
	}
	list, err := m.dyn.Resource(auditv1alpha1.GVRAuditViews).Namespace(platformNS).List(ctx, metav1.ListOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	allNS, err := m.cs.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	for i := range list.Items {
		raw, err := json.Marshal(list.Items[i].Object)
		if err != nil {
			continue
		}
		var view auditv1alpha1.AuditView
		if err := json.Unmarshal(raw, &view); err != nil {
			continue
		}
		if err := m.reconcileOneView(ctx, platformNS, &view, allNS.Items); err != nil {
			m.log.Error("reconcile AuditView failed", "view", view.Name, "err", err)
		}
	}
	return nil
}

func (m *Manager) reconcileOneView(ctx context.Context, platformNS string, view *auditv1alpha1.AuditView, allNS []corev1.Namespace) error {
	resolved := resolveViewNamespaces(view.Spec, allNS)
	secName := "audit-view-" + view.Name
	needRotate := view.Spec.RotateID != "" && view.Spec.RotateID != view.Status.ActiveRotateID

	sec, secErr := m.cs.CoreV1().Secrets(platformNS).Get(ctx, secName, metav1.GetOptions{})
	if secErr != nil && !apierrors.IsNotFound(secErr) {
		return secErr
	}

	var rawToken string
	var err error
	if apierrors.IsNotFound(secErr) || needRotate {
		rawToken, err = mintToken(auditv1alpha1.ViewTokenPrefix)
		if err != nil {
			return err
		}
		auditURL := strings.TrimRight(m.cfg.ExternalGatewayURL, "/") + "/v1/views/" + view.Name
		desired := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      secName,
				Namespace: platformNS,
				Labels: map[string]string{
					auditv1alpha1.LabelManagedBy: auditv1alpha1.ManagedByAudit,
				},
			},
			Type: corev1.SecretTypeOpaque,
			StringData: map[string]string{
				"token":    rawToken,
				"username": view.Name,
				"password": rawToken,
				"auditURL": auditURL,
			},
		}
		if apierrors.IsNotFound(secErr) {
			if _, err := m.cs.CoreV1().Secrets(platformNS).Create(ctx, desired, metav1.CreateOptions{}); err != nil {
				return err
			}
		} else {
			if _, err := m.cs.CoreV1().Secrets(platformNS).Update(ctx, desired, metav1.UpdateOptions{}); err != nil {
				return err
			}
		}
	} else {
		rawToken = string(sec.Data["token"])
	}

	now := metav1.Now()
	hashes := buildUpdatedHashes(view.Status.UserCredentialHashes, "primary", hashToken(rawToken), now.Time)
	phase := "Ready"
	if view.Spec.Suspend {
		phase = "Suspended"
	}
	view.Status.Phase = phase
	view.Status.AuditURL = strings.TrimRight(m.cfg.ExternalGatewayURL, "/") + "/v1/views/" + view.Name
	view.Status.CredentialsSecret = secName
	view.Status.ActiveRotateID = view.Spec.RotateID
	view.Status.ResolvedNamespaces = resolved
	view.Status.UserCredentialHashes = hashes
	view.Status.ObservedGeneration = view.Generation

	raw, err := json.Marshal(view)
	if err != nil {
		return err
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return err
	}
	_, err = m.dyn.Resource(auditv1alpha1.GVRAuditViews).Namespace(platformNS).UpdateStatus(
		ctx, &unstructured.Unstructured{Object: obj}, metav1.UpdateOptions{},
	)
	return err
}

func resolveViewNamespaces(spec auditv1alpha1.AuditViewSpec, allNS []corev1.Namespace) []string {
	excluded := make(map[string]struct{}, len(spec.ExcludeNamespaces))
	for _, ex := range spec.ExcludeNamespaces {
		excluded[strings.TrimSpace(ex)] = struct{}{}
	}
	set := make(map[string]struct{})
	for _, ns := range spec.Namespaces {
		ns = strings.TrimSpace(ns)
		if ns == "" {
			continue
		}
		if _, skip := excluded[ns]; !skip {
			set[ns] = struct{}{}
		}
	}
	if spec.NamespaceSelector != nil {
		sel, err := metav1.LabelSelectorAsSelector(spec.NamespaceSelector)
		if err == nil {
			for i := range allNS {
				name := allNS[i].Name
				if isProtectedNamespace(name) {
					continue
				}
				if _, skip := excluded[name]; skip {
					continue
				}
				if sel.Matches(labels.Set(allNS[i].Labels)) {
					set[name] = struct{}{}
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for ns := range set {
		out = append(out, ns)
	}
	sort.Strings(out)
	return out
}

// ReconcileExportJobs processes pending AuditExportJob CRs using the configured
// store backend and writes signed JSONL artifacts into ExportDir.
func (m *Manager) ReconcileExportJobs(ctx context.Context) error {
	if m.cfg.Store == nil || m.cfg.ExportDir == "" {
		return nil
	}
	list, err := m.dyn.Resource(auditv1alpha1.GVRAuditExports).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	for i := range list.Items {
		raw, err := json.Marshal(list.Items[i].Object)
		if err != nil {
			continue
		}
		var job auditv1alpha1.AuditExportJob
		if err := json.Unmarshal(raw, &job); err != nil {
			continue
		}
		if job.Status.Phase == "Completed" || job.Status.Phase == "Failed" {
			continue
		}
		if err := m.runExportJob(ctx, &job); err != nil {
			m.log.Error("AuditExportJob failed", "namespace", job.Namespace, "name", job.Name, "err", err)
		}
	}
	return nil
}

func (m *Manager) runExportJob(ctx context.Context, job *auditv1alpha1.AuditExportJob) error {
	if err := os.MkdirAll(m.cfg.ExportDir, 0o750); err != nil {
		return err
	}
	root, err := os.OpenRoot(m.cfg.ExportDir)
	if err != nil {
		return err
	}
	defer root.Close()

	res, err := m.cfg.Store.Query(ctx, store.QueryFilter{
		Namespaces:     []string{job.Namespace},
		ClusterAllowed: false,
		IncludeSecrets: true,
		ActorSubject:   job.Spec.Actor,
		Category:       job.Spec.Category,
		From:           job.Spec.From.Time,
		To:             job.Spec.To.Time,
		Limit:          1000,
	})
	if err != nil {
		return err
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for i := range res.Items {
		if err := enc.Encode(&res.Items[i]); err != nil {
			return err
		}
	}
	sum := sha256.Sum256(buf.Bytes())
	fileName := job.Namespace + "__" + job.Name + ".jsonl"
	f, err := root.OpenFile(fileName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	now := metav1.Now()
	job.Status.Phase = "Completed"
	job.Status.RecordCount = int64(len(res.Items))
	job.Status.ArtifactURI = "file://" + m.cfg.ExportDir + "/" + fileName
	job.Status.ArtifactSHA = "sha256:" + hex.EncodeToString(sum[:])
	job.Status.CompletedAt = &now

	raw, err := json.Marshal(job)
	if err != nil {
		return err
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return err
	}
	if st, ok := obj["status"].(map[string]any); ok {
		st["recordCount"] = int64(len(res.Items))
	}
	_, err = m.dyn.Resource(auditv1alpha1.GVRAuditExports).Namespace(job.Namespace).UpdateStatus(
		ctx, &unstructured.Unstructured{Object: obj}, metav1.UpdateOptions{},
	)
	_ = slices.Clip([]string{})
	return err
}
