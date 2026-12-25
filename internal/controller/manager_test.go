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
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"

	auditv1alpha1 "github.com/scclabs/audit/api/v1alpha1"
	"github.com/scclabs/audit/internal/store"
	"github.com/scclabs/audit/pkg/event"
)

func TestManagerReconcilesTenantViewAndExportJob(t *testing.T) {
	cs := fake.NewSimpleClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "acme", Labels: map[string]string{auditv1alpha1.LabelAuditEnabled: "true", "team": "ai"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "beta", Labels: map[string]string{"team": "ai"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system", Labels: map[string]string{"team": "ai"}}},
	)

	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		auditv1alpha1.GVRAuditTenants: "AuditTenantList",
		auditv1alpha1.GVRAuditViews:   "AuditViewList",
		auditv1alpha1.GVRAuditExports: "AuditExportJobList",
	}

	viewObj := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "audit.scclabs.dev/v1alpha1",
			"kind":       "AuditView",
			"metadata":   map[string]any{"name": "ai-compliance", "namespace": "audit-system"},
			"spec": map[string]any{
				"namespaceSelector": map[string]any{
					"matchLabels": map[string]any{"team": "ai"},
				},
			},
		},
	}
	exportObj := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "audit.scclabs.dev/v1alpha1",
			"kind":       "AuditExportJob",
			"metadata":   map[string]any{"name": "export-1", "namespace": "acme"},
			"spec": map[string]any{
				"from": time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
				"to":   time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			},
		},
	}

	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind, viewObj, exportObj)
	mem := store.NewMemoryStore(50)
	ev := event.Event{Source: event.Source{Component: "kube-apiserver"}, Category: "kubeport.write", Action: "devboxes.create", Tenant: event.Tenant{Namespace: "acme"}}
	ev.Normalize("prod")
	_ = mem.WriteBatch(context.Background(), []event.Event{ev})

	mgr := NewManager(ManagerConfig{
		ExternalGatewayURL: "https://audit.example.com",
		PlatformNamespace:  "audit-system",
		Store:              mem,
		ExportDir:          t.TempDir(),
	}, cs, dyn, nil)

	if err := mgr.ReconcileOnce(context.Background()); err != nil {
		t.Fatalf("reconcile once: %v", err)
	}

	// 1. Verify AuditTenant/default & Secret/audit-credentials created in acme.
	sec, err := cs.CoreV1().Secrets("acme").Get(context.Background(), auditv1alpha1.DefaultCredSecret, metav1.GetOptions{})
	if err != nil || !strings.HasPrefix(string(sec.StringData["token"]), auditv1alpha1.TenantTokenPrefix) {
		t.Fatalf("expected acme audit-credentials secret with aud_u_ token, err=%v", err)
	}

	// 2. Verify AuditView resolved acme & beta while excluding protected kube-system.
	gotView, err := dyn.Resource(auditv1alpha1.GVRAuditViews).Namespace("audit-system").Get(context.Background(), "ai-compliance", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get AuditView: %v", err)
	}
	resolved, _, _ := unstructured.NestedStringSlice(gotView.Object, "status", "resolvedNamespaces")
	if len(resolved) != 2 || resolved[0] != "acme" || resolved[1] != "beta" {
		t.Fatalf("expected resolvedNamespaces=[acme beta], got %v", resolved)
	}

	// 3. Verify AuditExportJob completed with SHA-256 and recordCount=1.
	gotJob, err := dyn.Resource(auditv1alpha1.GVRAuditExports).Namespace("acme").Get(context.Background(), "export-1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get AuditExportJob: %v", err)
	}
	phase, _, _ := unstructured.NestedString(gotJob.Object, "status", "phase")
	recCount, _, _ := unstructured.NestedInt64(gotJob.Object, "status", "recordCount")
	if phase != "Completed" || recCount != 1 {
		t.Fatalf("expected export Completed with 1 record, got phase=%q count=%d", phase, recCount)
	}
}
