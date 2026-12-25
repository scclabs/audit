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

package v1alpha1

import "k8s.io/apimachinery/pkg/runtime/schema"

const (
	Group   = "audit.scclabs.dev"
	Version = "v1alpha1"

	LabelAuditEnabled = "audit.scclabs.dev/enabled"
	LabelSinkSecret   = "audit.scclabs.dev/sink-secret"
	LabelManagedBy    = "app.kubernetes.io/managed-by"

	ManagedByAudit      = "audit"
	TenantSingletonName = "default"
	DefaultCredSecret   = "audit-credentials"
	TenantTokenPrefix   = "aud_u_"
	ViewTokenPrefix     = "aud_v_"
)

var (
	SchemeGroupVersion = schema.GroupVersion{Group: Group, Version: Version}

	GVRAuditPolicies = schema.GroupVersionResource{Group: Group, Version: Version, Resource: "auditpolicies"}
	GVRAuditSinks    = schema.GroupVersionResource{Group: Group, Version: Version, Resource: "auditsinks"}
	GVRAuditTenants  = schema.GroupVersionResource{Group: Group, Version: Version, Resource: "audittenants"}
	GVRAuditViews    = schema.GroupVersionResource{Group: Group, Version: Version, Resource: "auditviews"}
	GVRAuditExports  = schema.GroupVersionResource{Group: Group, Version: Version, Resource: "auditexportjobs"}
)
