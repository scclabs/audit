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

// Package enrich resolves KubePort workspace identities, 8-hop root workloads,
// and compact RFC 6902-style JSON change diffs for canonical audit events.
package enrich

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/metadata"

	"github.com/scclabs/audit/pkg/event"
)

const (
	DefaultAccountsNS = "workspace-accounts"
	DefaultManagersNS = "workspace-managers"
	MaxOwnerHops      = 8

	AnnCreatedBy = "kubeport.scclabs.dev/created-by"
	LabelPodJob  = "kubeport.scclabs.dev/job"
	LabelPodSvc  = "kubeport.scclabs.dev/service"
	LabelPodRole = "kubeport.scclabs.dev/role"
	LabelPodRank = "kubeport.scclabs.dev/rank"
	LabelPodRep  = "kubeport.scclabs.dev/replica"
	LabelWSName  = "workspace.scclabs.dev/name"
)

// OwnerLookup abstracts PartialObjectMetadata lookups for 8-hop ownerReferences traversal.
type OwnerLookup interface {
	GetMeta(ctx context.Context, gvr schema.GroupVersionResource, namespace, name string) (*metav1.PartialObjectMetadata, error)
}

// KubeOwnerLookup wraps a Kubernetes metadata.Interface client.
type KubeOwnerLookup struct {
	Client metadata.Interface
}

func (k *KubeOwnerLookup) GetMeta(ctx context.Context, gvr schema.GroupVersionResource, namespace, name string) (*metav1.PartialObjectMetadata, error) {
	if k == nil || k.Client == nil {
		return nil, nil
	}
	if namespace == "" {
		return k.Client.Resource(gvr).Get(ctx, name, metav1.GetOptions{})
	}
	return k.Client.Resource(gvr).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
}

// Enricher normalizes KubePort identities, resolves root workloads, and extracts compact diffs.
type Enricher struct {
	accountsNS string
	managersNS string
	lookup     OwnerLookup
}

func New(accountsNS, managersNS string, lookup OwnerLookup) *Enricher {
	if accountsNS == "" {
		accountsNS = DefaultAccountsNS
	}
	if managersNS == "" {
		managersNS = DefaultManagersNS
	}
	return &Enricher{
		accountsNS: accountsNS,
		managersNS: managersNS,
		lookup:     lookup,
	}
}

// Enrich populates normalized Actor, Tenant.Workspace, WorkloadRef, and DiffSummary.
func (e *Enricher) Enrich(ctx context.Context, ev *event.Event) {
	if ev == nil {
		return
	}
	e.normalizeIdentity(ev)
	if ev.Tenant.Workspace == "" && ev.Tenant.Namespace != "" {
		ev.Tenant.Workspace = ev.Tenant.Namespace
	}
	if ev.WorkloadRef == nil && ev.Tenant.Namespace != "" && ev.Target.Name != "" && e.lookup != nil {
		if shouldResolveWorkload(ev.Target.Resource) {
			ev.WorkloadRef = e.resolveRootWorkload(ctx, ev.Target)
		}
	}
	if ev.Detail != nil && len(ev.Detail.DiffSummary) == 0 && len(ev.Detail.RequestObject) > 0 && len(ev.Detail.ResponseObject) > 0 {
		if !strings.EqualFold(ev.Target.Resource, "secrets") {
			ev.Detail.DiffSummary = ExtractDiffSummary(ev.Detail.RequestObject, ev.Detail.ResponseObject)
		}
	}
}

func (e *Enricher) normalizeIdentity(ev *event.Event) {
	principal := strings.TrimSpace(ev.Actor.Principal)
	if principal == "" {
		principal = strings.TrimSpace(ev.Actor.Subject)
	}

	// 1. Impersonated KubePort principal: "kubeport:<user>@<keyID>"
	if strings.HasPrefix(principal, "kubeport:") {
		raw := strings.TrimPrefix(principal, "kubeport:")
		user, keyID, _ := strings.Cut(raw, "@")
		ev.Actor.Type = "human"
		ev.Actor.Subject = user
		if keyID != "" {
			ev.Actor.KeyID = keyID
		}
		if ev.Actor.AuthChannel == "" {
			ev.Actor.AuthChannel = "kp-impersonation"
		}
		return
	}

	// 2. Native workspace Tier-1 / Tier-2 ServiceAccount: system:serviceaccount:<ns>:<name>
	if strings.HasPrefix(principal, "system:serviceaccount:") {
		rest := strings.TrimPrefix(principal, "system:serviceaccount:")
		saNS, saName, ok := strings.Cut(rest, ":")
		if ok {
			switch saNS {
			case e.managersNS:
				ev.Actor.Type = "human"
				ev.Actor.Subject = strings.TrimPrefix(saName, "wsm-")
				ev.Actor.Role = event.RoleClusterAdmin
				ev.Actor.AuthChannel = "k8s-sa-token"
				ev.Actor.KeyID = "workspace-platform"
				return
			case e.accountsNS:
				ev.Actor.Type = "human"
				ev.Actor.AuthChannel = "k8s-sa-token"
				ev.Actor.KeyID = "workspace"
				ev.Actor.Subject = extractWorkspaceAccountSubject(saName, ev.Tenant.Namespace)
				if ev.Actor.Role == "" {
					ev.Actor.Role = event.RoleWorkspaceMember
				}
				return
			default:
				ev.Actor.Type = "service_account"
				if ev.Actor.Role == "" {
					ev.Actor.Role = event.RoleController
				}
				ev.Actor.AuthChannel = "k8s-sa-token"
			}
		}
	}

	// 3. Fallback: inspect kubeport.scclabs.dev/created-by annotation when kp-apiserver
	// forwarded without impersonation.
	if ev.Detail != nil && len(ev.Detail.RequestObject) > 0 {
		var meta struct {
			Metadata struct {
				Annotations map[string]string `json:"annotations"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(ev.Detail.RequestObject, &meta); err == nil {
			if createdBy := strings.TrimSpace(meta.Metadata.Annotations[AnnCreatedBy]); createdBy != "" && strings.Contains(principal, "kp-apiserver") {
				user, keyID, _ := strings.Cut(createdBy, "@")
				ev.Actor.ImpersonatedBy = principal
				ev.Actor.Subject = user
				ev.Actor.KeyID = keyID
				ev.Actor.Type = "human"
			}
		}
	}
}

func extractWorkspaceAccountSubject(saName, ns string) string {
	for _, prefix := range []string{"wsa-" + ns + "-", "wsn-" + ns + "-"} {
		if ns != "" && strings.HasPrefix(saName, prefix) {
			return strings.TrimPrefix(saName, prefix)
		}
	}
	parts := strings.SplitN(saName, "-", 3)
	if len(parts) == 3 && (parts[0] == "wsa" || parts[0] == "wsn") {
		return parts[2]
	}
	return saName
}

func shouldResolveWorkload(resource string) bool {
	switch strings.ToLower(resource) {
	case "pods", "jobs", "replicasets", "deployments", "statefulsets":
		return true
	default:
		return false
	}
}

func (e *Enricher) resolveRootWorkload(ctx context.Context, target event.Target) *event.Workload {
	gvr := resourceToGVR(target.APIGroup, target.APIVersion, target.Resource)
	if gvr.Resource == "" {
		return nil
	}
	cur, err := e.lookup.GetMeta(ctx, gvr, target.Namespace, target.Name)
	if err != nil || cur == nil {
		return nil
	}
	role := cur.Labels[LabelPodRole]
	rank := cur.Labels[LabelPodRank]
	replica := cur.Labels[LabelPodRep]

	root := cur
	for hop := 0; hop < MaxOwnerHops && len(root.OwnerReferences) > 0; hop++ {
		owner := pickControllerOwner(root.OwnerReferences)
		ownerGVR := ownerRefToGVR(owner)
		if ownerGVR.Resource == "" {
			break
		}
		next, err := e.lookup.GetMeta(ctx, ownerGVR, target.Namespace, owner.Name)
		if err != nil || next == nil {
			// Still record the immediate unresolvable CRD owner as the root workload.
			return &event.Workload{
				APIGroup: apiGroupFromVersion(owner.APIVersion),
				Kind:     owner.Kind,
				Name:     owner.Name,
				UID:      string(owner.UID),
				Role:     role,
				Rank:     rank,
				Replica:  replica,
			}
		}
		root = next
	}
	if root.Name == target.Name && strings.EqualFold(root.Kind, target.Kind) {
		return nil
	}
	return &event.Workload{
		APIGroup: apiGroupFromVersion(root.APIVersion),
		Kind:     root.Kind,
		Name:     root.Name,
		UID:      string(root.UID),
		Role:     role,
		Rank:     rank,
		Replica:  replica,
	}
}

func pickControllerOwner(refs []metav1.OwnerReference) metav1.OwnerReference {
	for _, r := range refs {
		if r.Controller != nil && *r.Controller {
			return r
		}
	}
	return refs[0]
}

func apiGroupFromVersion(apiVersion string) string {
	g, _, ok := strings.Cut(apiVersion, "/")
	if !ok {
		return ""
	}
	return g
}

func resourceToGVR(group, version, resource string) schema.GroupVersionResource {
	if version == "" {
		version = "v1"
	}
	return schema.GroupVersionResource{Group: group, Version: version, Resource: resource}
}

func ownerRefToGVR(ref metav1.OwnerReference) schema.GroupVersionResource {
	gv, err := schema.ParseGroupVersion(ref.APIVersion)
	if err != nil {
		return schema.GroupVersionResource{}
	}
	plural := kindToPlural(ref.Kind)
	if plural == "" {
		return schema.GroupVersionResource{}
	}
	return schema.GroupVersionResource{Group: gv.Group, Version: gv.Version, Resource: plural}
}

func kindToPlural(kind string) string {
	switch kind {
	case "Pod":
		return "pods"
	case "ReplicaSet":
		return "replicasets"
	case "Deployment":
		return "deployments"
	case "StatefulSet":
		return "statefulsets"
	case "Job":
		return "jobs"
	case "JobSet":
		return "jobsets"
	case "TrainJob":
		return "trainjobs"
	case "LeaderWorkerSet":
		return "leaderworkersets"
	case "DevBox":
		return "devboxes"
	case "TrainTask":
		return "traintasks"
	case "InferenceService":
		return "inferenceservices"
	case "ImageBuild":
		return "imagebuilds"
	case "ModelSyncJob":
		return "modelsyncjobs"
	case "FileServer":
		return "fileservers"
	default:
		if kind == "" {
			return ""
		}
		return strings.ToLower(kind) + "s"
	}
}

var noisyMetaKeys = []string{
	"managedFields",
	"resourceVersion",
	"generation",
	"uid",
	"creationTimestamp",
	"selfLink",
}

// ExtractDiffSummary computes a compact list of field-level differences between
// before and after JSON objects, ignoring noisy Kubernetes metadata fields.
func ExtractDiffSummary(beforeRaw, afterRaw json.RawMessage) []event.FieldDiff {
	var before, after map[string]any
	if err := json.Unmarshal(beforeRaw, &before); err != nil {
		return nil
	}
	if err := json.Unmarshal(afterRaw, &after); err != nil {
		return nil
	}
	stripNoisyMeta(before)
	stripNoisyMeta(after)

	var diffs []event.FieldDiff
	diffMaps("", before, after, &diffs, 32)
	return diffs
}

func stripNoisyMeta(obj map[string]any) {
	delete(obj, "status")
	if meta, ok := obj["metadata"].(map[string]any); ok {
		for _, k := range noisyMetaKeys {
			delete(meta, k)
		}
		if ann, ok := meta["annotations"].(map[string]any); ok {
			delete(ann, "kubectl.kubernetes.io/last-applied-configuration")
		}
	}
}

func diffMaps(prefix string, a, b map[string]any, out *[]event.FieldDiff, maxDiffs int) {
	if len(*out) >= maxDiffs {
		return
	}
	keys := make([]string, 0, len(a)+len(b))
	for k := range a {
		keys = append(keys, k)
	}
	for k := range b {
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)

	for _, k := range keys {
		if len(*out) >= maxDiffs {
			return
		}
		path := prefix + "/" + k
		va, inA := a[k]
		vb, inB := b[k]
		switch {
		case !inA && inB:
			*out = append(*out, event.FieldDiff{Op: "add", Path: path, To: vb})
		case inA && !inB:
			*out = append(*out, event.FieldDiff{Op: "remove", Path: path, From: va})
		default:
			ma, okA := va.(map[string]any)
			mb, okB := vb.(map[string]any)
			if okA && okB {
				diffMaps(path, ma, mb, out, maxDiffs)
				continue
			}
			ja, _ := json.Marshal(va)
			jb, _ := json.Marshal(vb)
			if string(ja) != string(jb) {
				*out = append(*out, event.FieldDiff{Op: "replace", Path: path, From: va, To: vb})
			}
		}
	}
}
