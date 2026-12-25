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
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	auditv1alpha1 "github.com/scclabs/audit/api/v1alpha1"
	"github.com/scclabs/audit/pkg/event"
)

var (
	ErrUnauthenticated = errors.New("gateway: unauthenticated")
	ErrForbidden       = errors.New("gateway: forbidden")
)

// Caller represents an authenticated principal querying audit-gateway.
type Caller struct {
	Subject          string
	Role             event.Role
	Namespaces       []string
	ViewName         string
	AuthChannel      string
	AllowSSHPlayback bool
	PlaybackOnly     bool
}

func (c *Caller) IsClusterAdmin() bool {
	return c != nil && c.Role == event.RoleClusterAdmin && slices.Contains(c.Namespaces, "*")
}

func (c *Caller) AllowsNamespace(ns string) bool {
	if c == nil || ns == "" {
		return false
	}
	if c.IsClusterAdmin() {
		return true
	}
	return slices.Contains(c.Namespaces, ns)
}

// TenantRecord holds the in-memory zero-Secret state projected from AuditTenant.
type TenantRecord struct {
	Namespace                 string
	Suspend                   bool
	MemberVisibility          auditv1alpha1.MemberVisibility
	AllowSSHRecordingPlayback bool
	MaxRange                  time.Duration
	QPS                       float64
	Burst                     int
	Hashes                    []digestEntry
}

// ViewRecord holds the in-memory zero-Secret state projected from AuditView.
type ViewRecord struct {
	Name                      string
	Suspend                   bool
	ResolvedNamespaces        []string
	AllowSSHRecordingPlayback bool
	MaxRange                  time.Duration
	QPS                       float64
	Burst                     int
	Hashes                    []digestEntry
}

type digestEntry struct {
	keyID     string
	digest    [32]byte
	expiresAt time.Time
}

// Directory stores zero-Secret SHA-256 credential digests from AuditTenant and AuditView CRDs.
type Directory struct {
	mu      sync.RWMutex
	tenants map[string]*TenantRecord
	views   map[string]*ViewRecord
}

func NewDirectory() *Directory {
	return &Directory{
		tenants: make(map[string]*TenantRecord),
		views:   make(map[string]*ViewRecord),
	}
}

func tenantRecordFrom(t *auditv1alpha1.AuditTenant) *TenantRecord {
	if t == nil || t.Namespace == "" {
		return nil
	}
	vis := t.Spec.MemberVisibility
	if vis == "" {
		vis = auditv1alpha1.MemberVisibilitySelfOnly
	}
	rec := &TenantRecord{
		Namespace:                 t.Namespace,
		Suspend:                   t.Spec.Suspend,
		MemberVisibility:          vis,
		AllowSSHRecordingPlayback: t.Spec.AllowSSHRecordingPlayback,
		Hashes:                    parseHashEntries(t.Status.UserCredentialHashes),
	}
	if t.Spec.Limits != nil {
		if t.Spec.Limits.QPS > 0 {
			rec.QPS = float64(t.Spec.Limits.QPS)
		}
		if t.Spec.Limits.Burst > 0 {
			rec.Burst = int(t.Spec.Limits.Burst)
		}
		if dur, err := time.ParseDuration(t.Spec.Limits.MaxRange); err == nil && dur > 0 {
			rec.MaxRange = dur
		}
	}
	return rec
}

func viewRecordFrom(v *auditv1alpha1.AuditView) *ViewRecord {
	if v == nil || v.Name == "" {
		return nil
	}
	rec := &ViewRecord{
		Name:                      v.Name,
		Suspend:                   v.Spec.Suspend,
		ResolvedNamespaces:        slices.Clone(v.Status.ResolvedNamespaces),
		AllowSSHRecordingPlayback: v.Spec.AllowSSHRecordingPlayback,
		Hashes:                    parseHashEntries(v.Status.UserCredentialHashes),
	}
	if v.Spec.Limits != nil {
		if v.Spec.Limits.QPS > 0 {
			rec.QPS = float64(v.Spec.Limits.QPS)
		}
		if v.Spec.Limits.Burst > 0 {
			rec.Burst = int(v.Spec.Limits.Burst)
		}
		if dur, err := time.ParseDuration(v.Spec.Limits.MaxRange); err == nil && dur > 0 {
			rec.MaxRange = dur
		}
	}
	return rec
}

func (d *Directory) UpsertTenant(t *auditv1alpha1.AuditTenant) {
	rec := tenantRecordFrom(t)
	if rec == nil {
		return
	}
	d.mu.Lock()
	d.tenants[rec.Namespace] = rec
	d.mu.Unlock()
}

func (d *Directory) UpsertView(v *auditv1alpha1.AuditView) {
	rec := viewRecordFrom(v)
	if rec == nil {
		return
	}
	d.mu.Lock()
	d.views[rec.Name] = rec
	d.mu.Unlock()
}

// ReplaceTenants atomically replaces the tenant directory snapshot, removing
// credentials for deleted AuditTenant CRDs.
func (d *Directory) ReplaceTenants(recs map[string]*TenantRecord) {
	d.mu.Lock()
	d.tenants = recs
	d.mu.Unlock()
}

// ReplaceViews atomically replaces the AuditView directory snapshot, removing
// credentials for deleted AuditView CRDs.
func (d *Directory) ReplaceViews(recs map[string]*ViewRecord) {
	d.mu.Lock()
	d.views = recs
	d.mu.Unlock()
}

func (d *Directory) GetTenant(ns string) (*TenantRecord, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	r, ok := d.tenants[ns]
	return r, ok
}

func (d *Directory) GetView(name string) (*ViewRecord, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	r, ok := d.views[name]
	return r, ok
}

func parseHashEntries(entries []auditv1alpha1.CredentialHashEntry) []digestEntry {
	out := make([]digestEntry, 0, len(entries))
	for _, e := range entries {
		h := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(e.Hash)), "sha256:")
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != sha256.Size {
			continue
		}
		var d [32]byte
		copy(d[:], b)
		var exp time.Time
		if e.ExpiresAt != nil {
			exp = e.ExpiresAt.Time
		}
		out = append(out, digestEntry{keyID: e.KeyID, digest: d, expiresAt: exp})
	}
	return out
}

// AuthConfig configures the four-source fail-closed authenticator.
type AuthConfig struct {
	Directory      *Directory
	KubeClient     kubernetes.Interface // optional: enables workspace SA TokenReview
	AccountsNS     string
	ManagersNS     string
	STSPublicKeys  map[string]ed25519.PublicKey // kid -> Ed25519 public key (from kp-apiserver JWKS)
	JWKS           *JWKSProvider                // optional live JWKS provider
	STSAudience    string                       // default "audit-gateway"
	AdminTokenHash string                       // optional hex SHA-256 for cluster-admin bootstrap token
	Now            func() time.Time
}

// Authenticator resolves inbound credentials fail-closed.
type Authenticator struct {
	cfg            AuthConfig
	adminDigest    [32]byte
	hasAdminDigest bool
}

func NewAuthenticator(cfg AuthConfig) *Authenticator {
	if cfg.AccountsNS == "" {
		cfg.AccountsNS = "workspace-accounts"
	}
	if cfg.ManagersNS == "" {
		cfg.ManagersNS = "workspace-managers"
	}
	if cfg.STSAudience == "" {
		cfg.STSAudience = "audit-gateway"
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	a := &Authenticator{cfg: cfg}
	if h := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(cfg.AdminTokenHash)), "sha256:"); len(h) == 64 {
		if b, err := hex.DecodeString(h); err == nil && len(b) == sha256.Size {
			copy(a.adminDigest[:], b)
			a.hasAdminDigest = true
		}
	}
	return a
}

// Authenticate verifies Authorization Bearer or Basic credentials.
func (a *Authenticator) Authenticate(ctx context.Context, r *http.Request) (*Caller, error) {
	token := extractToken(r)
	if token == "" {
		return nil, ErrUnauthenticated
	}
	now := a.cfg.Now().UTC()

	// 1. Optional bootstrap cluster-admin hash token.
	if a.hasAdminDigest {
		sum := sha256.Sum256([]byte(token))
		if subtle.ConstantTimeCompare(a.adminDigest[:], sum[:]) == 1 {
			return &Caller{
				Subject:          "cluster-admin",
				Role:             event.RoleClusterAdmin,
				Namespaces:       []string{"*"},
				AuthChannel:      "admin-token",
				AllowSSHPlayback: true,
			}, nil
		}
	}

	// 2. Native AuditTenant (aud_u_*) or AuditView (aud_v_*) SHA-256 hash credentials.
	if strings.HasPrefix(token, auditv1alpha1.TenantTokenPrefix) && a.cfg.Directory != nil {
		return a.verifyTenantHash(token, now)
	}
	if strings.HasPrefix(token, auditv1alpha1.ViewTokenPrefix) && a.cfg.Directory != nil {
		return a.verifyViewHash(token, now)
	}

	// 3. KubePort Ed25519 STS JWT (RFC 8037 OKP).
	if (len(a.cfg.STSPublicKeys) > 0 || a.cfg.JWKS != nil) && strings.Count(token, ".") == 2 {
		if caller, ok, err := a.verifySTSJWT(token, now); ok {
			return caller, err
		}
	}

	// 4. Native workspace Tier-1 / Tier-2 Kubernetes ServiceAccount JWT via TokenReview.
	if a.cfg.KubeClient != nil && strings.Count(token, ".") == 2 {
		return a.verifyWorkspaceSA(ctx, token, now)
	}

	return nil, ErrUnauthenticated
}

func (a *Authenticator) verifyTenantHash(token string, now time.Time) (*Caller, error) {
	sum := sha256.Sum256([]byte(token))
	a.cfg.Directory.mu.RLock()
	defer a.cfg.Directory.mu.RUnlock()
	for ns, rec := range a.cfg.Directory.tenants {
		for _, h := range rec.Hashes {
			if !h.expiresAt.IsZero() && !now.Before(h.expiresAt) {
				continue
			}
			if subtle.ConstantTimeCompare(h.digest[:], sum[:]) == 1 {
				if rec.Suspend {
					return nil, ErrForbidden
				}
				return &Caller{
					Subject:          "tenant:" + ns + ":" + h.keyID,
					Role:             event.RoleWorkspaceAdmin,
					Namespaces:       []string{ns},
					AuthChannel:      "audit-tenant-token",
					AllowSSHPlayback: rec.AllowSSHRecordingPlayback,
				}, nil
			}
		}
	}
	return nil, ErrUnauthenticated
}

func (a *Authenticator) verifyViewHash(token string, now time.Time) (*Caller, error) {
	sum := sha256.Sum256([]byte(token))
	a.cfg.Directory.mu.RLock()
	defer a.cfg.Directory.mu.RUnlock()
	for name, rec := range a.cfg.Directory.views {
		for _, h := range rec.Hashes {
			if !h.expiresAt.IsZero() && !now.Before(h.expiresAt) {
				continue
			}
			if subtle.ConstantTimeCompare(h.digest[:], sum[:]) == 1 {
				if rec.Suspend {
					return nil, ErrForbidden
				}
				return &Caller{
					Subject:          "view:" + name,
					Role:             event.RoleWorkspaceAdmin,
					Namespaces:       slices.Clone(rec.ResolvedNamespaces),
					ViewName:         name,
					AuthChannel:      "audit-view-token",
					AllowSSHPlayback: rec.AllowSSHRecordingPlayback,
				}, nil
			}
		}
	}
	return nil, ErrUnauthenticated
}

func (a *Authenticator) verifySTSJWT(token string, now time.Time) (*Caller, bool, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false, nil
	}
	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, false, nil
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil || hdr.Alg != "EdDSA" {
		return nil, false, nil
	}
	pub, ok := a.cfg.STSPublicKeys[hdr.Kid]
	if !ok && a.cfg.JWKS != nil {
		pub, ok = a.cfg.JWKS.Lookup(hdr.Kid)
	}
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, true, ErrUnauthenticated
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, true, ErrUnauthenticated
	}
	clmRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, true, ErrUnauthenticated
	}
	var claims struct {
		Sub       string `json:"sub"`
		Aud       string `json:"aud"`
		Exp       int64  `json:"exp"`
		Nbf       int64  `json:"nbf"`
		Namespace string `json:"namespace"`
		Scope     string `json:"scope"`
	}
	if err := json.Unmarshal(clmRaw, &claims); err != nil {
		return nil, true, ErrUnauthenticated
	}
	if claims.Exp <= now.Unix() {
		return nil, true, ErrUnauthenticated
	}
	if claims.Nbf > now.Unix() {
		return nil, true, ErrUnauthenticated
	}
	if a.cfg.STSAudience != "" && claims.Aud != a.cfg.STSAudience {
		return nil, true, ErrForbidden
	}
	if strings.TrimSpace(claims.Sub) == "" || claims.Namespace == "" || !strings.HasPrefix(claims.Scope, "audit:") {
		return nil, true, ErrForbidden
	}
	role := event.RoleWorkspaceMember
	allowSSH := false
	playbackOnly := false
	switch claims.Scope {
	case "audit:admin":
		role = event.RoleWorkspaceAdmin
		allowSSH = true
	case "audit:sessions:read":
		role = event.RoleWorkspaceAdmin
		allowSSH = true
		playbackOnly = true
	}
	if a.cfg.Directory != nil {
		rec, ok := a.cfg.Directory.GetTenant(claims.Namespace)
		if !ok || rec.Suspend {
			return nil, true, ErrForbidden
		}
	}
	return &Caller{
		Subject:          claims.Sub,
		Role:             role,
		Namespaces:       []string{claims.Namespace},
		AuthChannel:      "kp-sts",
		AllowSSHPlayback: allowSSH,
		PlaybackOnly:     playbackOnly,
	}, true, nil
}

func (a *Authenticator) verifyWorkspaceSA(ctx context.Context, token string, now time.Time) (*Caller, error) {
	tr, err := a.cfg.KubeClient.AuthenticationV1().TokenReviews().Create(ctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{Token: token},
	}, metav1.CreateOptions{})
	if err != nil || !tr.Status.Authenticated {
		return nil, ErrUnauthenticated
	}
	username := tr.Status.User.Username
	const prefix = "system:serviceaccount:"
	if !strings.HasPrefix(username, prefix) {
		return nil, ErrUnauthenticated
	}
	saNS, saName, ok := strings.Cut(strings.TrimPrefix(username, prefix), ":")
	if !ok || (saNS != a.cfg.AccountsNS && saNS != a.cfg.ManagersNS) {
		return nil, ErrUnauthenticated
	}
	sa, err := a.cfg.KubeClient.CoreV1().ServiceAccounts(saNS).Get(ctx, saName, metav1.GetOptions{})
	if err != nil || sa == nil || sa.DeletionTimestamp != nil {
		return nil, ErrUnauthenticated
	}
	if tr.Status.User.UID != "" && string(sa.UID) != "" && tr.Status.User.UID != string(sa.UID) {
		return nil, ErrUnauthenticated
	}
	if strings.EqualFold(sa.Annotations["workspace.scclabs.dev/suspended"], "true") ||
		strings.EqualFold(sa.Annotations["workspace.scclabs.dev/access-frozen"], "true") {
		return nil, ErrForbidden
	}
	if expRaw := strings.TrimSpace(sa.Annotations["workspace.scclabs.dev/expires-at"]); expRaw != "" {
		if exp, err := time.Parse(time.RFC3339, expRaw); err != nil || !now.Before(exp) {
			return nil, ErrUnauthenticated
		}
	}
	subject := strings.TrimSpace(sa.Annotations["workspace.scclabs.dev/subject"])
	if subject == "" {
		subject = saName
	}
	if saNS == a.cfg.ManagersNS {
		return &Caller{
			Subject:          subject,
			Role:             event.RoleClusterAdmin,
			Namespaces:       []string{"*"},
			AuthChannel:      "workspace-platform-sa",
			AllowSSHPlayback: true,
		}, nil
	}
	ns := strings.TrimSpace(sa.Labels["workspace.scclabs.dev/access-namespace"])
	if ns == "" {
		ns = strings.TrimSpace(sa.Labels["workspace.scclabs.dev/name"])
	}
	if ns == "" {
		return nil, ErrForbidden
	}
	var role event.Role
	switch sa.Labels["workspace.scclabs.dev/access-role"] {
	case "admin":
		role = event.RoleWorkspaceAdmin
	case "runner", "edit":
		role = event.RoleWorkspaceMember
	case "view":
		role = event.RoleWorkspaceViewer
	default:
		return nil, ErrForbidden
	}
	return &Caller{
		Subject:          subject,
		Role:             role,
		Namespaces:       []string{ns},
		AuthChannel:      "workspace-tenant-sa",
		AllowSSHPlayback: role == event.RoleWorkspaceAdmin,
	}, nil
}

func extractToken(r *http.Request) string {
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(authz, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
	}
	if _, pass, ok := r.BasicAuth(); ok && pass != "" {
		return strings.TrimSpace(pass)
	}
	return ""
}
