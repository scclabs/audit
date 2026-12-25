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

package ingest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/scclabs/audit/pkg/event"
)

const MaxRecordingBytes = 64 * 1024 * 1024 // matches sshgw spec.audit.maxSessionSize default (64Mi)

var validSessionIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// RecordingStore stores and streams sealed sshgw asciicast v2 (.cast) files.
type RecordingStore interface {
	Put(ctx context.Context, namespace, sessionID string, r io.Reader) (key string, sha256Hex string, size int64, err error)
	Open(ctx context.Context, namespace, sessionID string) (io.ReadCloser, error)
}

// LocalRecordingStore stores .cast files inside an os.Root sandbox directory.
type LocalRecordingStore struct {
	root *os.Root
	dir  string
}

func OpenLocalRecordingStore(dir string) (*LocalRecordingStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("recordings: directory is required")
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &LocalRecordingStore{root: root, dir: dir}, nil
}

func (s *LocalRecordingStore) Close() error {
	if s == nil || s.root == nil {
		return nil
	}
	return s.root.Close()
}

func recordingFileName(namespace, sessionID string) (string, error) {
	ns := strings.TrimSpace(namespace)
	sid := strings.TrimSpace(sessionID)
	if !validSessionIDRe.MatchString(ns) || !validSessionIDRe.MatchString(sid) {
		return "", errors.New("recordings: invalid namespace or sessionId")
	}
	return ns + "__" + sid + ".cast", nil
}

func (s *LocalRecordingStore) Put(_ context.Context, namespace, sessionID string, r io.Reader) (string, string, int64, error) {
	name, err := recordingFileName(namespace, sessionID)
	if err != nil {
		return "", "", 0, err
	}
	tmp := name + ".tmp"
	f, err := s.root.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", "", 0, err
	}
	h := sha256.New()
	limited := io.LimitReader(r, MaxRecordingBytes+1)
	n, copyErr := io.Copy(io.MultiWriter(f, h), limited)
	if copyErr != nil {
		_ = f.Close()
		_ = s.root.Remove(tmp)
		return "", "", 0, copyErr
	}
	if n > MaxRecordingBytes {
		_ = f.Close()
		_ = s.root.Remove(tmp)
		return "", "", 0, fmt.Errorf("recordings: exceeds %d byte cap", MaxRecordingBytes)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = s.root.Remove(tmp)
		return "", "", 0, err
	}
	if err := f.Close(); err != nil {
		_ = s.root.Remove(tmp)
		return "", "", 0, err
	}
	// Link is atomic and fails if the destination already exists, preventing
	// concurrent uploads from overwriting a sealed recording.
	if err := s.root.Link(tmp, name); err != nil {
		_ = s.root.Remove(tmp)
		return "", "", 0, fmt.Errorf("recordings: recording %s/%s already exists: %w", namespace, sessionID, err)
	}
	_ = s.root.Remove(tmp)
	return filepath.Join(namespace, sessionID+".cast"), hex.EncodeToString(h.Sum(nil)), n, nil
}

func (s *LocalRecordingStore) Open(_ context.Context, namespace, sessionID string) (io.ReadCloser, error) {
	name, err := recordingFileName(namespace, sessionID)
	if err != nil {
		return nil, err
	}
	return s.root.Open(name)
}

func (p *Pipeline) handleSSHRecordingUpload(w http.ResponseWriter, r *http.Request) {
	if p.recordings == nil {
		http.Error(w, `{"code":"CAPABILITY_DISABLED","message":"ssh recording storage is not configured"}`, http.StatusServiceUnavailable)
		return
	}
	q := r.URL.Query()
	ns := strings.TrimSpace(q.Get("namespace"))
	sessionID := strings.TrimSpace(q.Get("sessionId"))
	if ns == "" || sessionID == "" {
		http.Error(w, `{"code":"BAD_REQUEST","message":"namespace and sessionId query params are required"}`, http.StatusBadRequest)
		return
	}
	key, shaHex, size, err := p.recordings.Put(r.Context(), ns, sessionID, r.Body)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"code":"BAD_REQUEST","message":%q}`, err.Error()), http.StatusBadRequest)
		return
	}

	sshUser := firstNonEmpty(q.Get("sshUser"), q.Get("user"), "unknown")
	gwName := q.Get("gateway")
	routeName := q.Get("route")
	workloadName := q.Get("workload")
	clientIP := q.Get("clientIP")

	ev := event.Event{
		SchemaVersion: event.SchemaVersion,
		Timestamp:     time.Now().UTC(),
		Cluster:       p.cfg.Cluster,
		Source: event.Source{
			Component: "sshgw",
			Collector: "recording-upload",
		},
		Category: "ssh.recording",
		Action:   "ssh.session.recorded",
		Verb:     "create",
		Severity: event.SeverityHigh,
		Outcome: event.Outcome{
			Result:     event.OutcomeSuccess,
			HTTPStatus: http.StatusCreated,
		},
		Actor: event.Actor{
			Type:              "human",
			Subject:           sshUser,
			Principal:         sshUser,
			AuthChannel:       "ssh-pubkey",
			SSHKeyFingerprint: q.Get("fingerprint"),
		},
		Tenant: event.Tenant{Namespace: ns},
		Target: event.Target{
			APIGroup:  "sshgw.scclabs.dev",
			Resource:  "sshroutes",
			Kind:      "SSHRoute",
			Namespace: ns,
			Name:      routeName,
		},
		Detail: &event.Detail{
			SSHSession: &event.SSHDetail{
				SessionID:     sessionID,
				Gateway:       gwName,
				Route:         routeName,
				SSHUser:       sshUser,
				RecordingKey:  key,
				RecordingSHA:  "sha256:" + shaHex,
				Format:        "asciicast",
				BytesReceived: size,
			},
		},
	}
	if clientIP != "" {
		ev.Actor.SourceIPs = []string{clientIP}
	}
	if workloadName != "" {
		ev.WorkloadRef = &event.Workload{
			Kind: firstNonEmpty(q.Get("workloadKind"), "DevBox"),
			Name: workloadName,
		}
	}
	p.Enqueue(ev)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"sessionId":    sessionID,
		"namespace":    ns,
		"recordingKey": key,
		"sha256":       "sha256:" + shaHex,
		"sizeBytes":    size,
	})
}
