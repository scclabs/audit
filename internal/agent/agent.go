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

// Package agent implements the lightweight node/control-plane audit collector
// (audit-agent): checkpointed file tailing for kube-apiserver audit.log and
// container JSON logs, plus sealed sshgw .cast recording uploader.
package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// TailerConfig configures checkpointed JSONL log tailing to audit-ingestor OTLP endpoint.
type TailerConfig struct {
	FilePath       string
	CheckpointFile string
	IngestorURL    string // e.g. http://audit-ingestor.audit-system.svc:8443/ingest/v1/otlp
	BearerToken    string
	NodeName       string
	ServiceName    string
	PollInterval   time.Duration
	BatchSize      int
	HTTPClient     *http.Client
}

type FileTailer struct {
	cfg    TailerConfig
	offset int64
	log    *slog.Logger
}

func NewFileTailer(cfg TailerConfig, log *slog.Logger) *FileTailer {
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = time.Second
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 200
	}
	if cfg.ServiceName == "" {
		cfg.ServiceName = "kube-apiserver"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if log == nil {
		log = slog.Default()
	}
	t := &FileTailer{cfg: cfg, log: log}
	t.loadCheckpoint()
	return t
}

func (t *FileTailer) Run(ctx context.Context) {
	ticker := time.NewTicker(t.cfg.PollInterval)
	defer ticker.Stop()
	for {
		if _, err := t.PollOnce(ctx); err != nil {
			t.log.Warn("audit-agent tail poll failed", "file", t.cfg.FilePath, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// PollOnce reads newly appended lines since the last offset, pushes them to
// audit-ingestor via OTLP/HTTP JSON, and persists the updated checkpoint.
func (t *FileTailer) PollOnce(ctx context.Context) (int, error) {
	info, err := os.Stat(t.cfg.FilePath)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	// Handle log rotation / truncation.
	if info.Size() < t.offset {
		t.offset = 0
	}
	if info.Size() == t.offset {
		return 0, nil
	}

	f, err := os.Open(t.cfg.FilePath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if _, err := f.Seek(t.offset, io.SeekStart); err != nil {
		return 0, err
	}

	var lines []string
	var bytesRead int64
	reader := bufio.NewReaderSize(f, 64*1024)
	for len(lines) < t.cfg.BatchSize {
		line, readErr := reader.ReadString('\n')
		if readErr != nil {
			// Do not advance past a partial line without trailing newline.
			break
		}
		bytesRead += int64(len(line))
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			lines = append(lines, trimmed)
		}
	}
	if len(lines) == 0 {
		return 0, nil
	}

	if err := t.pushOTLP(ctx, lines); err != nil {
		return 0, err
	}
	t.offset += bytesRead
	t.saveCheckpoint()
	return len(lines), nil
}

func (t *FileTailer) pushOTLP(ctx context.Context, lines []string) error {
	nowNano := strconv.FormatInt(time.Now().UTC().UnixNano(), 10)
	recs := make([]map[string]any, len(lines))
	for i, line := range lines {
		recs[i] = map[string]any{
			"timeUnixNano": nowNano,
			"body":         map[string]string{"stringValue": line},
		}
	}
	payload := map[string]any{
		"resourceLogs": []map[string]any{{
			"resource": map[string]any{
				"attributes": []map[string]any{
					{"key": "service.name", "value": map[string]string{"stringValue": t.cfg.ServiceName}},
					{"key": "k8s.node.name", "value": map[string]string{"stringValue": t.cfg.NodeName}},
				},
			},
			"scopeLogs": []map[string]any{{
				"logRecords": recs,
			}},
		}},
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.cfg.IngestorURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if t.cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+t.cfg.BearerToken)
	}
	resp, err := t.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("ingestor OTLP returned %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

func (t *FileTailer) loadCheckpoint() {
	if t.cfg.CheckpointFile == "" {
		return
	}
	b, err := os.ReadFile(t.cfg.CheckpointFile)
	if err != nil {
		return
	}
	if n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil && n >= 0 {
		t.offset = n
	}
}

func (t *FileTailer) saveCheckpoint() {
	if t.cfg.CheckpointFile == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(t.cfg.CheckpointFile), 0o750)
	_ = os.WriteFile(t.cfg.CheckpointFile, []byte(strconv.FormatInt(t.offset, 10)), 0o600)
}

// CastUploader scans an sshgw recording directory for settled .cast files and
// uploads them to audit-ingestor /ingest/v1/ssh-recordings.
type CastUploader struct {
	Dir         string
	Namespace   string
	GatewayName string
	UploadURL   string
	BearerToken string
	QuietWindow time.Duration // wait until mtime is older than QuietWindow
	HTTPClient  *http.Client
	uploaded    map[string]struct{}
}

func (u *CastUploader) ScanOnce(ctx context.Context) (int, error) {
	if u.Dir == "" || u.UploadURL == "" {
		return 0, nil
	}
	if u.uploaded == nil {
		u.uploaded = make(map[string]struct{})
	}
	if u.HTTPClient == nil {
		u.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	entries, err := os.ReadDir(u.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	count := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".cast") {
			continue
		}
		if _, done := u.uploaded[e.Name()]; done {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if u.QuietWindow > 0 && time.Since(info.ModTime()) < u.QuietWindow {
			continue
		}
		full := filepath.Join(u.Dir, e.Name())
		f, err := os.Open(full)
		if err != nil {
			continue
		}
		sid := strings.TrimSuffix(e.Name(), ".cast")
		q := url.Values{}
		q.Set("namespace", u.Namespace)
		q.Set("sessionId", sid)
		q.Set("gateway", u.GatewayName)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.UploadURL+"?"+q.Encode(), f)
		if err != nil {
			_ = f.Close()
			continue
		}
		if u.BearerToken != "" {
			req.Header.Set("Authorization", "Bearer "+u.BearerToken)
		}
		resp, err := u.HTTPClient.Do(req)
		_ = f.Close()
		if err != nil {
			return count, err
		}
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			u.uploaded[e.Name()] = struct{}{}
			count++
		}
	}
	return count, nil
}
