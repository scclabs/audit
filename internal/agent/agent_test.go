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

package agent

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/scclabs/audit/internal/ingest"
	"github.com/scclabs/audit/internal/store"
)

func TestFileTailerAndCastUploaderEndToEnd(t *testing.T) {
	mem := store.NewMemoryStore(100)
	recStore, err := ingest.OpenLocalRecordingStore(t.TempDir())
	if err != nil {
		t.Fatalf("open recording store: %v", err)
	}
	defer recStore.Close()

	pipe := ingest.NewPipeline(ingest.PipelineConfig{
		Cluster:        "prod-bj1",
		FlushInterval:  20 * time.Millisecond,
		RecordingStore: recStore,
	}, nil, nil, mem, nil, nil)
	defer pipe.Close(context.Background())

	srv := httptest.NewServer(pipe.Handler())
	defer srv.Close()

	// 1. Test checkpointed FileTailer sending raw kube-apiserver audit.log line via OTLP.
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.log")
	ckptPath := filepath.Join(dir, "offset")
	line := `{"auditID":"file-audit-1","stage":"ResponseComplete","verb":"create","user":{"username":"system:serviceaccount:workspace-accounts:wsa-acme-alice"},"objectRef":{"apiGroup":"devbox.scclabs.dev","resource":"devboxes","namespace":"acme","name":"ml-1"},"responseStatus":{"code":201}}` + "\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatalf("write audit.log: %v", err)
	}

	tailer := NewFileTailer(TailerConfig{
		FilePath:       logPath,
		CheckpointFile: ckptPath,
		IngestorURL:    srv.URL + "/ingest/v1/otlp",
		NodeName:       "cp-01",
		HTTPClient:     srv.Client(),
	}, nil)
	n, err := tailer.PollOnce(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("poll once: n=%d err=%v", n, err)
	}
	// Second poll with no new lines should read 0.
	if n2, err := tailer.PollOnce(context.Background()); err != nil || n2 != 0 {
		t.Fatalf("second poll should be 0, got n=%d err=%v", n2, err)
	}

	// 2. Test CastUploader archiving a settled .cast recording.
	castDir := t.TempDir()
	castContent := "{\"version\":2,\"width\":80,\"height\":24}\n[0.1,\"o\",\"hello kubeport\\r\\n\"]\n"
	if err := os.WriteFile(filepath.Join(castDir, "sess-42.cast"), []byte(castContent), 0o600); err != nil {
		t.Fatalf("write cast: %v", err)
	}
	uploader := &CastUploader{
		Dir:         castDir,
		Namespace:   "acme",
		GatewayName: "main",
		UploadURL:   srv.URL + "/ingest/v1/ssh-recordings",
		HTTPClient:  srv.Client(),
	}
	uploaded, err := uploader.ScanOnce(context.Background())
	if err != nil || uploaded != 1 {
		t.Fatalf("cast upload: count=%d err=%v", uploaded, err)
	}

	time.Sleep(80 * time.Millisecond)
	res, _ := mem.Query(context.Background(), store.QueryFilter{ClusterAllowed: true})
	if len(res.Items) != 2 {
		t.Fatalf("expected 2 ingested events (audit.log + ssh.recording), got %d", len(res.Items))
	}
}
