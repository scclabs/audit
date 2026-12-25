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

package sink

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/scclabs/audit/pkg/event"
	"github.com/scclabs/audit/pkg/hashchain"
)

// FileSink writes JSONL audit archives and WindowManifests inside an os.Root sandbox.
type FileSink struct {
	name string
	root *os.Root
	mu   sync.Mutex
}

func OpenFileSink(name, dir string) (*FileSink, error) {
	if name == "" {
		name = "file"
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &FileSink{name: name, root: root}, nil
}

func (f *FileSink) Name() string { return f.name }

func (f *FileSink) Close() error {
	if f == nil || f.root == nil {
		return nil
	}
	return f.root.Close()
}

func (f *FileSink) Export(_ context.Context, events []event.Event) error {
	if len(events) == 0 {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	fileName := "events-" + time.Now().UTC().Format("2006-01-02T15") + ".jsonl"
	fh, err := f.root.OpenFile(fileName, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer fh.Close()
	enc := json.NewEncoder(fh)
	for i := range events {
		if err := enc.Encode(&events[i]); err != nil {
			return err
		}
	}
	return fh.Sync()
}

func (f *FileSink) ExportManifest(_ context.Context, m *hashchain.WindowManifest) error {
	if m == nil {
		return nil
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	safeHour := strings.ReplaceAll(m.WindowHour, ":", "-")
	name := fmt.Sprintf("manifest-%s-shard-%d-seq-%d.json", safeHour, m.Shard, m.FirstSeq)
	f.mu.Lock()
	defer f.mu.Unlock()
	fh, err := f.root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := fh.Write(raw); err != nil {
		_ = fh.Close()
		return err
	}
	if err := fh.Sync(); err != nil {
		_ = fh.Close()
		return err
	}
	return fh.Close()
}
