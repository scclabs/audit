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

// Package wal implements a crash-safe, os.Root-sandboxed two-phase (Peek/Ack)
// spill write-ahead log so audit-ingestor never drops events or blocks
// kube-apiserver when downstream stores experience transient outages.
package wal

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scclabs/audit/pkg/event"
)

const DefaultMaxBytes = 512 * 1024 * 1024 // 512 MiB

var ErrQuotaExceeded = errors.New("wal: spill directory byte quota exceeded")

// SpillWAL stores spilled audit event batches inside an os.Root sandbox.
type SpillWAL struct {
	root     *os.Root
	dir      string
	maxBytes int64

	mu        sync.Mutex
	seq       atomic.Uint64
	usedBytes int64
}

// Open initializes or recovers an os.Root-sandboxed SpillWAL at dir.
func Open(dir string, maxBytes int64) (*SpillWAL, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("wal: directory is required")
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("wal: mkdir %s: %w", dir, err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("wal: open root %s: %w", dir, err)
	}
	w := &SpillWAL{
		root:     root,
		dir:      dir,
		maxBytes: maxBytes,
	}
	if err := w.scanUsedBytes(); err != nil {
		_ = root.Close()
		return nil, err
	}
	return w, nil
}

// Close releases the underlying os.Root handle.
func (w *SpillWAL) Close() error {
	if w == nil || w.root == nil {
		return nil
	}
	return w.root.Close()
}

// UsedBytes returns the current on-disk size of pending WAL segments.
func (w *SpillWAL) UsedBytes() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.usedBytes
}

// Append writes a batch of events atomically as a new segment file.
func (w *SpillWAL) Append(events []event.Event) (string, error) {
	if len(events) == 0 {
		return "", nil
	}
	var buf []byte
	for i := range events {
		line, err := json.Marshal(&events[i])
		if err != nil {
			return "", fmt.Errorf("wal: marshal event: %w", err)
		}
		buf = append(buf, line...)
		buf = append(buf, '\n')
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.usedBytes+int64(len(buf)) > w.maxBytes {
		return "", ErrQuotaExceeded
	}
	seq := w.seq.Add(1)
	name := fmt.Sprintf("seg-%020d-%08d.wal", time.Now().UTC().UnixNano(), seq)
	tmpName := name + ".tmp"

	f, err := w.root.OpenFile(tmpName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", fmt.Errorf("wal: create segment: %w", err)
	}
	if _, err := f.Write(buf); err != nil {
		_ = f.Close()
		_ = w.root.Remove(tmpName)
		return "", fmt.Errorf("wal: write segment: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = w.root.Remove(tmpName)
		return "", fmt.Errorf("wal: sync segment: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = w.root.Remove(tmpName)
		return "", fmt.Errorf("wal: close segment: %w", err)
	}
	if err := w.root.Rename(tmpName, name); err != nil {
		_ = w.root.Remove(tmpName)
		return "", fmt.Errorf("wal: commit segment: %w", err)
	}
	w.usedBytes += int64(len(buf))
	return name, nil
}

// PeekOldest reads the oldest pending segment without deleting it.
// Returns ("", nil, nil) when no pending segments exist.
func (w *SpillWAL) PeekOldest() (string, []event.Event, error) {
	w.mu.Lock()
	name, err := w.oldestSegmentLocked()
	w.mu.Unlock()
	if err != nil || name == "" {
		return "", nil, err
	}

	f, err := w.root.Open(name)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil, nil
		}
		return "", nil, err
	}
	defer f.Close()

	var events []event.Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev event.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return name, nil, fmt.Errorf("wal: decode segment %s: %w", name, err)
		}
		events = append(events, ev)
	}
	if err := sc.Err(); err != nil && !errors.Is(err, io.EOF) {
		return name, nil, err
	}
	return name, events, nil
}

// Ack deletes a successfully drained segment and reclaims its byte accounting.
func (w *SpillWAL) Ack(name string) error {
	if name == "" || filepath.Base(name) != name || !strings.HasSuffix(name, ".wal") {
		return fmt.Errorf("wal: invalid segment name %q", name)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	var sz int64
	if fi, err := w.root.Stat(name); err == nil {
		sz = fi.Size()
	}
	if err := w.root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	w.usedBytes -= sz
	if w.usedBytes < 0 {
		w.usedBytes = 0
	}
	return nil
}

func (w *SpillWAL) oldestSegmentLocked() (string, error) {
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return "", err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".wal") {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return "", nil
	}
	sort.Strings(names)
	return names[0], nil
}

func (w *SpillWAL) scanUsedBytes() error {
	entries, err := os.ReadDir(w.dir)
	if err != nil {
		return err
	}
	var total int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(e.Name(), ".tmp") {
			_ = w.root.Remove(e.Name())
			continue
		}
		if strings.HasSuffix(e.Name(), ".wal") {
			if info, err := e.Info(); err == nil {
				total += info.Size()
			}
		}
	}
	w.usedBytes = total
	return nil
}
