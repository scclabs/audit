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

package wal

import (
	"errors"
	"testing"

	"github.com/scclabs/audit/pkg/event"
)

func TestSpillWALAppendPeekAckAndReopen(t *testing.T) {
	dir := t.TempDir()
	w, err := Open(dir, 1024*1024)
	if err != nil {
		t.Fatalf("open wal: %v", err)
	}

	ev1 := event.Event{Source: event.Source{Component: "kube-apiserver"}, Category: "k8s.write", Action: "devboxes.create"}
	ev1.Normalize("prod")
	seg1, err := w.Append([]event.Event{ev1})
	if err != nil || seg1 == "" {
		t.Fatalf("append seg1: %v", err)
	}
	if w.UsedBytes() <= 0 {
		t.Fatalf("expected UsedBytes > 0")
	}
	_ = w.Close()

	// Reopen and verify crash recovery.
	w2, err := Open(dir, 1024*1024)
	if err != nil {
		t.Fatalf("reopen wal: %v", err)
	}
	defer w2.Close()

	gotSeg, events, err := w2.PeekOldest()
	if err != nil {
		t.Fatalf("peek oldest: %v", err)
	}
	if gotSeg != seg1 || len(events) != 1 || events[0].Action != "devboxes.create" {
		t.Fatalf("unexpected peeked segment=%q events=%+v", gotSeg, events)
	}
	if err := w2.Ack(gotSeg); err != nil {
		t.Fatalf("ack: %v", err)
	}
	if w2.UsedBytes() != 0 {
		t.Fatalf("expected UsedBytes=0 after ack, got %d", w2.UsedBytes())
	}
}

func TestSpillWALQuotaEnforcement(t *testing.T) {
	w, err := Open(t.TempDir(), 64)
	if err != nil {
		t.Fatalf("open wal: %v", err)
	}
	defer w.Close()

	ev := event.Event{Source: event.Source{Component: "kube-apiserver"}, Category: "k8s.write", Action: "devboxes.create"}
	ev.Normalize("prod")
	if _, err := w.Append([]event.Event{ev}); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded, got %v", err)
	}
}
