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

// Package hashchain implements a per-shard UTC-hour HMAC-SHA256 tamper-evident
// hash chain and WindowManifest generator/verifier for archived audit logs.
package hashchain

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/scclabs/audit/pkg/event"
)

const GenesisHash = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// WindowManifest summarizes a sealed UTC hour window for tamper verification.
type WindowManifest struct {
	SchemaVersion   string            `json:"schemaVersion"`
	Cluster         string            `json:"cluster"`
	Shard           int               `json:"shard"`
	WindowHour      string            `json:"windowHour"`
	FirstSeq        uint64            `json:"firstSeq"`
	LastSeq         uint64            `json:"lastSeq"`
	EventCount      uint64            `json:"eventCount"`
	NamespaceCounts map[string]uint64 `json:"namespaceCounts,omitempty"`
	PrevWindowTail  string            `json:"prevWindowTail"`
	TailHash        string            `json:"tailHash"`
	SealedAt        time.Time         `json:"sealedAt"`
	ManifestHMAC    string            `json:"manifestHmac"`
}

// Chain maintains a thread-safe rolling HMAC-SHA256 hash chain for a single shard.
type Chain struct {
	mu             sync.Mutex
	cluster        string
	shard          int
	key            []byte
	windowHour     string
	prevWindowTail string
	prevHash       string
	firstSeq       uint64
	seq            uint64
	count          uint64
	nsCounts       map[string]uint64
}

// NewChain creates a new rolling hash chain for a shard.
func NewChain(cluster string, shard int, key []byte, initialPrevHash string) *Chain {
	if initialPrevHash == "" {
		initialPrevHash = GenesisHash
	}
	k := make([]byte, len(key))
	copy(k, key)
	return &Chain{
		cluster:        cluster,
		shard:          shard,
		key:            k,
		prevWindowTail: initialPrevHash,
		prevHash:       initialPrevHash,
		nsCounts:       make(map[string]uint64),
	}
}

// Stamp binds ev into the hash chain and sets ev.Integrity. If ev belongs to a
// newer UTC hour than the currently open window, the previous window is sealed
// and returned as a WindowManifest.
func (c *Chain) Stamp(ev *event.Event) (*WindowManifest, error) {
	if ev == nil {
		return nil, errors.New("hashchain: nil event")
	}
	ts := ev.Timestamp.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
		ev.Timestamp = ts
	}
	hour := ts.Truncate(time.Hour).Format(time.RFC3339)
	canonical, err := ev.CanonicalBytes()
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	var sealed *WindowManifest
	if c.windowHour != "" && c.windowHour != hour && c.count > 0 {
		m := c.sealLocked(time.Now().UTC())
		sealed = &m
		c.prevWindowTail = m.TailHash
	}
	if c.windowHour != hour {
		c.windowHour = hour
		c.firstSeq = c.seq + 1
		c.count = 0
		c.nsCounts = make(map[string]uint64)
	}

	c.seq++
	c.count++
	ns := ev.Tenant.Namespace
	if ns == "" {
		ns = "_cluster"
	}
	c.nsCounts[ns]++

	evHash := computeEventHash(c.key, hour, c.shard, c.seq, c.prevHash, canonical)
	ev.Integrity = &event.Integrity{
		WindowHour: hour,
		Shard:      c.shard,
		Seq:        c.seq,
		PrevHash:   c.prevHash,
		EventHash:  evHash,
	}
	c.prevHash = evHash
	return sealed, nil
}

// SealCurrent closes the active window (if non-empty) and returns its manifest.
func (c *Chain) SealCurrent() *WindowManifest {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.count == 0 {
		return nil
	}
	m := c.sealLocked(time.Now().UTC())
	c.prevWindowTail = m.TailHash
	c.count = 0
	c.windowHour = ""
	c.nsCounts = make(map[string]uint64)
	return &m
}

func (c *Chain) sealLocked(now time.Time) WindowManifest {
	nsCopy := make(map[string]uint64, len(c.nsCounts))
	for k, v := range c.nsCounts {
		nsCopy[k] = v
	}
	m := WindowManifest{
		SchemaVersion:   event.SchemaVersion,
		Cluster:         c.cluster,
		Shard:           c.shard,
		WindowHour:      c.windowHour,
		FirstSeq:        c.firstSeq,
		LastSeq:         c.seq,
		EventCount:      c.count,
		NamespaceCounts: nsCopy,
		PrevWindowTail:  c.prevWindowTail,
		TailHash:        c.prevHash,
		SealedAt:        now.UTC(),
	}
	m.ManifestHMAC = computeManifestHMAC(c.key, &m)
	return m
}

// VerifyEvents cryptographically verifies a sequence of events against a WindowManifest.
func VerifyEvents(key []byte, events []event.Event, manifest *WindowManifest) error {
	if manifest == nil {
		return errors.New("hashchain: manifest is required")
	}
	wantHMAC := computeManifestHMAC(key, manifest)
	if !hmac.Equal([]byte(wantHMAC), []byte(manifest.ManifestHMAC)) {
		return errors.New("hashchain: manifest HMAC mismatch")
	}
	if uint64(len(events)) != manifest.EventCount {
		return fmt.Errorf("hashchain: event count mismatch: got %d, manifest has %d", len(events), manifest.EventCount)
	}
	if manifest.EventCount > 0 && manifest.LastSeq != manifest.FirstSeq+manifest.EventCount-1 {
		return errors.New("hashchain: manifest sequence range is inconsistent")
	}
	counts := make(map[string]uint64)
	for i := range events {
		ns := events[i].Tenant.Namespace
		if ns == "" {
			ns = "_cluster"
		}
		counts[ns]++
	}
	if len(counts) != len(manifest.NamespaceCounts) {
		return errors.New("hashchain: namespace count set mismatch")
	}
	for ns, want := range manifest.NamespaceCounts {
		if counts[ns] != want {
			return fmt.Errorf("hashchain: namespace %q count mismatch", ns)
		}
	}
	prev := manifest.PrevWindowTail
	if prev == "" {
		prev = GenesisHash
	}
	expectedSeq := manifest.FirstSeq
	for i := range events {
		ev := &events[i]
		if ev.Integrity == nil {
			return fmt.Errorf("hashchain: event[%d] missing integrity block", i)
		}
		if ev.Integrity.WindowHour != manifest.WindowHour {
			return fmt.Errorf("hashchain: event[%d] windowHour %q != %q", i, ev.Integrity.WindowHour, manifest.WindowHour)
		}
		if ev.Integrity.Shard != manifest.Shard {
			return fmt.Errorf("hashchain: event[%d] shard %d != %d", i, ev.Integrity.Shard, manifest.Shard)
		}
		if ev.Integrity.Seq != expectedSeq {
			return fmt.Errorf("hashchain: event[%d] seq %d != expected %d", i, ev.Integrity.Seq, expectedSeq)
		}
		if ev.Integrity.PrevHash != prev {
			return fmt.Errorf("hashchain: event[%d] prevHash broken", i)
		}
		canonical, err := ev.CanonicalBytes()
		if err != nil {
			return err
		}
		gotHash := computeEventHash(key, manifest.WindowHour, manifest.Shard, ev.Integrity.Seq, prev, canonical)
		if !hmac.Equal([]byte(gotHash), []byte(ev.Integrity.EventHash)) {
			return fmt.Errorf("hashchain: event[%d] (id=%s) payload hash mismatch (tampered)", i, ev.EventID)
		}
		prev = gotHash
		expectedSeq++
	}
	if prev != manifest.TailHash {
		return errors.New("hashchain: final tailHash mismatch")
	}
	return nil
}

func computeEventHash(key []byte, windowHour string, shard int, seq uint64, prevHash string, canonical []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(windowHour))
	mac.Write([]byte{'|'})
	mac.Write(event.EncodeUint64LE(uint64(shard)))
	mac.Write([]byte{'|'})
	mac.Write(event.EncodeUint64LE(seq))
	mac.Write([]byte{'|'})
	mac.Write([]byte(prevHash))
	mac.Write([]byte{'|'})
	mac.Write(canonical)
	return "sha256:" + hex.EncodeToString(mac.Sum(nil))
}

func computeManifestHMAC(key []byte, m *WindowManifest) string {
	mac := hmac.New(sha256.New, key)
	fmt.Fprintf(mac, "%s|%s|%d|%s|%d|%d|%d|%s|%s|%s",
		m.SchemaVersion, m.Cluster, m.Shard, m.WindowHour,
		m.FirstSeq, m.LastSeq, m.EventCount, m.PrevWindowTail, m.TailHash,
		m.SealedAt.UTC().Format(time.RFC3339Nano))
	keys := make([]string, 0, len(m.NamespaceCounts))
	for k := range m.NamespaceCounts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(mac, "|%s=%d", k, m.NamespaceCounts[k])
	}
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
}
