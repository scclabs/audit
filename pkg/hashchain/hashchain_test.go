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

package hashchain

import (
	"testing"
	"time"

	"github.com/scclabs/audit/pkg/event"
)

func TestChainStampAndVerify(t *testing.T) {
	key := []byte("super-secret-sealing-key")
	chain := NewChain("prod-bj1", 0, key, "")

	base := time.Date(2026, 12, 21, 11, 5, 0, 0, time.UTC)
	events := []event.Event{
		{
			Timestamp: base,
			Source:    event.Source{Component: "kube-apiserver"},
			Category:  "resource.write",
			Action:    "devboxes.create",
			Actor:     event.Actor{Subject: "alice"},
			Tenant:    event.Tenant{Namespace: "acme"},
		},
		{
			Timestamp: base.Add(2 * time.Minute),
			Source:    event.Source{Component: "kp-apiserver"},
			Category:  "harbor.artifact",
			Action:    "artifact.delete",
			Actor:     event.Actor{Subject: "bob"},
			Tenant:    event.Tenant{Namespace: "acme"},
		},
	}
	for i := range events {
		events[i].Normalize("prod-bj1")
		sealed, err := chain.Stamp(&events[i])
		if err != nil {
			t.Fatalf("stamp %d: %v", i, err)
		}
		if sealed != nil {
			t.Fatalf("unexpected early seal on same hour")
		}
	}

	manifest := chain.SealCurrent()
	if manifest == nil {
		t.Fatal("expected manifest")
	}
	if err := VerifyEvents(key, events, manifest); err != nil {
		t.Fatalf("expected valid chain, got: %v", err)
	}

	// Tamper with one field and verify failure.
	tampered := make([]event.Event, len(events))
	copy(tampered, events)
	tampered[1].Actor.Subject = "mallory"
	if err := VerifyEvents(key, tampered, manifest); err == nil {
		t.Fatal("expected tamper detection failure")
	}

	// Dropping an event must fail.
	if err := VerifyEvents(key, events[:1], manifest); err == nil {
		t.Fatal("expected dropped event detection failure")
	}
}

func TestManifestHMACCoversNamespaceCountsAndSequenceRange(t *testing.T) {
	key := []byte("manifest-key")
	chain := NewChain("prod", 0, key, "")
	base := time.Date(2026, 12, 21, 11, 5, 0, 0, time.UTC)
	events := []event.Event{
		{
			Timestamp: base,
			Source:    event.Source{Component: "kube-apiserver"},
			Category:  "resource.write",
			Action:    "devboxes.create",
			Actor:     event.Actor{Subject: "alice"},
			Tenant:    event.Tenant{Namespace: "acme"},
		},
		{
			Timestamp: base.Add(time.Minute),
			Source:    event.Source{Component: "kube-apiserver"},
			Category:  "resource.write",
			Action:    "devboxes.create",
			Actor:     event.Actor{Subject: "bob"},
			Tenant:    event.Tenant{Namespace: "beta"},
		},
	}
	for i := range events {
		events[i].Normalize("prod")
		if _, err := chain.Stamp(&events[i]); err != nil {
			t.Fatalf("stamp %d: %v", i, err)
		}
	}
	manifest := chain.SealCurrent()
	if manifest == nil {
		t.Fatal("expected manifest")
	}
	if err := VerifyEvents(key, events, manifest); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}

	// Namespace counts are covered by the manifest HMAC.
	tampered := *manifest
	tampered.NamespaceCounts = make(map[string]uint64, len(manifest.NamespaceCounts))
	for k, v := range manifest.NamespaceCounts {
		tampered.NamespaceCounts[k] = v
	}
	tampered.NamespaceCounts["acme"]++
	if err := VerifyEvents(key, events, &tampered); err == nil {
		t.Fatal("expected namespace count tamper to fail HMAC verification")
	}

	// Even with a recomputed HMAC, inconsistent counts must fail semantic checks.
	tampered.ManifestHMAC = computeManifestHMAC(key, &tampered)
	if err := VerifyEvents(key, events, &tampered); err == nil {
		t.Fatal("expected namespace count mismatch to fail verification")
	}

	// Sequence range is covered by the manifest HMAC.
	seqTampered := *manifest
	seqTampered.LastSeq++
	if err := VerifyEvents(key, events, &seqTampered); err == nil {
		t.Fatal("expected sequence range tamper to fail HMAC verification")
	}
	seqTampered.ManifestHMAC = computeManifestHMAC(key, &seqTampered)
	if err := VerifyEvents(key, events, &seqTampered); err == nil {
		t.Fatal("expected inconsistent sequence range to fail verification")
	}

	// SealedAt is covered by the manifest HMAC.
	sealedTampered := *manifest
	sealedTampered.SealedAt = manifest.SealedAt.Add(time.Second)
	if err := VerifyEvents(key, events, &sealedTampered); err == nil {
		t.Fatal("expected SealedAt tamper to fail HMAC verification")
	}
}
