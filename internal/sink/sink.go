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

// Package sink implements zero-trust, isolated concurrent export sinks
// (S3 SigV4 with Object Lock WORM, HMAC Webhook, os.Root File) with SSRF dial guards.
package sink

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/scclabs/audit/pkg/event"
	"github.com/scclabs/audit/pkg/hashchain"
)

// Sink exports redacted audit events and sealed UTC hour WindowManifests.
type Sink interface {
	Name() string
	Export(ctx context.Context, events []event.Event) error
	ExportManifest(ctx context.Context, m *hashchain.WindowManifest) error
}

// Dispatcher fans out event batches and manifests to multiple sinks concurrently
// with per-sink isolation so one failing sink never stalls healthy sinks.
type Dispatcher struct {
	sinks []Sink
	log   *slog.Logger
}

func NewDispatcher(log *slog.Logger, sinks ...Sink) *Dispatcher {
	if log == nil {
		log = slog.Default()
	}
	return &Dispatcher{sinks: sinks, log: log}
}

func (d *Dispatcher) ExportAll(ctx context.Context, events []event.Event) {
	if d == nil || len(d.sinks) == 0 || len(events) == 0 {
		return
	}
	var wg sync.WaitGroup
	for _, s := range d.sinks {
		wg.Add(1)
		go func(target Sink) {
			defer wg.Done()
			sCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			if err := target.Export(sCtx, events); err != nil {
				d.log.Warn("audit sink export failed", "sink", target.Name(), "count", len(events), "err", err)
			}
		}(s)
	}
	wg.Wait()
}

func (d *Dispatcher) ExportManifestAll(ctx context.Context, m *hashchain.WindowManifest) {
	if d == nil || len(d.sinks) == 0 || m == nil {
		return
	}
	var wg sync.WaitGroup
	for _, s := range d.sinks {
		wg.Add(1)
		go func(target Sink) {
			defer wg.Done()
			sCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			if err := target.ExportManifest(sCtx, m); err != nil {
				d.log.Warn("audit sink manifest export failed", "sink", target.Name(), "window", m.WindowHour, "err", err)
			}
		}(s)
	}
	wg.Wait()
}

// NewSafeHTTPClient builds an HTTP client with optional SSRF IP filtering
// (blocking loopback, link-local cloud metadata 169.254.169.254, and private CIDRs).
func NewSafeHTTPClient(timeout time.Duration, blockPrivateIPs bool) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			for _, ipAddr := range ips {
				if blockPrivateIPs && isBlockedIP(ipAddr.IP) {
					return nil, fmt.Errorf("sink ssrf guard: blocked destination IP %s", ipAddr.IP.String())
				}
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				err = dialErr
			}
			if err == nil {
				err = errors.New("sink: no dialable IP addresses resolved")
			}
			return nil, err
		},
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}

func isBlockedIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// 100.64.0.0/10 carrier-grade NAT, 0.0.0.0/8 "this network", and limited broadcast.
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
		if ip4[0] == 0 || (ip4[0] == 255 && ip4[1] == 255 && ip4[2] == 255 && ip4[3] == 255) {
			return true
		}
	}
	return false
}
