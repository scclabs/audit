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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// TLSConfig configures optional HTTPS serving for audit-ingestor.
// Kubernetes kube-apiserver (k8s.io/client-go/tools/clientcmd) refuses to send
// Bearer tokens over plain HTTP; serving TLS allows kube-apiserver audit
// webhooks to authenticate with Bearer tokens and verify server identity.
type TLSConfig struct {
	CertFile   string
	KeyFile    string
	SelfSigned bool
	SANs       []string
}

// BuildServerTLSConfig returns a *tls.Config when TLS is enabled, or (nil, nil)
// when plain HTTP is configured. When CertFile and KeyFile are provided,
// certificates are reloaded automatically whenever their file mtime changes.
func BuildServerTLSConfig(cfg TLSConfig) (*tls.Config, error) {
	certFile := strings.TrimSpace(cfg.CertFile)
	keyFile := strings.TrimSpace(cfg.KeyFile)

	if (certFile == "") != (keyFile == "") {
		return nil, errors.New("ingest tls: --tls-cert-file and --tls-key-file must be set together")
	}

	if certFile != "" && keyFile != "" {
		reloader, err := newCertReloader(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		return &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: reloader.GetCertificate,
		}, nil
	}

	if cfg.SelfSigned {
		cert, err := generateSelfSignedCert(cfg.SANs)
		if err != nil {
			return nil, err
		}
		return &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}, nil
	}

	return nil, nil
}

type certReloader struct {
	certFile string
	keyFile  string

	mu        sync.RWMutex
	cert      *tls.Certificate
	certMtime time.Time
	keyMtime  time.Time
}

func newCertReloader(certFile, keyFile string) (*certReloader, error) {
	r := &certReloader{
		certFile: certFile,
		keyFile:  keyFile,
	}
	if err := r.reloadIfNeeded(true); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *certReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	_ = r.reloadIfNeeded(false)
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.cert == nil {
		return nil, errors.New("ingest tls: no certificate loaded")
	}
	return r.cert, nil
}

func (r *certReloader) reloadIfNeeded(force bool) error {
	cInfo, err := os.Stat(r.certFile)
	if err != nil {
		if force {
			return fmt.Errorf("ingest tls: stat cert %q: %w", r.certFile, err)
		}
		return nil
	}
	kInfo, err := os.Stat(r.keyFile)
	if err != nil {
		if force {
			return fmt.Errorf("ingest tls: stat key %q: %w", r.keyFile, err)
		}
		return nil
	}

	r.mu.RLock()
	unchanged := !force && r.cert != nil && cInfo.ModTime().Equal(r.certMtime) && kInfo.ModTime().Equal(r.keyMtime)
	r.mu.RUnlock()
	if unchanged {
		return nil
	}

	pair, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		if force {
			return fmt.Errorf("ingest tls: load keypair: %w", err)
		}
		return err
	}

	r.mu.Lock()
	r.cert = &pair
	r.certMtime = cInfo.ModTime()
	r.keyMtime = kInfo.ModTime()
	r.mu.Unlock()
	return nil
}

func generateSelfSignedCert(extraSANs []string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("ingest tls: generate ecdsa key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("ingest tls: generate serial: %w", err)
	}

	dnsNames := []string{
		"localhost",
		"audit-ingestor",
		"audit-ingestor.audit-system",
		"audit-ingestor.audit-system.svc",
		"audit-ingestor.audit-system.svc.cluster.local",
	}
	ips := []net.IP{
		net.ParseIP("127.0.0.1"),
		net.ParseIP("::1"),
	}
	seenDNS := make(map[string]struct{}, len(dnsNames))
	for _, d := range dnsNames {
		seenDNS[d] = struct{}{}
	}
	for _, raw := range extraSANs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			ips = append(ips, ip)
			continue
		}
		if _, exists := seenDNS[s]; !exists {
			seenDNS[s] = struct{}{}
			dnsNames = append(dnsNames, s)
		}
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "audit-ingestor.audit-system.svc",
			Organization: []string{"scclabs"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("ingest tls: create self-signed cert: %w", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}
