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

package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/scclabs/audit/internal/enrich"
	"github.com/scclabs/audit/internal/ingest"
	"github.com/scclabs/audit/internal/sink"
	"github.com/scclabs/audit/internal/store"
	"github.com/scclabs/audit/internal/wal"
	"github.com/scclabs/audit/pkg/hashchain"
	"github.com/scclabs/audit/pkg/redact"
	"github.com/scclabs/audit/pkg/version"
)

func main() {
	var (
		listenAddr    = flag.String("listen-addr", ":8443", "HTTP listen address")
		clusterName   = flag.String("cluster-name", "local", "logical cluster identifier")
		shard         = flag.Int("shard", 0, "ingestor shard index")
		vlURL         = flag.String("victorialogs-url", "", "VictoriaLogs base URL (empty uses in-memory dev store)")
		walDir        = flag.String("wal-dir", "", "os.Root spill WAL directory")
		walMaxBytes   = flag.Int64("wal-max-bytes", wal.DefaultMaxBytes, "maximum WAL spill bytes")
		recordingsDir = flag.String("ssh-recordings-dir", "", "optional os.Root directory for sshgw .cast recordings")
		fileSinkDir   = flag.String("archive-file-dir", "", "optional os.Root local archive file sink directory")
		webhookURL    = flag.String("archive-webhook-url", "", "optional SIEM webhook export URL")
		webhookSecret = flag.String("archive-webhook-hmac-secret", os.Getenv("AUDIT_WEBHOOK_HMAC_SECRET"), "optional HMAC secret for webhook sink")
		s3Endpoint    = flag.String("s3-endpoint", "", "optional S3-compatible WORM archive endpoint")
		s3Bucket      = flag.String("s3-bucket", "", "S3 archive bucket")
		s3Prefix      = flag.String("s3-prefix", "audit", "S3 key prefix")
		s3Region      = flag.String("s3-region", "us-east-1", "S3 region")
		s3LockMode    = flag.String("s3-object-lock-mode", "", "COMPLIANCE | GOVERNANCE | empty")
		s3RetainDays  = flag.Int("s3-object-lock-days", 180, "S3 Object Lock retention days")
		s3AllowPriv   = flag.Bool("s3-allow-private-ips", false, "allow S3 endpoint on private/loopback IPs (disables SSRF guard)")
		ingestToken   = flag.String("ingest-bearer-token", os.Getenv("AUDIT_INGEST_TOKEN"), "bearer token required on /ingest/v1/* (required unless --allow-unauthenticated-ingest)")
		allowUnauth   = flag.Bool("allow-unauthenticated-ingest", false, "explicitly allow unauthenticated /ingest/v1/* for local development")
		tlsCertFile   = flag.String("tls-cert-file", os.Getenv("AUDIT_TLS_CERT_FILE"), "optional TLS server certificate PEM file for HTTPS listener")
		tlsKeyFile    = flag.String("tls-key-file", os.Getenv("AUDIT_TLS_KEY_FILE"), "optional TLS server private key PEM file for HTTPS listener")
		tlsSelfSigned = flag.Bool("tls-self-signed", false, "generate an ephemeral self-signed TLS certificate when --tls-cert-file/--tls-key-file are unset")
		tlsSANs       = flag.String("tls-san", "", "optional comma-separated extra DNS names or IP SANs for --tls-self-signed")
		hashKey       = flag.String("hash-chain-key", os.Getenv("AUDIT_HASH_CHAIN_KEY"), "HMAC-SHA256 sealing key for hash chain")
		dropSysRead   = flag.Bool("drop-readonly-system", true, "filter noisy K8s system read/lease traffic")
		enableEvents  = flag.Bool("enable-k8s-events-bridge", true, "watch KubePort operator events.k8s.io/v1")
		kubeconfig    = flag.String("kubeconfig", "", "optional kubeconfig path")
	)
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if strings.TrimSpace(*ingestToken) == "" && !*allowUnauth {
		log.Error("ingest bearer token is required; set AUDIT_INGEST_TOKEN or --ingest-bearer-token")
		os.Exit(1)
	}
	if strings.TrimSpace(*hashKey) == "" {
		log.Warn("hash-chain-key not configured; tamper-evident hash chaining disabled")
	}
	var extraSANs []string
	if strings.TrimSpace(*tlsSANs) != "" {
		extraSANs = strings.Split(*tlsSANs, ",")
	}
	serverTLS, err := ingest.BuildServerTLSConfig(ingest.TLSConfig{
		CertFile:   *tlsCertFile,
		KeyFile:    *tlsKeyFile,
		SelfSigned: *tlsSelfSigned,
		SANs:       extraSANs,
	})
	if err != nil {
		log.Error("configure ingestor tls failed", "err", err)
		os.Exit(1)
	}
	log.Info("starting audit-ingestor", "version", version.Version, "cluster", *clusterName, "listen", *listenAddr, "tls", serverTLS != nil)

	var backend store.Backend
	if *vlURL != "" {
		backend = store.NewVictoriaLogsStore(*vlURL, nil)
	} else {
		log.Warn("victorialogs-url not configured, using bounded in-memory store")
		backend = store.NewMemoryStore(50000)
	}

	var spillWAL *wal.SpillWAL
	if *walDir != "" {
		var err error
		spillWAL, err = wal.Open(*walDir, *walMaxBytes)
		if err != nil {
			log.Error("open spill wal failed", "err", err)
			os.Exit(1)
		}
		defer spillWAL.Close()
	}

	var recStore ingest.RecordingStore
	if *recordingsDir != "" {
		ls, err := ingest.OpenLocalRecordingStore(*recordingsDir)
		if err != nil {
			log.Error("open ssh recordings dir failed", "err", err)
			os.Exit(1)
		}
		defer ls.Close()
		recStore = ls
	}

	var sinks []sink.Sink
	if *fileSinkDir != "" {
		fs, err := sink.OpenFileSink("file-archive", *fileSinkDir)
		if err != nil {
			log.Error("open file sink failed", "err", err)
			os.Exit(1)
		}
		defer fs.Close()
		sinks = append(sinks, fs)
	}
	if *webhookURL != "" {
		sinks = append(sinks, sink.NewWebhookSink(sink.WebhookConfig{
			Name:       "siem-webhook",
			Endpoint:   *webhookURL,
			HMACSecret: *webhookSecret,
		}))
	}
	if *s3Endpoint != "" && *s3Bucket != "" {
		sinks = append(sinks, sink.NewS3Sink(sink.S3Config{
			Name:                 "s3-worm",
			Endpoint:             *s3Endpoint,
			Bucket:               *s3Bucket,
			Prefix:               *s3Prefix,
			Region:               *s3Region,
			AccessKeyID:          os.Getenv("AWS_ACCESS_KEY_ID"),
			SecretAccessKey:      os.Getenv("AWS_SECRET_ACCESS_KEY"),
			ObjectLockMode:       *s3LockMode,
			ObjectLockRetainDays: *s3RetainDays,
			Gzip:                 true,
			AllowPrivateIPs:      *s3AllowPriv,
		}))
	}
	dispatcher := sink.NewDispatcher(log, sinks...)

	var (
		cs     kubernetes.Interface
		lookup enrich.OwnerLookup
	)
	if restCfg, err := buildRestConfig(*kubeconfig); err == nil {
		if c, err := kubernetes.NewForConfig(restCfg); err == nil {
			cs = c
		}
		if mc, err := metadata.NewForConfig(restCfg); err == nil {
			lookup = &enrich.KubeOwnerLookup{Client: mc}
		}
	}

	enricher := enrich.New("", "", lookup)
	redactor := redact.New(redact.Config{})
	pipe := ingest.NewPipeline(ingest.PipelineConfig{
		Cluster:                   *clusterName,
		Shard:                     *shard,
		DropReadOnlySystemTraffic: *dropSysRead,
		IngestBearerToken:         *ingestToken,
		HashChainKey:              []byte(*hashKey),
		RecordingStore:            recStore,
		ExportCallback:            dispatcher.ExportAll,
		ManifestCallback: func(m *hashchain.WindowManifest) {
			dispatcher.ExportManifestAll(context.Background(), m)
		},
	}, enricher, redactor, backend, spillWAL, log)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *enableEvents && cs != nil {
		bridge := ingest.NewK8sEventsBridge(cs, pipe, *clusterName, nil, log)
		go bridge.Run(ctx)
	}

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           pipe.Handler(),
		TLSConfig:         serverTLS,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		var serveErr error
		if serverTLS != nil {
			serveErr = srv.ListenAndServeTLS("", "")
		} else {
			serveErr = srv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Error("http server failed", "err", serveErr)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	log.Info("shutting down audit-ingestor")
	shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
	_ = pipe.Close(shutCtx)
}

func buildRestConfig(kubeconfig string) (*rest.Config, error) {
	if kubeconfig != "" {
		return clientcmd.BuildConfigFromFlags("", kubeconfig)
	}
	if cfg, err := rest.InClusterConfig(); err == nil {
		return cfg, nil
	}
	return clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(),
		&clientcmd.ConfigOverrides{},
	).ClientConfig()
}
