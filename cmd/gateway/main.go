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
	"syscall"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/scclabs/audit/internal/gateway"
	"github.com/scclabs/audit/internal/ingest"
	"github.com/scclabs/audit/internal/store"
	"github.com/scclabs/audit/pkg/client"
	"github.com/scclabs/audit/pkg/event"
	"github.com/scclabs/audit/pkg/version"
)

func main() {
	var (
		listenAddr        = flag.String("listen-addr", ":8080", "HTTP listen address")
		clusterName       = flag.String("cluster-name", "local", "logical cluster identifier")
		platformNS        = flag.String("platform-namespace", "audit-system", "namespace holding AuditView CRDs")
		vlURL             = flag.String("victorialogs-url", "", "VictoriaLogs base URL")
		selfAuditURL      = flag.String("self-audit-url", "", "audit-ingestor /ingest/v1/events URL for self-audit")
		selfAuditToken    = flag.String("self-audit-token", os.Getenv("AUDIT_INGEST_TOKEN"), "optional bearer token for self-audit ingest")
		selfAuditCAFile   = flag.String("self-audit-ca-file", os.Getenv("AUDIT_INGEST_CA_FILE"), "optional PEM CA bundle for HTTPS --self-audit-url")
		selfAuditInsecure = flag.Bool("self-audit-insecure-skip-verify", false, "skip TLS verification for --self-audit-url (development only)")
		adminTokenHash    = flag.String("admin-token-hash", "", "optional hex SHA-256 cluster-admin token")
		stsJWKSURL        = flag.String("sts-jwks-url", "", "optional kp-apiserver /.well-known/jwks.json URL")
		stsAudience       = flag.String("sts-audience", "audit-gateway", "expected Ed25519 STS audience")
		recordingsDir     = flag.String("ssh-recordings-dir", "", "optional os.Root directory storing .cast files")
		enableUI          = flag.Bool("enable-ui", true, "serve embedded Audit Console SPA at /")
		kubeconfig        = flag.String("kubeconfig", "", "optional kubeconfig path")
	)
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	log.Info("starting audit-gateway", "version", version.Version, "cluster", *clusterName, "listen", *listenAddr)

	var backend store.Backend
	if *vlURL != "" {
		backend = store.NewVictoriaLogsStore(*vlURL, nil)
	} else {
		backend = store.NewMemoryStore(10000)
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

	var (
		cs  kubernetes.Interface
		dyn dynamic.Interface
	)
	if cfg, err := buildRestConfig(*kubeconfig); err == nil {
		if c, err := kubernetes.NewForConfig(cfg); err == nil {
			cs = c
		} else {
			log.Warn("create kubernetes clientset failed; workspace SA TokenReview disabled", "err", err)
		}
		if d, err := dynamic.NewForConfig(cfg); err == nil {
			dyn = d
		} else {
			log.Warn("create dynamic client failed; directory sync disabled", "err", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	dir := gateway.NewDirectory()
	var syncer *gateway.DirectorySyncer
	if dyn != nil {
		syncer = gateway.NewDirectorySyncer(dyn, dir, *platformNS, 15*time.Second, log)
		go syncer.Run(ctx)
	}

	var jwks *gateway.JWKSProvider
	if *stsJWKSURL != "" {
		jwks = gateway.NewJWKSProvider(*stsJWKSURL, nil, log)
		go jwks.Run(ctx, time.Minute)
	}

	auth := gateway.NewAuthenticator(gateway.AuthConfig{
		Directory:      dir,
		KubeClient:     cs,
		JWKS:           jwks,
		STSAudience:    *stsAudience,
		AdminTokenHash: *adminTokenHash,
	})

	var selfAuditFn func(event.Event)
	var emitter *client.Emitter
	if *selfAuditURL != "" {
		selfHC, err := client.NewHTTPClient(*selfAuditCAFile, *selfAuditInsecure, 5*time.Second)
		if err != nil {
			log.Error("configure self-audit http client failed", "err", err)
			os.Exit(1)
		}
		emitter = client.New(client.Config{
			Endpoint:    *selfAuditURL,
			BearerToken: *selfAuditToken,
			Cluster:     *clusterName,
			HTTPClient:  selfHC,
		})
		selfAuditFn = func(ev event.Event) { emitter.Emit(ev) }
	}

	srvHandler := gateway.NewServer(gateway.Config{
		Cluster:        *clusterName,
		SelfAuditSink:  selfAuditFn,
		RecordingStore: recStore,
		EnableUI:       *enableUI,
		ReadyCheck: func() bool {
			return syncer == nil || syncer.Ready()
		},
	}, auth, dir, backend)

	srv := &http.Server{
		Addr:              *listenAddr,
		Handler:           srvHandler.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("audit-gateway server failed", "err", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
	if emitter != nil {
		_ = emitter.Close(shutCtx)
	}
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
