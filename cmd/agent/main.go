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
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/scclabs/audit/internal/agent"
	"github.com/scclabs/audit/pkg/client"
	"github.com/scclabs/audit/pkg/version"
)

func main() {
	var (
		filePath         = flag.String("file", "/var/log/kubernetes/audit/audit.log", "audit log file path to tail")
		checkpointFile   = flag.String("checkpoint", "/var/lib/audit-agent/offset", "checkpoint offset file")
		ingestorURL      = flag.String("ingestor-otlp-url", "https://audit-ingestor.audit-system.svc:8443/ingest/v1/otlp", "audit-ingestor OTLP endpoint")
		ingestorCAFile   = flag.String("ingestor-ca-file", os.Getenv("AUDIT_INGEST_CA_FILE"), "optional PEM CA bundle for HTTPS audit-ingestor endpoints")
		ingestorInsecure = flag.Bool("ingestor-insecure-skip-verify", false, "skip TLS verification for HTTPS audit-ingestor endpoints (development only)")
		recordingURL     = flag.String("ingestor-recording-url", "", "optional audit-ingestor /ingest/v1/ssh-recordings endpoint")
		recordingDir     = flag.String("ssh-recording-dir", "", "optional sshgw recordings directory to archive")
		recordingNS      = flag.String("ssh-recording-namespace", "default", "namespace tag for archived recordings")
		gatewayName      = flag.String("ssh-gateway-name", "main", "SSHGateway name tag")
		bearerToken      = flag.String("bearer-token", os.Getenv("AUDIT_INGEST_TOKEN"), "optional bearer token")
		nodeName         = flag.String("node-name", os.Getenv("NODE_NAME"), "Kubernetes node name")
		serviceName      = flag.String("service-name", "kube-apiserver", "source component name")
	)
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	log.Info("starting audit-agent", "version", version.Version, "file", *filePath, "node", *nodeName)

	tailHC, err := client.NewHTTPClient(*ingestorCAFile, *ingestorInsecure, 10*time.Second)
	if err != nil {
		log.Error("configure audit-agent http client failed", "err", err)
		os.Exit(1)
	}
	uploadHC, err := client.NewHTTPClient(*ingestorCAFile, *ingestorInsecure, 30*time.Second)
	if err != nil {
		log.Error("configure audit-agent upload http client failed", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *recordingDir != "" && *recordingURL != "" {
		uploader := &agent.CastUploader{
			Dir:         *recordingDir,
			Namespace:   *recordingNS,
			GatewayName: *gatewayName,
			UploadURL:   *recordingURL,
			BearerToken: *bearerToken,
			QuietWindow: 10 * time.Second,
			HTTPClient:  uploadHC,
		}
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				if n, err := uploader.ScanOnce(ctx); err != nil {
					log.Warn("ssh recording upload failed", "err", err)
				} else if n > 0 {
					log.Info("uploaded sealed ssh recordings", "count", n)
				}
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
				}
			}
		}()
	}

	tailer := agent.NewFileTailer(agent.TailerConfig{
		FilePath:       *filePath,
		CheckpointFile: *checkpointFile,
		IngestorURL:    *ingestorURL,
		BearerToken:    *bearerToken,
		NodeName:       *nodeName,
		ServiceName:    *serviceName,
		HTTPClient:     tailHC,
	}, log)
	tailer.Run(ctx)
}
