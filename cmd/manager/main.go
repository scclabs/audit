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

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/scclabs/audit/internal/controller"
	"github.com/scclabs/audit/pkg/version"
)

func main() {
	var (
		externalURL       = flag.String("external-url", "https://audit.example.com", "external audit-gateway base URL")
		autoEnableLabel   = flag.String("auto-enable-selector", "audit.scclabs.dev/enabled=true", "namespace label selector for auto AuditTenant provisioning")
		reconcileInterval = flag.Duration("reconcile-interval", 30*time.Second, "reconciliation period")
		kubeconfig        = flag.String("kubeconfig", "", "optional kubeconfig path")
	)
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	log.Info("starting audit-manager", "version", version.Version, "selector", *autoEnableLabel)

	restCfg, err := buildRestConfig(*kubeconfig)
	if err != nil {
		log.Error("load kubeconfig failed", "err", err)
		os.Exit(1)
	}
	cs, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		log.Error("create clientset failed", "err", err)
		os.Exit(1)
	}
	dyn, err := dynamic.NewForConfig(restCfg)
	if err != nil {
		log.Error("create dynamic client failed", "err", err)
		os.Exit(1)
	}

	mgr := controller.NewManager(controller.ManagerConfig{
		ExternalGatewayURL: *externalURL,
		AutoEnableLabel:    *autoEnableLabel,
		ReconcileInterval:  *reconcileInterval,
	}, cs, dyn, log)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := mgr.Run(ctx); err != nil {
		log.Error("audit-manager exited with error", "err", err)
		os.Exit(1)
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
