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
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/scclabs/audit/internal/store"
	"github.com/scclabs/audit/pkg/event"
	"github.com/scclabs/audit/pkg/hashchain"
	"github.com/scclabs/audit/pkg/version"
)

func main() {
	var (
		gatewayURL string
		token      string
		namespace  string
		jsonOut    bool
	)

	root := &cobra.Command{
		Use:   "kubectl-audit",
		Short: "Query, trace, and cryptographically verify KubePort audit logs",
	}
	root.PersistentFlags().StringVar(&gatewayURL, "gateway-url", os.Getenv("AUDIT_GATEWAY_URL"), "audit-gateway base URL")
	root.PersistentFlags().StringVar(&token, "token", os.Getenv("AUDIT_TOKEN"), "Bearer token (aud_u_*, aud_v_*, workspace SA JWT, or STS JWT)")
	root.PersistentFlags().StringVarP(&namespace, "namespace", "n", "", "tenant namespace (empty queries cluster scope as cluster-admin)")
	root.PersistentFlags().BoolVar(&jsonOut, "json", os.Getenv("KP_AGENT") == "1", "output machine-readable JSON")

	// query subcommand
	var (
		actor    string
		category string
		workload string
		outcome  string
		limit    int
	)
	queryCmd := &cobra.Command{
		Use:   "query",
		Short: "Query audit events from audit-gateway",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if gatewayURL == "" {
				return fmt.Errorf("--gateway-url or AUDIT_GATEWAY_URL is required")
			}
			base := strings.TrimRight(gatewayURL, "/")
			path := "/v1/events"
			if namespace != "" {
				path = "/v1/namespaces/" + url.PathEscape(namespace) + "/events"
			}
			q := url.Values{}
			if actor != "" {
				q.Set("actor", actor)
			}
			if category != "" {
				q.Set("category", category)
			}
			if workload != "" {
				q.Set("workload", workload)
			}
			if outcome != "" {
				q.Set("outcome", outcome)
			}
			if limit > 0 {
				q.Set("limit", fmt.Sprintf("%d", limit))
			}
			res, err := fetchEvents(base+path+"?"+q.Encode(), token)
			if err != nil {
				return err
			}
			return renderEvents(cmd.OutOrStdout(), res, jsonOut)
		},
	}
	queryCmd.Flags().StringVar(&actor, "actor", "", "filter by actor subject")
	queryCmd.Flags().StringVar(&category, "category", "", "filter by category")
	queryCmd.Flags().StringVar(&workload, "workload", "", "filter by 8-hop root workload name")
	queryCmd.Flags().StringVar(&outcome, "outcome", "", "filter by outcome (Success|Denied|Failure)")
	queryCmd.Flags().IntVar(&limit, "limit", 50, "maximum events to return")

	// trace subcommand
	traceCmd := &cobra.Command{
		Use:   "trace <correlation-id>",
		Short: "Trace correlated events across kp-apiserver, kube-apiserver, and operators",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if gatewayURL == "" {
				return fmt.Errorf("--gateway-url or AUDIT_GATEWAY_URL is required")
			}
			u := strings.TrimRight(gatewayURL, "/") + "/v1/traces/" + url.PathEscape(args[0])
			res, err := fetchEvents(u, token)
			if err != nil {
				return err
			}
			return renderEvents(cmd.OutOrStdout(), res, jsonOut)
		},
	}

	// verify-manifest subcommand
	var (
		eventsFile   string
		manifestFile string
		sealKey      string
	)
	verifyCmd := &cobra.Command{
		Use:   "verify-manifest",
		Short: "Offline cryptographic verification of archived JSONL audit events against a WindowManifest",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(sealKey) == "" {
				return fmt.Errorf("--key or AUDIT_HASH_CHAIN_KEY is required")
			}
			mRaw, err := os.ReadFile(manifestFile)
			if err != nil {
				return err
			}
			var manifest hashchain.WindowManifest
			if err := json.Unmarshal(mRaw, &manifest); err != nil {
				return err
			}
			events, err := readJSONLEvents(eventsFile)
			if err != nil {
				return err
			}
			if err := hashchain.VerifyEvents([]byte(sealKey), events, &manifest); err != nil {
				return err
			}
			if jsonOut {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(map[string]any{
					"verified":   true,
					"windowHour": manifest.WindowHour,
					"eventCount": manifest.EventCount,
					"tailHash":   manifest.TailHash,
				})
			}
			fmt.Fprintf(cmd.OutOrStdout(), "VERIFIED window=%s shard=%d events=%d tailHash=%s\n",
				manifest.WindowHour, manifest.Shard, manifest.EventCount, manifest.TailHash)
			return nil
		},
	}
	verifyCmd.Flags().StringVar(&eventsFile, "events", "", "path to archived JSONL events file")
	verifyCmd.Flags().StringVar(&manifestFile, "manifest", "", "path to WindowManifest JSON file")
	verifyCmd.Flags().StringVar(&sealKey, "key", os.Getenv("AUDIT_HASH_CHAIN_KEY"), "HMAC-SHA256 sealing key")
	_ = verifyCmd.MarkFlagRequired("events")
	_ = verifyCmd.MarkFlagRequired("manifest")

	versionCmd := &cobra.Command{
		Use:   "version",
		Short: "Print kubectl-audit version",
		RunE: func(cmd *cobra.Command, _ []string) error {
			info := version.Get()
			if jsonOut {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(info)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "kubectl-audit %s (%s %s)\n", info.Version, info.Commit, info.BuildDate)
			return nil
		},
	}

	// sessions subcommand
	sessionsCmd := &cobra.Command{
		Use:   "sessions",
		Short: "List indexed sshgw session recordings for a namespace",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if gatewayURL == "" || namespace == "" {
				return fmt.Errorf("--gateway-url and --namespace are required")
			}
			u := strings.TrimRight(gatewayURL, "/") + "/v1/namespaces/" + url.PathEscape(namespace) + "/sessions"
			res, err := fetchEvents(u, token)
			if err != nil {
				return err
			}
			return renderEvents(cmd.OutOrStdout(), res, jsonOut)
		},
	}

	// replay subcommand
	var rawCast bool
	replayCmd := &cobra.Command{
		Use:   "replay <session-id>",
		Short: "Stream and replay an sshgw asciicast v2 (.cast) recording from audit-gateway",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if gatewayURL == "" || namespace == "" {
				return fmt.Errorf("--gateway-url and --namespace are required")
			}
			u := strings.TrimRight(gatewayURL, "/") + "/v1/namespaces/" + url.PathEscape(namespace) + "/sessions/" + url.PathEscape(args[0]) + "/cast"
			req, err := http.NewRequest(http.MethodGet, u, nil)
			if err != nil {
				return err
			}
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				return fmt.Errorf("gateway returned %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
			}
			if rawCast {
				_, err = io.Copy(cmd.OutOrStdout(), resp.Body)
				return err
			}
			sc := bufio.NewScanner(resp.Body)
			sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
			first := true
			for sc.Scan() {
				if first {
					first = false
					continue // skip asciicast v2 header
				}
				var frame []any
				if err := json.Unmarshal(sc.Bytes(), &frame); err == nil && len(frame) >= 3 {
					if typ, _ := frame[1].(string); typ == "o" {
						if txt, _ := frame[2].(string); txt != "" {
							_, _ = io.WriteString(cmd.OutOrStdout(), txt)
						}
					}
				}
			}
			return sc.Err()
		},
	}
	replayCmd.Flags().BoolVar(&rawCast, "raw", false, "output raw asciicast v2 .cast stream")

	root.AddCommand(queryCmd, traceCmd, sessionsCmd, replayCmd, verifyCmd, versionCmd)
	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

func fetchEvents(endpoint, token string) (store.QueryResult, error) {
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return store.QueryResult{}, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	hc := &http.Client{Timeout: 15 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		return store.QueryResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return store.QueryResult{}, fmt.Errorf("gateway returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out store.QueryResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return store.QueryResult{}, err
	}
	return out, nil
}

func renderEvents(w io.Writer, res store.QueryResult, jsonOut bool) error {
	if jsonOut {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TIMESTAMP\tNS\tACTOR\tSOURCE\tACTION\tOUTCOME\tWORKLOAD")
	for i := range res.Items {
		ev := &res.Items[i]
		wl := "-"
		if ev.WorkloadRef != nil {
			wl = ev.WorkloadRef.Kind + "/" + ev.WorkloadRef.Name
		}
		ns := ev.Tenant.Namespace
		if ns == "" {
			ns = "<cluster>"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			ev.Timestamp.Format(time.RFC3339), ns, ev.Actor.Subject, ev.Source.Component, ev.Action, ev.Outcome.Result, wl)
	}
	return tw.Flush()
}

func readJSONLEvents(path string) ([]event.Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []event.Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev event.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, sc.Err()
}
