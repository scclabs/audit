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

package sink

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/md5" // #nosec G501 -- S3 Object Lock requires Content-MD5 header per AWS S3 API spec
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/scclabs/audit/pkg/event"
	"github.com/scclabs/audit/pkg/hashchain"
)

// S3Config configures a pure-stdlib AWS SigV4 S3-compatible WORM archive sink.
type S3Config struct {
	Name                 string
	Endpoint             string // e.g. https://s3.internal.example.com
	Bucket               string
	Prefix               string
	Region               string
	AccessKeyID          string
	SecretAccessKey      string
	ObjectLockMode       string // COMPLIANCE | GOVERNANCE | ""
	ObjectLockRetainDays int
	Gzip                 bool
	AllowPrivateIPs      bool // explicit opt-in for internal S3 endpoints on private CIDRs
	HTTPClient           *http.Client
	Now                  func() time.Time
}

type S3Sink struct {
	cfg S3Config
	seq atomic.Uint64
}

func NewS3Sink(cfg S3Config) *S3Sink {
	if cfg.Name == "" {
		cfg.Name = "s3"
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = NewSafeHTTPClient(20*time.Second, !cfg.AllowPrivateIPs)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &S3Sink{cfg: cfg}
}

func (s *S3Sink) Name() string { return s.cfg.Name }

func (s *S3Sink) Export(ctx context.Context, events []event.Event) error {
	if len(events) == 0 {
		return nil
	}
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	for i := range events {
		if err := enc.Encode(&events[i]); err != nil {
			return err
		}
	}
	payload := raw.Bytes()
	ext := ".jsonl"
	contentType := "application/x-ndjson"
	if s.cfg.Gzip {
		var gzBuf bytes.Buffer
		gw := gzip.NewWriter(&gzBuf)
		if _, err := gw.Write(payload); err != nil {
			return err
		}
		if err := gw.Close(); err != nil {
			return err
		}
		payload = gzBuf.Bytes()
		ext = ".jsonl.gz"
		contentType = "application/gzip"
	}

	now := s.cfg.Now().UTC()
	key := path.Join(
		strings.Trim(s.cfg.Prefix, "/"),
		"date="+now.Format("2006-01-02"),
		"hour="+now.Format("15"),
		fmt.Sprintf("batch-%d-%06d%s", now.UnixNano(), s.seq.Add(1), ext),
	)
	return s.putObject(ctx, key, contentType, payload, now)
}

func (s *S3Sink) ExportManifest(ctx context.Context, m *hashchain.WindowManifest) error {
	if m == nil {
		return nil
	}
	payload, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	now := s.cfg.Now().UTC()
	safeHour := strings.ReplaceAll(m.WindowHour, ":", "-")
	key := path.Join(
		strings.Trim(s.cfg.Prefix, "/"),
		"manifests",
		fmt.Sprintf("manifest-%s-shard-%d-seq-%d.json", safeHour, m.Shard, m.FirstSeq),
	)
	return s.putObject(ctx, key, "application/json", payload, now)
}

func (s *S3Sink) putObject(ctx context.Context, objectKey, contentType string, payload []byte, now time.Time) error {
	base := strings.TrimRight(s.cfg.Endpoint, "/")
	fullURL := base + "/" + url.PathEscape(s.cfg.Bucket) + "/" + strings.TrimLeft(objectKey, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, fullURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(payload))
	req.Header.Set("Content-Type", contentType)

	md5Sum := md5.Sum(payload) // #nosec G401 -- required by S3 Object Lock API
	req.Header.Set("Content-MD5", base64.StdEncoding.EncodeToString(md5Sum[:]))

	if mode := strings.ToUpper(strings.TrimSpace(s.cfg.ObjectLockMode)); mode == "COMPLIANCE" || mode == "GOVERNANCE" {
		days := s.cfg.ObjectLockRetainDays
		if days <= 0 {
			days = 180
		}
		retainUntil := now.Add(time.Duration(days) * 24 * time.Hour).UTC().Format(time.RFC3339)
		req.Header.Set("x-amz-object-lock-mode", mode)
		req.Header.Set("x-amz-object-lock-retain-until-date", retainUntil)
	}

	signSigV4(req, payload, s.cfg.Region, "s3", s.cfg.AccessKeyID, s.cfg.SecretAccessKey, now)

	resp, err := s.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("s3 put %s failed (%d): %s", objectKey, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return nil
}

// signSigV4 signs req using AWS Signature Version 4 (pure stdlib).
func signSigV4(req *http.Request, payload []byte, region, service, accessKey, secretKey string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")
	payloadHash := sha256Hex(payload)

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	req.Header.Set("Host", req.URL.Host)

	headerNames := make([]string, 0, len(req.Header)+1)
	headerVals := make(map[string]string, len(req.Header)+1)
	for k, vals := range req.Header {
		lk := strings.ToLower(k)
		if lk == "authorization" {
			continue
		}
		headerNames = append(headerNames, lk)
		headerVals[lk] = strings.TrimSpace(strings.Join(vals, ","))
	}
	sort.Strings(headerNames)

	var canonHeaders strings.Builder
	for _, k := range headerNames {
		canonHeaders.WriteString(k)
		canonHeaders.WriteByte(':')
		canonHeaders.WriteString(headerVals[k])
		canonHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(headerNames, ";")
	canonReq := strings.Join([]string{
		req.Method,
		req.URL.EscapedPath(),
		req.URL.RawQuery,
		canonHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256Hex([]byte(canonReq)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHeaders, sig,
	))
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}
