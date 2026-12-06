// Copyright 2026 The Agent Substrate Authors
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
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

// /healthz passes regardless of readiness; /readyz follows the ready flag.
func TestHealthHandler(t *testing.T) {
	var ready atomic.Bool
	h := healthHandler(&ready)

	get := func(path string) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec.Code
	}

	if got := get("/healthz"); got != http.StatusOK {
		t.Errorf("/healthz before ready = %d, want 200", got)
	}
	if got := get("/readyz"); got != http.StatusServiceUnavailable {
		t.Errorf("/readyz before ready = %d, want 503", got)
	}
	ready.Store(true)
	if got := get("/readyz"); got != http.StatusOK {
		t.Errorf("/readyz when ready = %d, want 200", got)
	}
	ready.Store(false)
	if got := get("/readyz"); got != http.StatusServiceUnavailable {
		t.Errorf("/readyz while draining = %d, want 503", got)
	}
	if got := get("/healthz"); got != http.StatusOK {
		t.Errorf("/healthz while draining = %d, want 200", got)
	}
}

// run rejects a missing flag, an unreadable file, a non-positive fetch timeout
// or a negative cache TTL before it reads AWS credentials or binds a port.
func TestRunRejectsBadFlags(t *testing.T) {
	const caller = "spiffe://cluster.local/ns/ate-system/sa/atenet-egress"
	policy := filepath.Join(t.TempDir(), "secret-policy.yaml")
	if err := os.WriteFile(policy, []byte("policies: []\n"), 0o600); err != nil {
		t.Fatalf("writing the policy: %v", err)
	}
	absent := filepath.Join(t.TempDir(), "absent")
	tests := []struct {
		name             string
		serverBundle     string
		clientCAFile     string
		injectorIdentity string
		policyFile       string
		fetchTimeout     time.Duration
		secretCacheTTL   time.Duration
		wantErr          string
		// wantIs, if set, must be in the error chain.
		wantIs error
	}{
		{name: "no server bundle", clientCAFile: "/ca.pem", injectorIdentity: caller, policyFile: policy, wantErr: "--server-cred-bundle"},
		{name: "no client CA", serverBundle: "/bundle.pem", injectorIdentity: caller, policyFile: policy, wantErr: "--client-ca-file"},
		{name: "no injector identity", serverBundle: "/bundle.pem", clientCAFile: "/ca.pem", policyFile: policy, wantErr: "--injector-identity"},
		{name: "no secret policy", serverBundle: "/bundle.pem", clientCAFile: "/ca.pem", injectorIdentity: caller, wantErr: "--secret-policy-file"},
		{name: "secret policy unreadable", serverBundle: "/bundle.pem", clientCAFile: "/ca.pem", injectorIdentity: caller, policyFile: absent, wantErr: "secret policy", wantIs: fs.ErrNotExist},
		{name: "fetch timeout not positive", serverBundle: "/bundle.pem", clientCAFile: "/ca.pem", injectorIdentity: caller, policyFile: policy, fetchTimeout: -time.Second, wantErr: "--fetch-timeout"},
		{name: "secret cache TTL negative", serverBundle: "/bundle.pem", clientCAFile: "/ca.pem", injectorIdentity: caller, policyFile: policy, secretCacheTTL: -time.Second, wantErr: "--secret-cache-ttl"},
		{name: "client CA unreadable", serverBundle: "/bundle.pem", clientCAFile: absent, injectorIdentity: caller, policyFile: policy, wantErr: "server credentials", wantIs: fs.ErrNotExist},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			origBundle, origCA, origIdentity, origPolicy, origTimeout, origTTL := *serverBundle, *clientCAFile, *injectorIdentity, *secretPolicyFile, *fetchTimeout, *secretCacheTTL
			t.Cleanup(func() {
				*serverBundle, *clientCAFile, *injectorIdentity, *secretPolicyFile, *fetchTimeout, *secretCacheTTL = origBundle, origCA, origIdentity, origPolicy, origTimeout, origTTL
			})
			*serverBundle, *clientCAFile, *injectorIdentity, *secretPolicyFile = tc.serverBundle, tc.clientCAFile, tc.injectorIdentity, tc.policyFile
			if tc.fetchTimeout != 0 {
				*fetchTimeout = tc.fetchTimeout
			}
			if tc.secretCacheTTL != 0 {
				*secretCacheTTL = tc.secretCacheTTL
			}

			err := run(context.Background())
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("run() error = %v, want one mentioning %q", err, tc.wantErr)
			}
			if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
				t.Errorf("run() error = %v, want one wrapping %v", err, tc.wantIs)
			}
		})
	}
}

func TestBuildVersionPrefersExplicitVersion(t *testing.T) {
	orig := version
	t.Cleanup(func() { version = orig })

	version = "v9.9.9"
	if got := buildVersion(); !strings.HasPrefix(got, "v9.9.9") {
		t.Errorf("buildVersion() = %q, want it to start with v9.9.9", got)
	}
	version = ""
	if got := buildVersion(); got == "" {
		t.Error("buildVersion() is empty without an explicit version")
	}
}

// One client serves every region: the per-call region override moves the
// request to that region's endpoint.
func TestRegionOverrideSelectsEndpoint(t *testing.T) {
	var host atomic.Value
	hc := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		host.Store(r.URL.Host)
		return nil, errors.New("stop")
	})
	client := secretsmanager.NewFromConfig(aws.Config{
		Region:           "us-east-1",
		Credentials:      credentials.NewStaticCredentialsProvider("id", "secret", ""),
		HTTPClient:       hc,
		RetryMaxAttempts: 1,
	})
	for _, region := range []string{"us-west-2", "eu-central-1"} {
		_, _ = client.GetSecretValue(context.Background(),
			&secretsmanager.GetSecretValueInput{SecretId: aws.String("x")},
			func(o *secretsmanager.Options) { o.Region = region })
		if want := "secretsmanager." + region + ".amazonaws.com"; host.Load() != want {
			t.Errorf("override %s sent the request to %v, want %s", region, host.Load(), want)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }
