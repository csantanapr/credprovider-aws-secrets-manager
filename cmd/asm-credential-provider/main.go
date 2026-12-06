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

// Command asm-credential-provider serves substrate's CredentialProvider gRPC
// API from AWS Secrets Manager. The egress gateway calls it to resolve
// ate-secret:// URIs for credential injection; it is the only component in
// that path with Secrets Manager access.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"google.golang.org/grpc"

	"go.ate.dev/substrate/api/credprovider/v1"

	"plugins.go.ate.dev/credprovider-aws-secrets-manager/internal/mtls"
	"plugins.go.ate.dev/credprovider-aws-secrets-manager/internal/provider"
)

var (
	listenAddr   = flag.String("listen-address", ":50051", "gRPC listen address")
	healthAddr   = flag.String("health-address", ":9090", "HTTP listen address for /healthz and /readyz")
	serverBundle = flag.String("server-cred-bundle", "", "credential bundle (PKCS#8 key and certificate chain) presented for serving TLS (required)")
	clientCAFile = flag.String("client-ca-file", "", "trust bundle the caller's client certificate must chain to (required)")
	// No default: the gateway's namespace and ServiceAccount are known only to
	// the deployment.
	injectorIdentity = flag.String("injector-identity", "", "SPIFFE ID the caller's client certificate must carry: substrate's egress gateway, e.g. spiffe://<trust-domain>/ns/<namespace>/sa/atenet-egress (required)")
	secretPolicyFile = flag.String("secret-policy-file", "", "path to the atespace→secret authorization YAML (required)")
	logLevel         = flag.String("log-level", "info", "one of debug, info, warn, error")
	drainGrace       = flag.Duration("drain-grace", 5*time.Second, "how long to wait for in-flight RPCs on shutdown before a hard stop")
	// Stays under the egress gateway's 4s budget for resolving a request's
	// credentials, after which it answers 503 itself.
	fetchTimeout   = flag.Duration("fetch-timeout", 2*time.Second, "how long a single Secrets Manager read may take, retries included; keep it under the egress gateway's injection timeout")
	secretCacheTTL = flag.Duration("secret-cache-ttl", 10*time.Second, "how long a secret version's payload is cached; a change in Secrets Manager can take that long, plus one read, to show; 0 disables the cache")
)

// version is set at build time with -ldflags "-X main.version=v0.1.0".
var version string

func main() {
	flag.Parse()

	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		fmt.Fprintf(os.Stderr, "invalid --log-level %q: %v\n", *logLevel, err)
		os.Exit(2)
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	slog.Info("starting asm-credential-provider", slog.String("version", buildVersion()))
	if err := run(context.Background()); err != nil {
		slog.Error("asm-credential-provider exited with error", slog.Any("err", err))
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	if *serverBundle == "" {
		return errors.New("--server-cred-bundle is required")
	}
	if *clientCAFile == "" {
		return errors.New("--client-ca-file is required")
	}
	if *injectorIdentity == "" {
		return errors.New("--injector-identity is required")
	}
	if *secretPolicyFile == "" {
		return errors.New("--secret-policy-file is required")
	}
	if *fetchTimeout <= 0 {
		return fmt.Errorf("--fetch-timeout must be positive, got %v", *fetchTimeout)
	}
	if *secretCacheTTL < 0 {
		return fmt.Errorf("--secret-cache-ttl must not be negative, got %v (0 disables the cache)", *secretCacheTTL)
	}
	authz, err := provider.LoadSecretAuthorizer(*secretPolicyFile)
	if err != nil {
		return fmt.Errorf("secret policy: %w", err)
	}
	slog.Info("loaded secret authorization policy", slog.String("file", *secretPolicyFile))

	creds, err := mtls.ServerCredentials(mtls.Config{
		ServerBundle:   *serverBundle,
		ClientCAFile:   *clientCAFile,
		CallerIdentity: *injectorIdentity,
	})
	if err != nil {
		return fmt.Errorf("server credentials: %w", err)
	}
	slog.Info("admitting callers", slog.String("client_ca", *clientCAFile), slog.String("required_san", *injectorIdentity))

	// The default credential chain: EKS Pod Identity or IRSA on EKS. The node's
	// instance profile is off the chain, so a missing association fails at
	// startup instead of reading as the node.
	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithEC2IMDSClientEnableState(imds.ClientDisabled),
		// Two attempts fit within the fetch timeout.
		config.WithRetryer(func() aws.Retryer { return retry.AddWithMaxAttempts(retry.NewStandard(), 2) }),
	)
	if err != nil {
		return fmt.Errorf("aws config: %w", err)
	}
	// Fail startup if no credentials resolve, and learn the account a secret
	// can be read from by name. GetCallerIdentity needs no grant.
	idCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	id, err := sts.NewFromConfig(cfg).GetCallerIdentity(idCtx, &sts.GetCallerIdentityInput{})
	cancel()
	if err != nil {
		return fmt.Errorf("resolving the provider's AWS identity: %w", err)
	}
	slog.Info("AWS identity", slog.String("arn", aws.ToString(id.Arn)))
	// The caller's ARN names its partition, so none is mapped from Regions.
	idARN, err := arn.Parse(aws.ToString(id.Arn))
	if err != nil {
		return fmt.Errorf("parsing the provider's AWS identity: %w", err)
	}

	srv := grpc.NewServer(grpc.Creds(creds))
	credprovider.RegisterCredentialProviderServer(srv,
		provider.NewServer(secretsmanager.NewFromConfig(cfg), authz, idARN.Partition, aws.ToString(id.Account), cfg.Region, *fetchTimeout, *secretCacheTTL))

	grpcLis, err := (&net.ListenConfig{}).Listen(ctx, "tcp", *listenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", *listenAddr, err)
	}
	healthLis, err := (&net.ListenConfig{}).Listen(ctx, "tcp", *healthAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", *healthAddr, err)
	}
	var ready atomic.Bool
	healthSrv := &http.Server{Handler: healthHandler(&ready), ReadHeaderTimeout: 10 * time.Second}
	healthDone := make(chan error, 1)
	go func() { healthDone <- healthSrv.Serve(healthLis) }()

	shutdownCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	shutdownErr := make(chan error, 1)
	go func() {
		var err error
		select {
		case <-shutdownCtx.Done():
			slog.Info("shutting down")
		case err = <-healthDone:
			err = fmt.Errorf("health server: %w", err)
		}
		ready.Store(false)
		gracefulStop(srv, *drainGrace)
		_ = healthSrv.Close()
		shutdownErr <- err
	}()

	ready.Store(true)
	slog.Info("asm-credential-provider listening", slog.String("address", grpcLis.Addr().String()), slog.String("health_address", healthLis.Addr().String()))
	// ErrServerStopped means shutdown began before Serve started: not a failure.
	if err := srv.Serve(grpcLis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		return fmt.Errorf("serving: %w", err)
	}
	return <-shutdownErr
}

// gracefulStop lets in-flight RPCs finish for up to grace, then forces the
// server down.
func gracefulStop(srv *grpc.Server, grace time.Duration) {
	done := make(chan struct{})
	go func() {
		srv.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(grace):
		slog.Warn("graceful shutdown timed out; forcing stop", slog.Duration("grace", grace))
		srv.Stop()
	}
}

// healthHandler serves /healthz, which always succeeds so a draining pod is not
// restarted, and /readyz, which succeeds only while ready is set.
func healthHandler(ready *atomic.Bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	return mux
}

// buildVersion returns the release or module version, else "dev", plus the VCS
// revision when the build recorded one.
func buildVersion() string {
	v := version
	info, ok := debug.ReadBuildInfo()
	if !ok {
		if v == "" {
			return "dev"
		}
		return v
	}
	if v == "" && info.Main.Version != "" && info.Main.Version != "(devel)" {
		v = info.Main.Version
	}
	if v == "" {
		v = "dev"
	}
	var revision, modified string
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			modified = s.Value
		}
	}
	if revision == "" {
		return v
	}
	if modified == "true" {
		revision += "-dirty"
	}
	return v + " commit=" + revision
}
