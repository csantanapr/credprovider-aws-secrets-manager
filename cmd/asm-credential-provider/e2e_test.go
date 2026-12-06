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

//go:build e2e

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	smtypes "github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"go.ate.dev/substrate/api/credprovider/v1"
)

// These tests run the provider's own run() against Secrets Manager: the AWS
// Emulator when E2E_TARGET=emulator, or the AWS account of the ambient
// credentials when E2E_TARGET=aws. `make e2e` starts the emulator and sets
// the target; see the README.

const (
	gateway   = "spiffe://cluster.local/ns/ate-system/sa/atenet-egress"
	serverDNS = "asm-credential-provider.ate-system.svc"
	actorA    = "spiffe://substrate-actor.local/actor/team-a/agent"
	actorB    = "spiffe://substrate-actor.local/actor/team-b/agent"
	// cacheTTL is short so rotation shows within the test, and long enough
	// that a fetch right after a rotation still hits the cache.
	cacheTTL = 3 * time.Second
)

// env is one e2e run: the Secrets Manager the tests write to, the secrets'
// name prefix, and a connected client of the running provider.
type env struct {
	target  string
	sm      *secretsmanager.Client
	account string
	region  string
	prefix  string
	client  credprovider.CredentialProviderClient
	pki     *pki
	addr    string

	// owner is a client of a second account, set only for the opt-in
	// cross-account test; ownerAccount and kmsKey go with it.
	owner        *secretsmanager.Client
	ownerAccount string
	kmsKey       string
}

func TestE2E(t *testing.T) {
	target := os.Getenv("E2E_TARGET")
	if target != "emulator" && target != "aws" {
		t.Skip("E2E_TARGET is not emulator or aws; run make e2e")
	}
	e := setup(t, target)

	t.Run("fetches the current value", func(t *testing.T) {
		name := e.secret(t, "plain", "value-1")
		if got := e.fetch(t, actorA, e.uri(name, "version-stages/AWSCURRENT")); got != "value-1" {
			t.Errorf("fetched %q, want value-1", got)
		}
	})

	t.Run("fetches one key of a JSON payload", func(t *testing.T) {
		name := e.secret(t, "json", `{"api_key":"k-1","other":1e999}`)
		if got := e.fetch(t, actorA, e.uri(name, "version-stages/AWSCURRENT/keys/api_key")); got != "k-1" {
			t.Errorf("fetched %q, want k-1", got)
		}
	})

	t.Run("omitted account, Region and version selector read the provider's AWSCURRENT", func(t *testing.T) {
		name := e.secret(t, "defaults", `{"api_key":"k-2"}`)
		host := "ate-secret://secretsmanager.amazonaws.com"
		for uri, want := range map[string]string{
			host + "/secrets/" + name:                                            `{"api_key":"k-2"}`,
			host + "/secrets/" + name + "/keys/api_key":                          "k-2",
			host + "/accounts/" + e.account + "/secrets/" + name:                 `{"api_key":"k-2"}`,
			host + "/regions/" + e.region + "/secrets/" + name + "/keys/api_key": "k-2",
		} {
			if got := e.fetch(t, actorA, uri); got != want {
				t.Errorf("fetched %q from %s, want %q", got, uri, want)
			}
		}
	})

	t.Run("fetches a binary payload verbatim", func(t *testing.T) {
		name := e.prefix + "binary"
		payload := []byte{0, 1, 2, 0xff}
		e.create(t, &secretsmanager.CreateSecretInput{Name: aws.String(name), SecretBinary: payload})
		if got := e.fetch(t, actorA, e.uri(name, "version-stages/AWSCURRENT")); got != string(payload) {
			t.Errorf("fetched %x, want %x", got, payload)
		}
	})

	t.Run("picks up a rotated value after the cache TTL", func(t *testing.T) {
		name := e.secret(t, "rotated", "old")
		first := e.versionOf(t, name)
		current := e.uri(name, "version-stages/AWSCURRENT")
		if got := e.fetch(t, actorA, current); got != "old" {
			t.Fatalf("fetched %q before rotation, want old", got)
		}
		if _, err := e.sm.PutSecretValue(context.Background(), &secretsmanager.PutSecretValueInput{
			SecretId: aws.String(name), SecretString: aws.String("new")}); err != nil {
			t.Fatal(err)
		}
		if got := e.fetch(t, actorA, current); got != "old" {
			t.Errorf("fetched %q right after rotation, want the cached old", got)
		}
		time.Sleep(cacheTTL + time.Second)
		if got := e.fetch(t, actorA, current); got != "new" {
			t.Errorf("fetched %q after the cache TTL, want new", got)
		}
		if got := e.fetch(t, actorA, e.uri(name, "version-stages/AWSPREVIOUS")); got != "old" {
			t.Errorf("AWSPREVIOUS fetched %q, want old", got)
		}
		if got := e.fetch(t, actorA, "ate-secret://secretsmanager.amazonaws.com/secrets/"+name); got != "new" {
			t.Errorf("a URI without a selector fetched %q, want the current new", got)
		}
		if got := e.fetch(t, actorA, e.uri(name, "versions/"+first)); got != "old" {
			t.Errorf("the first version fetched %q, want old", got)
		}
	})

	t.Run("a missing secret is NotFound without the AWS message", func(t *testing.T) {
		err := e.fetchErr(actorA, e.uri(e.prefix+"missing", "version-stages/AWSCURRENT"))
		wantCode(t, err, codes.NotFound)
		if strings.Contains(err.Error(), "can't find") {
			t.Errorf("error %q repeats the AWS message", err)
		}
	})

	t.Run("an atespace the policy does not grant is refused", func(t *testing.T) {
		name := e.secret(t, "denied-atespace", "value")
		wantCode(t, e.fetchErr(actorB, e.uri(name, "version-stages/AWSCURRENT")), codes.PermissionDenied)
	})

	t.Run("a resource policy deny is PermissionDenied without the AWS message", func(t *testing.T) {
		// The emulator does not evaluate policies as AWS does, but it applies
		// an explicit Deny in a secret's resource policy.
		name := e.secret(t, "resource-deny", "value")
		const deny = `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*",` +
			`"Action":"secretsmanager:GetSecretValue","Resource":"*"}]}`
		if _, err := e.sm.PutResourcePolicy(context.Background(), &secretsmanager.PutResourcePolicyInput{
			SecretId: aws.String(name), ResourcePolicy: aws.String(deny)}); err != nil {
			t.Fatal(err)
		}
		err := e.fetchErr(actorA, e.uri(name, "version-stages/AWSCURRENT"))
		wantCode(t, err, codes.PermissionDenied)
		if strings.Contains(err.Error(), "not authorized") {
			t.Errorf("error %q repeats the AWS message", err)
		}
	})

	t.Run("a secret in another account is refused", func(t *testing.T) {
		if e.target == "emulator" {
			t.Skip("the emulator keeps one account and serves any account ID in an ARN from it")
		}
		// No resource policy there admits this account, so AWS refuses the
		// read by ARN.
		err := e.fetchErr(actorA, uriFor(otherAccount, e.region, e.prefix+"elsewhere", "version-stages/AWSCURRENT"))
		wantCode(t, err, codes.PermissionDenied)
	})

	// Opt-in: needs a second account and a customer managed key in it. Run
	// `make e2e-xacct-key` once, then pass E2E_XACCOUNT_OWNER_PROFILE.
	t.Run("a secret in another account is read through its customer managed key", func(t *testing.T) {
		if e.owner == nil {
			t.Skip("opt-in: set E2E_TARGET=aws and E2E_XACCOUNT_OWNER_PROFILE; make e2e-xacct-key creates the key")
		}
		if e.ownerAccount == e.account {
			t.Skipf("E2E_XACCOUNT_OWNER_PROFILE is the ambient account %s; the test needs two accounts", e.account)
		}
		name := e.prefix + "xacct"
		createIn(t, e.owner, &secretsmanager.CreateSecretInput{
			Name: aws.String(name), SecretString: aws.String(`{"api_key":"k-x"}`), KmsKeyId: aws.String(e.kmsKey)})
		if _, err := e.owner.PutResourcePolicy(context.Background(), &secretsmanager.PutResourcePolicyInput{
			SecretId: aws.String(name),
			ResourcePolicy: aws.String(fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow",`+
				`"Principal":{"AWS":"arn:aws:iam::%s:root"},"Action":"secretsmanager:GetSecretValue","Resource":"*"}]}`, e.account)),
		}); err != nil {
			t.Fatal(err)
		}
		// A new resource policy can take a moment to apply.
		uri := uriFor(e.ownerAccount, e.region, name, "version-stages/AWSCURRENT/keys/api_key")
		var got string
		var err error
		for range 10 {
			var resp *credprovider.FetchSecretResponse
			if resp, err = e.client.FetchSecret(context.Background(), &credprovider.FetchSecretRequest{Uri: uri, ActorSpiffeId: actorA}); err == nil {
				got = string(resp.GetOpaqueBytes())
				break
			}
			time.Sleep(time.Second)
		}
		if err != nil || got != "k-x" {
			t.Errorf("fetched %q, %v; want k-x (key %s)", got, err, e.kmsKey)
		}
	})

	t.Run("a caller other than the egress gateway cannot connect", func(t *testing.T) {
		other := e.dial(t, e.pki.client(t, "spiffe://cluster.local/ns/default/sa/intruder"))
		_, err := other.FetchSecret(context.Background(), &credprovider.FetchSecretRequest{
			Uri: e.uri(e.prefix+"plain", "version-stages/AWSCURRENT"), ActorSpiffeId: actorA})
		wantCode(t, err, codes.Unavailable)
	})
}

// otherAccount is granted by the test policy but is not the caller's.
const otherAccount = "111122223333"

func setup(t *testing.T, target string) *env {
	t.Helper()
	ctx := context.Background()
	if v := os.Getenv("AWS_ENDPOINT_URL"); (target == "emulator") != (v != "") {
		t.Fatalf("E2E_TARGET=%s with AWS_ENDPOINT_URL=%q: the emulator target needs it set, the aws target needs it unset", target, v)
	}
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Region == "" {
		t.Fatal("AWS_REGION is not set")
	}
	id, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		t.Fatalf("resolving the test's AWS identity: %v", err)
	}
	account := aws.ToString(id.Account)
	if target == "emulator" && account != "000000000000" {
		t.Fatalf("E2E_TARGET=emulator reached account %s, not the emulator's", account)
	}
	suffix := make([]byte, 4)
	rand.Read(suffix)
	e := &env{target: target, sm: secretsmanager.NewFromConfig(cfg), account: account, region: cfg.Region,
		prefix: "credprov-e2e/" + hex.EncodeToString(suffix) + "/"}

	grants := fmt.Sprintf("  - {account: %q, region: %s, namePrefix: %s}\n", otherAccount, cfg.Region, e.prefix)
	if profile := os.Getenv("E2E_XACCOUNT_OWNER_PROFILE"); profile != "" && target == "aws" {
		ocfg, err := config.LoadDefaultConfig(ctx, config.WithSharedConfigProfile(profile), config.WithRegion(cfg.Region))
		if err != nil {
			t.Fatalf("loading E2E_XACCOUNT_OWNER_PROFILE %q: %v", profile, err)
		}
		oid, err := sts.NewFromConfig(ocfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
		if err != nil {
			t.Fatalf("resolving the identity of E2E_XACCOUNT_OWNER_PROFILE %q: %v", profile, err)
		}
		e.owner, e.ownerAccount = secretsmanager.NewFromConfig(ocfg), aws.ToString(oid.Account)
		e.kmsKey = os.Getenv("E2E_XACCOUNT_KMS_KEY")
		if e.kmsKey == "" {
			e.kmsKey = "alias/credprov-e2e-xacct"
		}
		grants += fmt.Sprintf("  - {account: %q, region: %s, namePrefix: %s}\n", e.ownerAccount, cfg.Region, e.prefix)
	}

	dir := t.TempDir()
	e.pki = newPKI(t)
	policy := filepath.Join(dir, "secret-policy.yaml")
	writeFile(t, policy, fmt.Sprintf(`policies:
- atespace: team-a
  allowedSecrets:
  - {account: %q, region: %s, namePrefix: %s}
%s`, account, cfg.Region, e.prefix, grants))

	e.addr = freeAddr(t)
	health := freeAddr(t)
	*listenAddr, *healthAddr = e.addr, health
	*serverBundle = e.pki.serverBundle(t, dir)
	*clientCAFile = filepath.Join(dir, "client-ca.pem")
	writeFile(t, *clientCAFile, string(e.pki.caPEM))
	*injectorIdentity, *secretPolicyFile = gateway, policy
	*secretCacheTTL, *fetchTimeout = cacheTTL, 5*time.Second

	runCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- run(runCtx) }()
	t.Cleanup(func() {
		stop()
		if err := <-done; err != nil {
			t.Errorf("run() returned %v", err)
		}
	})
	waitReady(t, "http://"+health+"/readyz", done)
	e.client = e.dial(t, e.pki.client(t, gateway))
	return e
}

// secret creates a string secret under the run's prefix, deleted at cleanup.
func (e *env) secret(t *testing.T, name, value string) string {
	t.Helper()
	name = e.prefix + name
	e.create(t, &secretsmanager.CreateSecretInput{Name: aws.String(name), SecretString: aws.String(value)})
	return name
}

func (e *env) create(t *testing.T, in *secretsmanager.CreateSecretInput) { createIn(t, e.sm, in) }

// createIn creates a secret through sm, deleted at cleanup without a
// recovery window.
func createIn(t *testing.T, sm *secretsmanager.Client, in *secretsmanager.CreateSecretInput) {
	t.Helper()
	in.Tags = []smtypes.Tag{{Key: aws.String("auto-delete"), Value: aws.String("no")}}
	if _, err := sm.CreateSecret(context.Background(), in); err != nil {
		t.Fatalf("create secret %s: %v", aws.ToString(in.Name), err)
	}
	t.Cleanup(func() {
		if _, err := sm.DeleteSecret(context.Background(), &secretsmanager.DeleteSecretInput{
			SecretId: in.Name, ForceDeleteWithoutRecovery: aws.Bool(true)}); err != nil {
			t.Errorf("delete secret %s: %v", aws.ToString(in.Name), err)
		}
	})
}

func (e *env) versionOf(t *testing.T, name string) string {
	t.Helper()
	out, err := e.sm.GetSecretValue(context.Background(), &secretsmanager.GetSecretValueInput{SecretId: aws.String(name)})
	if err != nil {
		t.Fatal(err)
	}
	return aws.ToString(out.VersionId)
}

func (e *env) uri(name, tail string) string { return uriFor(e.account, e.region, name, tail) }

func uriFor(account, region, name, tail string) string {
	return "ate-secret://secretsmanager.amazonaws.com/accounts/" + account + "/regions/" + region + "/secrets/" + name + "/" + tail
}

func (e *env) fetch(t *testing.T, actor, uri string) string {
	t.Helper()
	resp, err := e.client.FetchSecret(context.Background(), &credprovider.FetchSecretRequest{Uri: uri, ActorSpiffeId: actor})
	if err != nil {
		t.Fatalf("FetchSecret(%s): %v", uri, err)
	}
	return string(resp.GetOpaqueBytes())
}

func (e *env) fetchErr(actor, uri string) error {
	_, err := e.client.FetchSecret(context.Background(), &credprovider.FetchSecretRequest{Uri: uri, ActorSpiffeId: actor})
	return err
}

func wantCode(t *testing.T, err error, want codes.Code) {
	t.Helper()
	if status.Code(err) != want {
		t.Fatalf("error %v, want code %v", err, want)
	}
}

// dial connects to the provider as the gateway does: mTLS to its service DNS
// name, with cert as the client certificate.
func (e *env) dial(t *testing.T, cert tls.Certificate) credprovider.CredentialProviderClient {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(e.pki.caPEM)
	creds := credentials.NewTLS(&tls.Config{RootCAs: roots, ServerName: serverDNS, Certificates: []tls.Certificate{cert}})
	conn, err := grpc.NewClient("passthrough:///"+e.addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return credprovider.NewCredentialProviderClient(conn)
}

func waitReady(t *testing.T, url string, done <-chan error) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			t.Fatalf("run() exited before it was ready: %v", err)
		default:
		}
		if resp, err := http.Get(url); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the provider did not become ready in 30s")
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// pki is one CA for both the serving certificate and client certificates,
// as substrate's servicedns and podidentity signers would issue them.
type pki struct {
	ca    *x509.Certificate
	key   *ecdsa.PrivateKey
	caPEM []byte
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "e2e CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &pki{ca: cert, key: key, caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (p *pki) issue(t *testing.T, dns []string, uris ...string) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var us []*url.URL
	for _, s := range uris {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		us = append(us, u)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "e2e"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:    dns, URIs: us,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.ca, &key.PublicKey, p.key)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}

// serverBundle writes the provider's serving credential bundle in dir.
func (p *pki) serverBundle(t *testing.T, dir string) string {
	t.Helper()
	der, key := p.issue(t, []string{serverDNS})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "server-bundle.pem")
	writeFile(t, path, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))+
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})))
	return path
}

// client is a client certificate carrying the SPIFFE ID id.
func (p *pki) client(t *testing.T, id string) tls.Certificate {
	t.Helper()
	der, key := p.issue(t, nil, id)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
