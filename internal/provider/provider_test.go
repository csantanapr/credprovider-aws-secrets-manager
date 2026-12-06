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

package provider

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/smithy-go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"go.ate.dev/substrate/api/credprovider/v1"
)

const (
	home         = "111122223333"
	other        = "444455556666"
	actorTeam    = "spiffe://substrate-actor.local/actor/team-a/agent"
	otherAccount = "444455556666"
	versionA     = "11111111-2222-3333-4444-555555555555"
)

// fakeGetter answers GetSecretValue from fn and counts the calls.
type fakeGetter struct {
	calls atomic.Int32
	last  atomic.Pointer[secretsmanager.GetSecretValueInput]
	// region is the region the latest call's options asked for.
	region atomic.Value
	fn     func(ctx context.Context, in *secretsmanager.GetSecretValueInput) (*secretsmanager.GetSecretValueOutput, error)
}

func (f *fakeGetter) GetSecretValue(ctx context.Context, in *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	f.calls.Add(1)
	f.last.Store(in)
	var opts secretsmanager.Options
	for _, fn := range optFns {
		fn(&opts)
	}
	f.region.Store(opts.Region)
	return f.fn(ctx, in)
}

// answering returns the output Secrets Manager gives for ref, with payload.
func answering(ref secretRef, payload string) func(context.Context, *secretsmanager.GetSecretValueInput) (*secretsmanager.GetSecretValueOutput, error) {
	return func(context.Context, *secretsmanager.GetSecretValueInput) (*secretsmanager.GetSecretValueOutput, error) {
		return &secretsmanager.GetSecretValueOutput{
			Name:          aws.String(ref.Name),
			ARN:           aws.String(ref.partialARN() + "-AbCdEf"),
			VersionId:     aws.String(versionA),
			VersionStages: []string{"AWSCURRENT"},
			SecretString:  aws.String(payload),
		}, nil
	}
}

func uri(account, name, tail string) string {
	return "ate-secret://" + providerName + "/accounts/" + account + "/regions/us-west-2/secrets/" + name + "/" + tail
}

func testAuthorizer(t *testing.T) *SecretAuthorizer {
	t.Helper()
	authz, err := newSecretAuthorizer(secretPolicyFile{Policies: []atespaceSecretPolicy{{
		Atespace: "team-a",
		AllowedSecrets: []secretGrant{
			{Account: home, Region: "us-west-2", NamePrefix: "ate/team-a/"},
			{Account: other, Region: "us-west-2", Name: "shared/token"},
		},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return authz
}

func newTestServer(t *testing.T, g *fakeGetter, cacheTTL time.Duration) *Server {
	t.Helper()
	return NewServer(g, testAuthorizer(t), "aws", home, "us-west-2", time.Second, cacheTTL)
}

func fetch(s *Server, actor, uri string) (string, error) {
	resp, err := s.FetchSecret(context.Background(), &credprovider.FetchSecretRequest{Uri: uri, ActorSpiffeId: actor})
	return string(resp.GetOpaqueBytes()), err
}

func TestParseURI(t *testing.T) {
	base := secretRef{Partition: "aws", Account: home, Region: "us-west-2", Name: "ate/team-a/github"}
	with := func(f func(*secretRef)) secretRef {
		r := base
		f(&r)
		return r
	}
	tests := []struct {
		name string
		uri  string
		want secretRef
	}{
		{"stage", uri(home, "ate/team-a/github", "version-stages/AWSCURRENT"), with(func(r *secretRef) { r.Stage = "AWSCURRENT" })},
		{"version", uri(home, "ate/team-a/github", "versions/"+versionA), with(func(r *secretRef) { r.VersionID = versionA })},
		{"key", uri(home, "ate/team-a/github", "version-stages/AWSCURRENT/keys/token"), with(func(r *secretRef) { r.Stage, r.Key = "AWSCURRENT", "token" })},
		{"name segments called stages and keys", uri(home, "version-stages/keys", "version-stages/AWSCURRENT"), secretRef{Partition: "aws", Account: home, Region: "us-west-2", Name: "version-stages/keys", Stage: "AWSCURRENT"}},
		{"no selector reads AWSCURRENT", "ate-secret://" + providerName + "/accounts/" + home + "/regions/us-west-2/secrets/ate/team-a/github", with(func(r *secretRef) { r.Stage = "AWSCURRENT" })},
		{"key without a selector", "ate-secret://" + providerName + "/accounts/" + home + "/regions/us-west-2/secrets/ate/team-a/github/keys/token", with(func(r *secretRef) { r.Stage, r.Key = "AWSCURRENT", "token" })},
		{"account and Region default to the provider's", "ate-secret://" + providerName + "/secrets/ate/team-a/github", with(func(r *secretRef) { r.Stage = "AWSCURRENT" })},
		{"Region defaults", "ate-secret://" + providerName + "/accounts/" + otherAccount + "/secrets/a/version-stages/AWSPREVIOUS", secretRef{Partition: "aws", Account: otherAccount, Region: "us-west-2", Name: "a", Stage: "AWSPREVIOUS"}},
		{"account defaults", "ate-secret://" + providerName + "/regions/eu-west-1/secrets/a/versions/" + versionA + "/keys/k", secretRef{Partition: "aws", Account: home, Region: "eu-west-1", Name: "a", VersionID: versionA, Key: "k"}},
		{"name ending in a selector pair, made explicit", uri(home, "a/version-stages/b", "version-stages/AWSCURRENT"), secretRef{Partition: "aws", Account: home, Region: "us-west-2", Name: "a/version-stages/b", Stage: "AWSCURRENT"}},
		{"name ending in stages/<x>, made explicit", uri(home, "a/stages/x", "version-stages/AWSCURRENT"), secretRef{Partition: "aws", Account: home, Region: "us-west-2", Name: "a/stages/x", Stage: "AWSCURRENT"}},
		{"name ending in stages/<x>, explicit version", uri(home, "a/stages/x", "versions/"+versionA), secretRef{Partition: "aws", Account: home, Region: "us-west-2", Name: "a/stages/x", VersionID: versionA}},
		{"longest name", uri(home, strings.Repeat("a", maxNameLen), "version-stages/AWSCURRENT"), secretRef{Partition: "aws", Account: home, Region: "us-west-2", Name: strings.Repeat("a", maxNameLen), Stage: "AWSCURRENT"}},
		{"every allowed name character", uri(home, "aZ09/_+=.@-/b.c", "version-stages/AWSCURRENT"), secretRef{Partition: "aws", Account: home, Region: "us-west-2", Name: "aZ09/_+=.@-/b.c", Stage: "AWSCURRENT"}},
		{"longest stage", uri(home, "a", "version-stages/"+strings.Repeat("s", maxStageLen)), secretRef{Partition: "aws", Account: home, Region: "us-west-2", Name: "a", Stage: strings.Repeat("s", maxStageLen)}},
		{"shortest version ID", uri(home, "a", "versions/"+strings.Repeat("a", minVersionIDLen)), secretRef{Partition: "aws", Account: home, Region: "us-west-2", Name: "a", VersionID: strings.Repeat("a", minVersionIDLen)}},
		{"longest version ID", uri(home, "a", "versions/"+strings.Repeat("a", maxVersionIDLen)), secretRef{Partition: "aws", Account: home, Region: "us-west-2", Name: "a", VersionID: strings.Repeat("a", maxVersionIDLen)}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseURI(tc.uri, "aws", home, "us-west-2")
			if err != nil || got != tc.want {
				t.Fatalf("parseURI() = %+v, %v; want %+v", got, err, tc.want)
			}
		})
	}

	bad := map[string]string{
		"scheme":                "https://" + providerName + "/accounts/" + home + "/regions/us-west-2/secrets/a/version-stages/AWSCURRENT",
		"provider":              "ate-secret://example.com/accounts/" + home + "/regions/us-west-2/secrets/a/version-stages/AWSCURRENT",
		"user info":             "ate-secret://u@" + providerName + "/accounts/" + home + "/regions/us-west-2/secrets/a/version-stages/AWSCURRENT",
		"query":                 uri(home, "a", "version-stages/AWSCURRENT") + "?x=1",
		"fragment":              uri(home, "a", "version-stages/AWSCURRENT") + "#x",
		"percent-encoding":      uri(home, "a%2Fb", "version-stages/AWSCURRENT"),
		"empty segment":         uri(home, "a//b", "version-stages/AWSCURRENT"),
		"empty selector":        uri(home, "a", "version-stages/AWSCURRENT") + "/keys/",
		"no secrets":            "ate-secret://" + providerName + "/accounts/" + home + "/regions/us-west-2/a/version-stages/AWSCURRENT",
		"no name":               "ate-secret://" + providerName + "/secrets",
		"region before account": "ate-secret://" + providerName + "/regions/us-west-2/accounts/" + home + "/secrets/a",
		"dot key":               uri(home, "a", "version-stages/AWSCURRENT/keys/.."),
		"bad name character":    uri(home, "a b", "version-stages/AWSCURRENT"),
		"old stages tail":       uri(home, "a", "stages/AWSCURRENT"),
		"old stages tail, key":  uri(home, "a", "stages/AWSCURRENT/keys/token"),
		"short account":         "ate-secret://" + providerName + "/accounts/11122223333/regions/us-west-2/secrets/a",
		"long account":          "ate-secret://" + providerName + "/accounts/1111222233334/regions/us-west-2/secrets/a",
		"account letters":       "ate-secret://" + providerName + "/accounts/11112222333x/regions/us-west-2/secrets/a",
		"region with a dot":     "ate-secret://" + providerName + "/regions/us-west-2.example.com/secrets/a",
		"region upper case":     "ate-secret://" + providerName + "/regions/US-WEST-2/secrets/a",
		"region not a region":   "ate-secret://" + providerName + "/regions/nowhere/secrets/a",
		"name too long":         uri(home, strings.Repeat("a", maxNameLen+1), "version-stages/AWSCURRENT"),
		"dot segment name":      uri(home, "a/../b", "version-stages/AWSCURRENT"),
		"stage too long":        uri(home, "a", "version-stages/"+strings.Repeat("s", maxStageLen+1)),
		"version ID too short":  uri(home, "a", "versions/"+strings.Repeat("a", minVersionIDLen-1)),
		"version ID too long":   uri(home, "a", "versions/"+strings.Repeat("a", maxVersionIDLen+1)),
	}
	for name, raw := range bad {
		t.Run("rejects "+name, func(t *testing.T) {
			if ref, err := parseURI(raw, "aws", home, "us-west-2"); err == nil {
				t.Fatalf("parseURI(%q) = %+v, want an error", raw, ref)
			}
		})
	}
}

func TestParseURIErrorDoesNotEchoURI(t *testing.T) {
	const secret = "hunter2hunter2"
	_, err := parseURI("ate-secret://"+providerName+"/accounts/"+home+"/regions/us-west-2/secrets/"+secret+" x/version-stages/AWSCURRENT", "aws", home, "us-west-2")
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("parseURI error = %v, want one that omits the URI", err)
	}
}

func TestParseURIValidatesProviderDefaults(t *testing.T) {
	raw := "ate-secret://" + providerName + "/secrets/a"
	for name, c := range map[string]struct{ account, region string }{
		"account": {"1234", "us-west-2"},
		"region":  {home, ""},
	} {
		if ref, err := parseURI(raw, "aws", c.account, c.region); err == nil {
			t.Errorf("%s default: parseURI() = %+v, want an error", name, ref)
		}
	}
}

func TestParseURIStagesTailMessage(t *testing.T) {
	_, err := parseURI(uri(home, "a", "stages/AWSCURRENT"), "aws", home, "us-west-2")
	if err == nil || !strings.Contains(err.Error(), "version-stages/<stage>") {
		t.Fatalf("parseURI error = %v, want one naming version-stages/<stage>", err)
	}
}

func TestFetchSecretRejectsMalformedPartBeforeAuthorizing(t *testing.T) {
	g := &fakeGetter{fn: func(context.Context, *secretsmanager.GetSecretValueInput) (*secretsmanager.GetSecretValueOutput, error) {
		t.Error("Secrets Manager called for a malformed URI")
		return nil, errors.New("unreachable")
	}}
	s := newTestServer(t, g, 0)
	_, err := fetch(s, "", "ate-secret://"+providerName+"/regions/us-west-2.example.com/secrets/a")
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("FetchSecret() error = %v, want InvalidArgument", err)
	}
}

// sdkRegions are the Regions of every partition in aws-sdk-go-v2 v1.49.0
// internal/endpoints/awsrulesfn/partitions.json that match their partition's
// regionRegex. The file also lists the pseudo-Regions aws-global,
// aws-cn-global, aws-iso-global, aws-iso-b-global, aws-iso-e-global,
// aws-iso-f-global and aws-us-gov-global, which that regex does not match and
// Secrets Manager does not serve.
var sdkRegions = []string{
	"af-south-1",
	"ap-east-1",
	"ap-east-2",
	"ap-northeast-1",
	"ap-northeast-2",
	"ap-northeast-3",
	"ap-south-1",
	"ap-south-2",
	"ap-southeast-1",
	"ap-southeast-2",
	"ap-southeast-3",
	"ap-southeast-4",
	"ap-southeast-5",
	"ap-southeast-6",
	"ap-southeast-7",
	"ca-central-1",
	"ca-west-1",
	"eu-central-1",
	"eu-central-2",
	"eu-north-1",
	"eu-south-1",
	"eu-south-2",
	"eu-west-1",
	"eu-west-2",
	"eu-west-3",
	"il-central-1",
	"me-central-1",
	"me-south-1",
	"me-west-1",
	"mx-central-1",
	"sa-east-1",
	"sa-west-1",
	"us-east-1",
	"us-east-2",
	"us-west-1",
	"us-west-2",
	"cn-north-1",
	"cn-northwest-1",
	"eusc-de-east-1",
	"us-iso-east-1",
	"us-iso-west-1",
	"us-isob-east-1",
	"us-isob-west-1",
	"eu-isoe-west-1",
	"us-isof-east-1",
	"us-isof-south-1",
	"us-gov-east-1",
	"us-gov-west-1",
}

func TestRegionMatchesSDKPartitions(t *testing.T) {
	for _, r := range sdkRegions {
		if !region.MatchString(r) {
			t.Errorf("region %q is refused", r)
		}
	}
	for _, r := range []string{"aws-global", "us-west-2.example.com", "us-west-2/x", "us west-2", "us-west-2\n", ""} {
		if region.MatchString(r) {
			t.Errorf("region %q is accepted", r)
		}
	}
}

func TestFetchSecret(t *testing.T) {
	stage := uri(home, "ate/team-a/github", "version-stages/AWSCURRENT")
	ref := secretRef{Partition: "aws", Account: home, Region: "us-west-2", Name: "ate/team-a/github", Stage: "AWSCURRENT"}
	tests := []struct {
		name    string
		uri     string
		actor   string
		payload string
		want    string
		code    codes.Code
		// wantRead is whether Secrets Manager must be called.
		wantRead bool
	}{
		{name: "whole payload", uri: stage, actor: actorTeam, payload: "s3cret", want: "s3cret", wantRead: true},
		{name: "key", uri: stage + "/keys/token", actor: actorTeam, payload: `{"token":"abc","other":1e999}`, want: "abc", wantRead: true},
		{name: "missing key", uri: stage + "/keys/nope", actor: actorTeam, payload: `{"token":"abc"}`, code: codes.NotFound, wantRead: true},
		{name: "key of a non-object", uri: stage + "/keys/token", actor: actorTeam, payload: `"abc"`, code: codes.FailedPrecondition, wantRead: true},
		{name: "non-string value", uri: stage + "/keys/token", actor: actorTeam, payload: `{"token":null}`, code: codes.FailedPrecondition, wantRead: true},
		{name: "malformed URI", uri: "ate-secret://nope", actor: actorTeam, code: codes.InvalidArgument},
		{name: "no actor", uri: stage, code: codes.PermissionDenied},
		{name: "bad actor", uri: stage, actor: "spiffe://substrate-actor.local/actor/team-a", code: codes.PermissionDenied},
		{name: "other atespace", uri: stage, actor: "spiffe://substrate-actor.local/actor/team-b/agent", code: codes.PermissionDenied},
		{name: "name outside the prefix", uri: uri(home, "ate/team-ab/x", "version-stages/AWSCURRENT"), actor: actorTeam, code: codes.PermissionDenied},
		{name: "other region", uri: strings.Replace(stage, "us-west-2", "us-east-1", 1), actor: actorTeam, code: codes.PermissionDenied},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := &fakeGetter{fn: answering(ref, tc.payload)}
			got, err := fetch(newTestServer(t, g, 0), tc.actor, tc.uri)
			if status.Code(err) != tc.code || got != tc.want {
				t.Fatalf("FetchSecret() = %q, %v; want %q, code %v", got, err, tc.want, tc.code)
			}
			if read := g.calls.Load() != 0; read != tc.wantRead {
				t.Errorf("Secrets Manager called = %v, want %v", read, tc.wantRead)
			}
		})
	}
}

// A secret in the provider's own account is read by name, any other by ARN.
func TestFetchSecretSecretID(t *testing.T) {
	tests := []struct {
		name, account, secret, wantID string
	}{
		{"home account", home, "ate/team-a/github", "ate/team-a/github"},
		{"other account", other, "shared/token", "arn:aws:secretsmanager:us-west-2:" + other + ":secret:shared/token"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ref := secretRef{Partition: "aws", Account: tc.account, Region: "us-west-2", Name: tc.secret, Stage: "AWSCURRENT"}
			g := &fakeGetter{fn: answering(ref, "v")}
			if _, err := fetch(newTestServer(t, g, 0), actorTeam, uri(tc.account, tc.secret, "version-stages/AWSCURRENT")); err != nil {
				t.Fatal(err)
			}
			in := g.last.Load()
			if aws.ToString(in.SecretId) != tc.wantID || aws.ToString(in.VersionStage) != "AWSCURRENT" || in.VersionId != nil {
				t.Errorf("GetSecretValue input = %+v, want SecretId %q and stage AWSCURRENT only", in, tc.wantID)
			}
		})
	}
}

// A response for another secret or version is refused, even though the
// request named the right one.
func TestFetchSecretChecksTheAnswer(t *testing.T) {
	ref := secretRef{Partition: "aws", Account: home, Region: "us-west-2", Name: "ate/team-a/github", Stage: "AWSCURRENT"}
	tests := []struct {
		name   string
		mutate func(*secretsmanager.GetSecretValueOutput)
	}{
		{"other name", func(o *secretsmanager.GetSecretValueOutput) { o.Name = aws.String("ate/team-a/github-2") }},
		{"longer ARN", func(o *secretsmanager.GetSecretValueOutput) { o.ARN = aws.String(ref.partialARN() + "-2-AbCdEf") }},
		{"other stage", func(o *secretsmanager.GetSecretValueOutput) { o.VersionStages = []string{"AWSPREVIOUS"} }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			g := &fakeGetter{fn: func(ctx context.Context, in *secretsmanager.GetSecretValueInput) (*secretsmanager.GetSecretValueOutput, error) {
				out, _ := answering(ref, "v")(ctx, in)
				tc.mutate(out)
				return out, nil
			}}
			_, err := fetch(newTestServer(t, g, 0), actorTeam, uri(home, "ate/team-a/github", "version-stages/AWSCURRENT"))
			if status.Code(err) != codes.PermissionDenied {
				t.Fatalf("FetchSecret() error = %v, want PermissionDenied", err)
			}
		})
	}
}

type apiError struct{ code string }

func (e apiError) Error() string {
	return "api error " + e.code + ": request id 1234, host secretsmanager.internal"
}
func (e apiError) ErrorCode() string             { return e.code }
func (e apiError) ErrorMessage() string          { return "message" }
func (e apiError) ErrorFault() smithy.ErrorFault { return smithy.FaultUnknown }

func TestAccessError(t *testing.T) {
	ref := secretRef{Partition: "aws", Account: home, Region: "us-west-2", Name: "a", Stage: "AWSCURRENT"}
	tests := []struct {
		name string
		err  error
		want codes.Code
	}{
		{"not found", apiError{"ResourceNotFoundException"}, codes.NotFound},
		{"access denied", apiError{"AccessDeniedException"}, codes.PermissionDenied},
		{"decryption failure", apiError{"DecryptionFailure"}, codes.PermissionDenied},
		{"scheduled for deletion", apiError{"InvalidRequestException"}, codes.FailedPrecondition},
		{"invalid parameter", apiError{"InvalidParameterException"}, codes.InvalidArgument},
		{"throttled", apiError{"ThrottlingException"}, codes.Unavailable},
		{"unknown code", apiError{"Surprise"}, codes.Unavailable},
		{"deadline", context.DeadlineExceeded, codes.DeadlineExceeded},
		{"network", errors.New("dial tcp 10.0.0.1:443: connection refused, token file /var/run/x"), codes.Unavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := accessError(ref, tc.err)
			if status.Code(err) != tc.want {
				t.Fatalf("code = %v, want %v", status.Code(err), tc.want)
			}
			for _, leak := range []string{"request id", "10.0.0.1", "/var/run"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error %q repeats %q from the AWS error", err, leak)
				}
			}
		})
	}
}

func TestFetchSecretKeyErrorDoesNotQuotePayload(t *testing.T) {
	ref := secretRef{Partition: "aws", Account: home, Region: "us-west-2", Name: "ate/team-a/github", Stage: "AWSCURRENT"}
	g := &fakeGetter{fn: answering(ref, `{"token": hunter2`)}
	_, err := fetch(newTestServer(t, g, 0), actorTeam, uri(home, "ate/team-a/github", "version-stages/AWSCURRENT/keys/token"))
	if status.Code(err) != codes.FailedPrecondition || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("FetchSecret() error = %v, want FailedPrecondition without the payload", err)
	}
}

func TestFetchSecretCache(t *testing.T) {
	ref := secretRef{Partition: "aws", Account: home, Region: "us-west-2", Name: "ate/team-a/github", Stage: "AWSCURRENT"}
	u := uri(home, "ate/team-a/github", "version-stages/AWSCURRENT")

	t.Run("reuses a payload within the TTL", func(t *testing.T) {
		g := &fakeGetter{fn: answering(ref, "v")}
		s := newTestServer(t, g, time.Hour)
		for range 3 {
			if _, err := fetch(s, actorTeam, u); err != nil {
				t.Fatal(err)
			}
		}
		if n := g.calls.Load(); n != 1 {
			t.Errorf("Secrets Manager calls = %d, want 1", n)
		}
	})

	t.Run("a cached payload does not bypass authorization", func(t *testing.T) {
		g := &fakeGetter{fn: answering(ref, "v")}
		s := newTestServer(t, g, time.Hour)
		if _, err := fetch(s, actorTeam, u); err != nil {
			t.Fatal(err)
		}
		_, err := fetch(s, "spiffe://substrate-actor.local/actor/team-b/agent", u)
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("FetchSecret() error = %v, want PermissionDenied", err)
		}
	})

	t.Run("TTL 0 reads every time", func(t *testing.T) {
		g := &fakeGetter{fn: answering(ref, "v")}
		s := newTestServer(t, g, 0)
		for range 2 {
			if _, err := fetch(s, actorTeam, u); err != nil {
				t.Fatal(err)
			}
		}
		if n := g.calls.Load(); n != 2 {
			t.Errorf("Secrets Manager calls = %d, want 2", n)
		}
	})

	t.Run("stage and version of one secret do not share an entry", func(t *testing.T) {
		g := &fakeGetter{fn: answering(ref, "v")}
		s := newTestServer(t, g, time.Hour)
		for _, tail := range []string{"version-stages/AWSCURRENT", "versions/" + versionA} {
			if _, err := fetch(s, actorTeam, uri(home, "ate/team-a/github", tail)); err != nil {
				t.Fatal(err)
			}
		}
		if n := g.calls.Load(); n != 2 {
			t.Errorf("Secrets Manager calls = %d, want 2", n)
		}
	})

	t.Run("evicts an expired payload", func(t *testing.T) {
		g := &fakeGetter{fn: answering(ref, "v")}
		s := newTestServer(t, g, 20*time.Millisecond)
		if _, err := fetch(s, actorTeam, u); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for s.payloads.Len() != 0 {
			if time.Now().After(deadline) {
				t.Fatal("expired payload was not evicted")
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
}

// Concurrent calls for one secret version share one read, and that read
// finishes even if the call that started it gives up.
func TestFetchSecretSharesOneRead(t *testing.T) {
	ref := secretRef{Partition: "aws", Account: home, Region: "us-west-2", Name: "ate/team-a/github", Stage: "AWSCURRENT"}
	release := make(chan struct{})
	started := make(chan struct{}, 8)
	g := &fakeGetter{fn: func(ctx context.Context, in *secretsmanager.GetSecretValueInput) (*secretsmanager.GetSecretValueOutput, error) {
		started <- struct{}{}
		<-release
		return answering(ref, "v")(ctx, in)
	}}
	s := newTestServer(t, g, 0)
	u := uri(home, "ate/team-a/github", "version-stages/AWSCURRENT")

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderErr := make(chan error, 1)
	go func() {
		_, err := s.FetchSecret(leaderCtx, &credprovider.FetchSecretRequest{Uri: u, ActorSpiffeId: actorTeam})
		leaderErr <- err
	}()
	<-started

	var wg sync.WaitGroup
	results := make([]string, 3)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], _ = fetch(s, actorTeam, u)
		}()
	}
	cancelLeader()
	if err := <-leaderErr; err == nil {
		t.Error("canceled caller got no error")
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	for i, got := range results {
		if got != "v" {
			t.Errorf("caller %d got %q, want the payload", i, got)
		}
	}
	if n := g.calls.Load(); n != 1 {
		t.Errorf("Secrets Manager calls = %d, want 1", n)
	}
}

func TestFetchSecretTimesOut(t *testing.T) {
	g := &fakeGetter{fn: func(ctx context.Context, _ *secretsmanager.GetSecretValueInput) (*secretsmanager.GetSecretValueOutput, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	s := NewServer(g, testAuthorizer(t), "aws", home, "us-west-2", 20*time.Millisecond, 0)
	_, err := fetch(s, actorTeam, uri(home, "ate/team-a/github", "version-stages/AWSCURRENT"))
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("FetchSecret() error = %v, want DeadlineExceeded", err)
	}
}

func TestFetchSecretRoutesByRegion(t *testing.T) {
	g := &fakeGetter{fn: answering(secretRef{Partition: "aws", Account: home, Region: "us-west-2", Name: "ate/team-a/x", Stage: "AWSCURRENT"}, "west")}
	s := newTestServer(t, g, 0)
	got, err := fetch(s, actorTeam, uri(home, "ate/team-a/x", "version-stages/AWSCURRENT"))
	asked, _ := g.region.Load().(string)
	if err != nil || got != "west" || asked != "us-west-2" {
		t.Fatalf("FetchSecret() = %q, %v with region override %q; want west from us-west-2", got, err, asked)
	}
}
