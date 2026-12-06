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

// Package provider implements substrate's CredentialProvider API over AWS
// Secrets Manager, resolving ate-secret:// URIs to a secret version's payload
// or to one key's value in a JSON payload. Substrate never stores the secret
// at rest, and the server reuses each payload it reads for its cache TTL.
package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/smithy-go"
	"golang.org/x/sync/singleflight"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/apimachinery/pkg/util/cache"

	"go.ate.dev/substrate/api/credprovider/v1"
)

// providerName is the ate-secret:// URI host this backend serves.
const providerName = "secretsmanager.amazonaws.com"

// uriScheme is the only scheme a credential URI may carry.
const uriScheme = "ate-secret"

// defaultStage is the staging label a URI without a version selector reads.
const defaultStage = "AWSCURRENT"

// maxNameLen is Secrets Manager's limit on a secret name.
const maxNameLen = 512

// Formats of the URI parts, checked when a secret policy loads and on every
// request. The Region becomes part of the endpoint's hostname, so it must not
// admit a dot.
var (
	accountID = regexp.MustCompile(`^[0-9]{12}$`)
	region    = regexp.MustCompile(`^[a-z]{2,4}(-[a-z]+)+-[0-9]+$`)
	// A secret name is '/'-separated segments of letters, digits and _+=.@-.
	nameSegment = regexp.MustCompile(`^[A-Za-z0-9_+=.@-]+$`)
)

// Secrets Manager's length limits on a VersionId and a VersionStage. It gives
// neither a character set.
const (
	minVersionIDLen = 32
	maxVersionIDLen = 64
	maxStageLen     = 256
)

// arnSuffixLen is the length of the random suffix Secrets Manager appends to a
// secret's name in its ARN.
const arnSuffixLen = 6

// validName reports whether name is a Secrets Manager secret name, which this
// provider admits without dot segments.
func validName(name string) bool {
	if name == "" || len(name) > maxNameLen {
		return false
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "." || seg == ".." || !nameSegment.MatchString(seg) {
			return false
		}
	}
	return true
}

// secretRef is a parsed ate-secret:// URI: a secret version, optionally
// followed by a key into its JSON payload.
//
//	ate-secret://secretsmanager.amazonaws.com[/accounts/<account>][/regions/<region>]/secrets/<name...>[/version-stages/<stage>][/keys/<key>]
//	ate-secret://secretsmanager.amazonaws.com[/accounts/<account>][/regions/<region>]/secrets/<name...>/versions/<version-id>[/keys/<key>]
//
// An omitted account or Region is the provider's own, and an omitted version
// selector is the AWSCURRENT staging label. A name such as ate/team-a/github
// spans several segments. The tail is parsed from the right: a trailing
// keys/<key> is always a key, then a trailing version-stages/<stage> or
// versions/<id> is always the selector. A name ending in such a pair is
// therefore written with an explicit selector.
type secretRef struct {
	// Partition is the ARN partition of the secret, such as aws or aws-cn. It
	// is the provider's own: IAM does not grant access across partitions.
	Partition string
	// Account is the 12-digit ID of the account owning the secret.
	Account string
	// Region is the Region holding the secret.
	Region string
	// Name is the secret's name, without the random suffix of its ARN.
	Name string
	// Stage is the staging label to read, such as AWSCURRENT. Exactly one of
	// Stage and VersionID is set.
	Stage string
	// VersionID is the version to read.
	VersionID string
	// Key, if set, is the top-level JSON key whose value is the credential.
	Key string
}

// partialARN is the secret's ARN without the random suffix Secrets Manager
// appends to the name, which is accepted as a SecretId.
func (r secretRef) partialARN() string {
	return fmt.Sprintf("arn:%s:secretsmanager:%s:%s:secret:%s", r.Partition, r.Region, r.Account, r.Name)
}

// String names the secret version for logs and errors. It never holds a value.
func (r secretRef) String() string {
	if r.VersionID != "" {
		return r.partialARN() + " (version " + r.VersionID + ")"
	}
	return r.partialARN() + " (stage " + r.Stage + ")"
}

// matchesSecret reports whether a response names exactly this secret: the
// name matches and the ARN is the partial ARN plus one random suffix. A
// partial ARN can otherwise match a different secret whose name extends it.
func (r secretRef) matchesSecret(name, arn string) bool {
	suffix, ok := strings.CutPrefix(arn, r.partialARN()+"-")
	return name == r.Name && ok && len(suffix) == arnSuffixLen
}

// matchesVersion reports whether a response carries the version or staging
// label the request selected.
func (r secretRef) matchesVersion(version string, stages []string) bool {
	if r.VersionID != "" {
		return version == r.VersionID
	}
	for _, stage := range stages {
		if stage == r.Stage {
			return true
		}
	}
	return false
}

// parseURI parses a secretsmanager.amazonaws.com ate-secret:// URI, rejecting
// any other scheme or provider and any malformed secret reference. An omitted
// account or Region becomes homeAccount or homeRegion, and an omitted version
// selector becomes the AWSCURRENT staging label. Its errors never echo the
// URI, which could hold a credential pasted by mistake.
func parseURI(raw, homePartition, homeAccount, homeRegion string) (secretRef, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return secretRef{}, errors.New("credential URI cannot be parsed")
	}
	if u.Scheme != uriScheme {
		return secretRef{}, fmt.Errorf("credential URI scheme must be %q", uriScheme)
	}
	if u.Host != providerName {
		return secretRef{}, fmt.Errorf("credential URI provider must be %q", providerName)
	}
	// Reject, rather than ignore, components the grammar does not define.
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return secretRef{}, errors.New("credential URI must not contain user information, a query or a fragment")
	}
	// A Secrets Manager name never needs percent-encoding.
	if u.EscapedPath() != u.Path {
		return secretRef{}, errors.New("credential URI path must not contain percent-encoding")
	}

	const want = "[accounts/<account>/][regions/<region>/]secrets/<name>[/(version-stages/<stage>|versions/<id>)][/keys/<key>]"
	// Split without trimming, so an extra slash becomes an empty segment.
	if !strings.HasPrefix(u.Path, "/") {
		return secretRef{}, fmt.Errorf("credential URI path must have format %s", want)
	}
	seg := strings.Split(u.Path[1:], "/")
	for i, s := range seg {
		if s == "" {
			return secretRef{}, fmt.Errorf("credential URI has an empty path segment at position %d", i)
		}
	}

	ref := secretRef{Partition: homePartition, Account: homeAccount, Region: homeRegion, Stage: defaultStage}
	if len(seg) >= 2 && seg[0] == "accounts" {
		ref.Account, seg = seg[1], seg[2:]
	}
	if len(seg) >= 2 && seg[0] == "regions" {
		ref.Region, seg = seg[1], seg[2:]
	}
	if len(seg) < 2 || seg[0] != "secrets" {
		return secretRef{}, fmt.Errorf("credential URI path must have format %s", want)
	}

	rest := seg[1:]
	explicit := false
	if n := len(rest); n >= 3 && rest[n-2] == "keys" {
		rest, ref.Key = rest[:n-2], rest[n-1]
	}
	if n := len(rest); n >= 3 && (rest[n-2] == "version-stages" || rest[n-2] == "versions") {
		selector, selected := rest[n-2], rest[n-1]
		rest, explicit = rest[:n-2], true
		if selector == "version-stages" {
			ref.Stage = selected
		} else {
			ref.Stage, ref.VersionID = "", selected
		}
	}
	// The earlier stages/<stage> tail would read as part of the name.
	if n := len(rest); !explicit && n >= 3 && rest[n-2] == "stages" {
		return secretRef{}, errors.New("credential URI must select a stage with version-stages/<stage>, not stages/<stage>")
	}
	ref.Name = strings.Join(rest, "/")
	// Dot segments are path traversal, never a key.
	if ref.Key == "." || ref.Key == ".." {
		return secretRef{}, errors.New("credential URI key is invalid")
	}
	if err := ref.validate(); err != nil {
		return secretRef{}, err
	}
	return ref, nil
}

// validate checks every part of a resolved reference, including an account
// or Region the provider supplied. Its errors never echo the part.
func (r secretRef) validate() error {
	switch {
	case !accountID.MatchString(r.Account):
		return errors.New("credential URI account must be a 12-digit account ID")
	case !region.MatchString(r.Region):
		return errors.New("credential URI region is not a valid Region")
	case !validName(r.Name):
		return errors.New("credential URI secret name is invalid")
	case r.VersionID != "" && (len(r.VersionID) < minVersionIDLen || len(r.VersionID) > maxVersionIDLen):
		return errors.New("credential URI version ID is invalid")
	case r.VersionID == "" && (r.Stage == "" || len(r.Stage) > maxStageLen):
		return errors.New("credential URI version stage is invalid")
	}
	return nil
}

// SecretGetter is the subset of *secretsmanager.Client the server uses.
type SecretGetter interface {
	GetSecretValue(ctx context.Context, in *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
}

// Server implements credprovider.CredentialProviderServer over Secrets
// Manager. mTLS admits only the egress gateway, which names each request's
// actor; a secret resolves only if the policy grants it to that actor's
// atespace.
type Server struct {
	credprovider.UnimplementedCredentialProviderServer

	getter SecretGetter
	authz  *SecretAuthorizer
	// homePartition is the ARN partition the provider's credentials belong to.
	homePartition string
	// homeAccount is the account the provider's credentials belong to. A
	// secret there is read by name; one in another account needs its ARN.
	homeAccount string
	// homeRegion is the Region a URI without one reads from.
	homeRegion   string
	fetchTimeout time.Duration

	// cacheTTL is how long a payload is reused after its read returns. 0
	// disables caching.
	cacheTTL time.Duration
	// payloads maps a secret version to its verified payload, a []byte. An
	// entry is removed when it expires.
	payloads *cache.Expiring
	// flight collapses concurrent reads of one secret version into a single
	// Secrets Manager call.
	flight singleflight.Group
}

// NewServer returns a Server that reads through getter the secrets authz
// grants (none if authz is nil). Each Secrets Manager call gets at most
// fetchTimeout, which must be positive. A payload is reused for cacheTTL after
// its read returns; 0 disables reuse, though concurrent calls for one secret
// version still share a read. getter serves every region: each call overrides
// the client's region with the secret's own.
func NewServer(getter SecretGetter, authz *SecretAuthorizer, homePartition, homeAccount, homeRegion string, fetchTimeout, cacheTTL time.Duration) *Server {
	return &Server{
		getter:        getter,
		authz:         authz,
		homePartition: homePartition,
		homeAccount:   homeAccount,
		homeRegion:    homeRegion,
		fetchTimeout:  fetchTimeout,
		cacheTTL:      cacheTTL,
		payloads:      cache.NewExpiring(),
	}
}

// FetchSecret resolves an ate-secret:// URI to its secret version's payload,
// or to the string value of the URI's key in it, returned verbatim.
func (s *Server) FetchSecret(ctx context.Context, req *credprovider.FetchSecretRequest) (*credprovider.FetchSecretResponse, error) {
	ref, err := parseURI(req.GetUri(), s.homePartition, s.homeAccount, s.homeRegion)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if err := s.authorize(ctx, req.GetActorSpiffeId(), ref); err != nil {
		return nil, err
	}

	slog.InfoContext(ctx, "resolving credential",
		slog.String("provider", providerName),
		slog.String("secret", ref.String()),
		slog.String("key", ref.Key),
		slog.String("actor", req.GetActorSpiffeId()),
	)

	// Authorization ran above, so it covers a cached payload too.
	data, err := s.payload(ctx, ref)
	if err != nil {
		return nil, err
	}
	if ref.Key == "" {
		return &credprovider.FetchSecretResponse{OpaqueBytes: data}, nil
	}
	value, err := keyValue(ref, data)
	if err != nil {
		return nil, err
	}
	return &credprovider.FetchSecretResponse{OpaqueBytes: value}, nil
}

// payload returns the verified payload of the secret version ref names,
// reading it from Secrets Manager when there is no live cache entry. Callers
// share the returned bytes and must not modify them.
func (s *Server) payload(ctx context.Context, ref secretRef) ([]byte, error) {
	// The string carries the account, Region, name and version as the URI
	// writes them, so no two secret versions share an entry or a read.
	name := ref.String()
	if data, ok := s.cached(name); ok {
		return data, nil
	}

	// The read outlives the caller: the leader of a flight going away must
	// not fail the callers that joined it.
	ch := s.flight.DoChan(name, func() (any, error) {
		// A flight that finished between the miss above and DoChan has
		// already stored a fresh entry.
		if data, ok := s.cached(name); ok {
			return data, nil
		}
		// The read does not carry the caller's deadline, so it gets its own:
		// short enough to answer DeadlineExceeded, which the gateway retries,
		// before the gateway's injection timeout abandons the call.
		readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.fetchTimeout)
		defer cancel()
		data, err := s.read(readCtx, ref)
		if err != nil {
			return nil, err
		}
		// The TTL starts now, not when the read began, so a payload is served
		// for up to cacheTTL plus the time its read took.
		if s.cacheTTL > 0 {
			s.payloads.Set(name, data, s.cacheTTL)
			// Expiring frees an expired entry only on a later Set, which may
			// never come. Drop the payload when it expires instead.
			time.AfterFunc(s.cacheTTL, func() { s.evictExpired(name) })
		}
		return data, nil
	})
	select {
	case <-ctx.Done():
		return nil, accessError(ref, ctx.Err())
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.([]byte), nil
	}
}

func (s *Server) cached(name string) ([]byte, bool) {
	v, ok := s.payloads.Get(name)
	data, _ := v.([]byte)
	return data, ok
}

// evictExpired removes name's entry unless it is live. An entry stored between
// the check and the removal is lost, which costs one extra read.
func (s *Server) evictExpired(name string) {
	if _, live := s.payloads.Get(name); !live {
		s.payloads.Delete(name)
	}
}

// read fetches the payload of the secret version ref names from Secrets
// Manager and verifies it. Its errors carry the code FetchSecret answers with.
func (s *Server) read(ctx context.Context, ref secretRef) ([]byte, error) {
	in := &secretsmanager.GetSecretValueInput{SecretId: aws.String(ref.Name)}
	if ref.Account != s.homeAccount {
		in.SecretId = aws.String(ref.partialARN())
	}
	if ref.VersionID != "" {
		in.VersionId = aws.String(ref.VersionID)
	} else {
		in.VersionStage = aws.String(ref.Stage)
	}
	// A secret is served only by its own region's endpoint. parseURI validated
	// ref.Region, as it becomes part of the endpoint's hostname.
	out, err := s.getter.GetSecretValue(ctx, in, func(o *secretsmanager.Options) { o.Region = ref.Region })
	if err != nil {
		// The caller gets only the error code. The rest can name endpoints
		// and files, so it stays in this log.
		slog.WarnContext(ctx, "reading secret failed", slog.String("secret", ref.String()), slog.Any("err", err))
		return nil, accessError(ref, err)
	}

	if !ref.matchesSecret(aws.ToString(out.Name), aws.ToString(out.ARN)) {
		return nil, status.Errorf(codes.PermissionDenied, "%s resolved to a different secret", ref)
	}
	if !ref.matchesVersion(aws.ToString(out.VersionId), out.VersionStages) {
		return nil, status.Errorf(codes.PermissionDenied, "%s resolved to a different version", ref)
	}
	switch {
	case len(out.SecretBinary) > 0:
		return out.SecretBinary, nil
	case aws.ToString(out.SecretString) != "":
		return []byte(aws.ToString(out.SecretString)), nil
	default:
		return nil, status.Errorf(codes.NotFound, "%s has no payload", ref)
	}
}

// authorize denies unless the policy grants ref to the atespace of the actor
// SPIFFE ID the gateway asserts.
func (s *Server) authorize(ctx context.Context, actorSpiffeID string, ref secretRef) error {
	atespace, err := actorAtespace(actorSpiffeID)
	if err != nil {
		slog.WarnContext(ctx, "credential request denied: unusable actor identity", slog.Any("err", err))
		return status.Errorf(codes.PermissionDenied, "actor identity is required and must be a valid actor SPIFFE URI: %v", err)
	}
	if !s.authz.Allowed(atespace, ref) {
		slog.WarnContext(ctx, "credential request denied: atespace not permitted for secret",
			slog.String("atespace", atespace), slog.String("secret", ref.String()))
		return status.Errorf(codes.PermissionDenied, "atespace %q is not permitted to resolve %s", atespace, ref)
	}
	return nil
}

// accessError maps a Secrets Manager error to a code for the egress gateway,
// which answers Unavailable and DeadlineExceeded with a retryable 503 and
// anything else with a 403. Failures a retry cannot fix keep a non-retryable
// code; unrecognized ones are treated as transient.
func accessError(ref secretRef, err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return status.Errorf(codes.DeadlineExceeded, "%s: Secrets Manager did not answer in time", ref)
	}
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		// Not an AWS API error: DNS, TLS, a canceled call. Pod Identity agent
		// errors are API errors and map by code below.
		return status.Errorf(codes.Unavailable, "%s: Secrets Manager is unreachable", ref)
	}
	code := apiErr.ErrorCode()
	switch code {
	case "ResourceNotFoundException":
		return status.Errorf(codes.NotFound, "%s not found", ref)
	case "AccessDeniedException", "UnrecognizedClientException", "InvalidSignatureException", "DecryptionFailure":
		// DecryptionFailure is a missing kms:Decrypt grant or a disabled key.
		return status.Errorf(codes.PermissionDenied, "not permitted to read %s (%s)", ref, code)
	case "InvalidRequestException":
		// For example a secret scheduled for deletion.
		return status.Errorf(codes.FailedPrecondition, "reading %s failed (%s)", ref, code)
	case "InvalidParameterException", "ValidationException":
		return status.Errorf(codes.InvalidArgument, "reading %s failed (%s)", ref, code)
	default:
		// ThrottlingException, InternalServiceError and anything unknown.
		return status.Errorf(codes.Unavailable, "reading %s failed (%s)", ref, code)
	}
}

// keyValue returns the string value of ref.Key in the JSON object data. Only
// that value is decoded, so an unrepresentable sibling such as 1e999 does not
// fail it. Errors omit the decoder's message, which can quote the payload.
func keyValue(ref secretRef, data []byte) ([]byte, error) {
	var obj map[string]json.RawMessage
	// A top-level null decodes into a nil map without error.
	if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
		return nil, status.Errorf(codes.FailedPrecondition, "%s: payload is not a JSON object", ref)
	}
	raw, ok := obj[ref.Key]
	if !ok {
		return nil, status.Errorf(codes.NotFound, "%s: payload has no key %q", ref, ref.Key)
	}
	// Into any rather than string: a string target takes null as a no-op.
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "%s: value of key %q is not a JSON string", ref, ref.Key)
	}
	s, ok := v.(string)
	if !ok {
		return nil, status.Errorf(codes.FailedPrecondition, "%s: value of key %q is not a JSON string", ref, ref.Key)
	}
	return []byte(s), nil
}
