# aws-secrets-manager credential provider

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

A [substrate](https://github.com/agent-substrate/substrate) credential provider
backed by AWS Secrets Manager. It implements substrate's `CredentialProvider`
gRPC API (`api/credprovider/v1`) for egress credential injection: given an
`ate-secret://secretsmanager.amazonaws.com/...` URI, it reads the secret
version from Secrets Manager and returns its value, so the secret stays in
Secrets Manager and substrate never stores it at rest. The provider holds a
payload only in memory, to [reuse it briefly](#caching).

## Endpoint

The manifests in `config/` deploy the provider into substrate's `ate-system`
namespace:

| | |
|---|---|
| Provider name | `secretsmanager.amazonaws.com`, the host of its `ate-secret://` credential URIs |
| Address | `asm-credential-provider.ate-system.svc:50051` |
| API | `substrate.credprovider.v1.CredentialProvider/FetchSecret` over mutual TLS |

The provider's serving certificate names the Service's DNS name, so callers
must use exactly this address.

## Credential URIs

The URI names a secret by account, Region and name, optionally followed by a
staging label or a version ID, and optionally by a key into the version's JSON
payload:

```
ate-secret://secretsmanager.amazonaws.com[/accounts/<account>][/regions/<region>]/secrets/<name>[/version-stages/<stage>][/keys/<key>]
ate-secret://secretsmanager.amazonaws.com[/accounts/<account>][/regions/<region>]/secrets/<name>/versions/<version-id>[/keys/<key>]
```

- `<account>` is a 12-digit account ID. Omitted, it is the account of the
  provider's own credentials. `<region>` is a Region such as `us-west-2`; the
  provider reads the secret from that Region's endpoint. Omitted, it is the
  provider's own Region, from `AWS_REGION`. If both appear, `accounts` comes
  first.
- `<name>` is the secret's name, which may span several `/`-separated
  segments, such as `ate/team-a/github`.
- `<stage>` is a staging label, such as `AWSPREVIOUS`. `<version-id>` is a 32 to
  64 character version ID. With neither, the URI reads the `AWSCURRENT` label.
- `<key>` names a top-level key of a payload holding a JSON object, such as
  `{"api_key": "..."}`. It is a single path segment other than `.` or `..`.

The tail is read from the right: a trailing `keys/<key>` is always a key, and
then a trailing `version-stages/<stage>` or `versions/<version-id>` is always
the selector. A secret whose name ends in either pair needs an explicit
selector, such as `.../secrets/a/keys/b/version-stages/AWSCURRENT`. A URI that
ends in `stages/<stage>` with no selector after it is refused, so the older
form is never read as part of a name; write `version-stages/<stage>`.

User information, queries, fragments, percent-encoding, dot segments and empty
path segments (a doubled or trailing slash) are refused. So is a part Secrets
Manager would not accept, checked on every request: an account that is not 12
digits, a Region that is not a Region name, a name outside letters, digits and
`/_+=.@-` or over 512 characters, a stage over 256 characters, or a version ID
outside 32 to 64 characters. The provider's own Region comes from `AWS_REGION`,
which EKS Pod Identity and IRSA set in the pod. A URI that omits the Region uses
it.

## Responses

Without a key, `FetchSecret` returns the payload verbatim in `opaque_bytes`,
the secret string or the secret binary. With a key, it returns the key's value,
which must be a JSON string, with its JSON escapes decoded.

The egress gateway trims trailing CR and LF from the value and refuses an empty
value or one containing any other control character, since the value becomes
part of an HTTP header. A multi-line credential, such as a PEM-encoded key,
cannot be injected.

Each Secrets Manager read may take up to `--fetch-timeout`, 2s by default,
including one retry. The gateway gives all of a request's credentials 4s
together, so keep the flag below that.

The gateway answers `Unavailable` and `DeadlineExceeded` with a retryable 503
and every other code with a 403:

| Condition | Code |
|---|---|
| The URI is malformed or names another provider | `InvalidArgument` |
| Secrets Manager rejects the request parameters | `InvalidArgument` |
| The actor's atespace is not granted the secret, or the actor identity is unusable | `PermissionDenied` |
| The provider's role may not read or decrypt the secret, or Secrets Manager returned a different secret or version than the URI names | `PermissionDenied` |
| The secret or version does not exist or has no payload, or the payload's JSON object has no such key | `NotFound` |
| The secret is scheduled for deletion | `FailedPrecondition` |
| With a key, the payload is not a JSON object or the key's value is not a string | `FailedPrecondition` |
| Secrets Manager does not answer in time | `DeadlineExceeded` |
| Throttling, an outage, or any other failure | `Unavailable` |

Error messages name the secret and, for an AWS error, its error code. They
never quote the payload or the rest of the AWS error, which stays in the
provider's log.

## Caching

The provider reuses each secret version's payload for `--secret-cache-ttl`
(10s by default; 0 disables the cache), so a busy actor does not spend Secrets
Manager quota re-reading the same secret. Every key of one version shares a
read, and so do concurrent fetches of a version that is not cached, even with
the cache disabled.

A change in Secrets Manager can take that long, plus the time of one read (at
most `--fetch-timeout`), to take effect: a rotated secret behind `AWSCURRENT`,
a deleted secret, or access revoked from the provider's role. The TTL starts
when a read returns. The secret policy is checked on every fetch, and a failed
read is not cached.

The cache drops a payload as soon as it expires. The provider does not scrub
memory, though, so the bytes can stay in the process for longer.

## Security model

- **Only the egress gateway may call.** The provider serves mutual TLS with a
  certificate from substrate's servicedns signer, and admits a caller only if
  its certificate chains to substrate's podidentity trust bundle and carries
  the egress gateway's SPIFFE ID. `--injector-identity` names that ID;
  `config/` sets it to the gateway in `ate-system`, and its NetworkPolicy
  admits only the gateway's pods to the gRPC port, since `ate-system` denies
  ingress by default.
- **Each atespace resolves only the secrets its policy grants.** The provider
  takes the atespace from the actor SPIFFE ID the gateway sends and, before
  calling Secrets Manager or using a cached payload, refuses with
  `PermissionDenied` a URI that no grant in `--secret-policy-file` covers. A
  grant names an account, a Region, and one secret (`name`) or a tree
  (`namePrefix`, which must end in `/`). The policy is default-deny.
- **The provider's IAM role bounds the rest.** Within a grant, an atespace
  reaches whatever that role can read, so give the role access only to the
  secrets some atespace needs.

## Install

Prerequisites:

- An EKS cluster with the
  [EKS Pod Identity Agent](https://docs.aws.amazon.com/eks/latest/userguide/pod-identities.html)
  add-on, running substrate v1.0.0 or later, whose egress gateway calls the
  `substrate.credprovider.v1` API. The provider also gets its serving
  certificate and its callers' trust bundle from substrate's pod certificate
  controller.
- A registry for `KO_DOCKER_REPO`. The Makefile runs [ko](https://ko.build)
  with `go run`. On Amazon ECR, create the repository
  `<KO_DOCKER_REPO path>/asm-credential-provider` first: a push does not.
- The record of the substrate install, which step 4 reads. A successful
  `ate-setup deploy ate-system` writes it to
  `~/.cache/ate-setup/installs/<context>.yaml` on the machine that ran it.

**1. Create the provider's role.** The provider reads secrets as an IAM role
that EKS Pod Identity gives its ServiceAccount `asm-credential-provider` in
`ate-system`. The role trusts the Pod Identity service:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"Service": "pods.eks.amazonaws.com"},
    "Action": ["sts:AssumeRole", "sts:TagSession"]
  }]
}
```

Give it `secretsmanager:GetSecretValue` on the secrets it serves, and
`kms:Decrypt` on the key of any secret that uses a customer managed key. To
read a secret in another account, also allow the role in that secret's
resource policy.

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "secretsmanager:GetSecretValue",
    "Resource": "arn:aws:secretsmanager:<region>:<account>:secret:ate/team-a/*"
  }]
}
```

Save the two documents as `trust.json` and `policy.json`, then create the role:

```bash
aws iam create-role --role-name asm-credential-provider \
  --assume-role-policy-document file://trust.json
aws iam put-role-policy --role-name asm-credential-provider \
  --policy-name read-secrets --policy-document file://policy.json
```

Then associate the role with the ServiceAccount:

```bash
aws eks create-pod-identity-association --cluster-name <cluster> \
  --namespace ate-system --service-account asm-credential-provider \
  --role-arn arn:aws:iam::<account>:role/asm-credential-provider
```

EKS sets `AWS_REGION` in the pod when Pod Identity or IRSA is in use, so the
manifest does not set it. The provider uses the SDK's default credential chain
with the instance metadata service turned off, so a missing association, with
no other credentials in the pod, stops the provider at startup, logging an
identity error, instead of reading as the node.

**2. Apply the secret policy.** Edit
[`config/secret-policy.yaml`](config/secret-policy.yaml), the
`asm-credential-provider-secret-policy` ConfigMap, to list the secrets each
atespace may resolve, then apply it from this repository. The provider's pod
mounts it and does not start until it exists. `make deploy` leaves it out, so
a redeploy never overwrites it. Quote each account ID, as the example does:
YAML reads an unquoted ID with a leading zero as a number, and the policy is
then refused.

```bash
kubectl apply -f config/secret-policy.yaml
```

The provider reads the policy once, at startup, and exits if it is malformed.
After editing it, restart the provider:

```bash
kubectl -n ate-system rollout restart deployment/asm-credential-provider
```

**3. Deploy the provider.** From this repository:

```bash
KO_DOCKER_REPO=<registry> make deploy
kubectl -n ate-system rollout status deployment/asm-credential-provider
```

**4. Point the egress gateway at the provider.** From a substrate checkout at
the installed release, with the record of the install it changes, so the
router and gateway keep the rest of their settings:

```bash
go run ./cmd/ate-setup deploy atenet --config ~/.cache/ate-setup/installs/<context>.yaml \
  --credential-provider='{"name":"secretsmanager.amazonaws.com","address":"asm-credential-provider.ate-system.svc:50051"}'
```

On the default Envoy dataplane this sets the `--credential-provider-*` flags on
the `ext-proc` container of the `atenet-egress` Deployment, and it waits for
the gateway to roll out. It also redeploys the atenet router with the images
the record names; a record that names none builds them from the checkout with
ko, unless you add `--image-repo=<repo> --image-tag=<tag>`. The gateway serves
every provider in the selection, picking one by the host of each
`ate-secret://` URI, and a new selection replaces the old one. A selection
without `k8s.io` also removes the bundled Kubernetes Secrets provider; to keep
it, pass both as a JSON array:
`'[{"name":"k8s.io"},{"name":"secretsmanager.amazonaws.com","address":"asm-credential-provider.ate-system.svc:50051"}]'`.

**5. Store a secret.** The payload is the raw value:

```bash
aws secretsmanager create-secret --region <region> --name ate/team-a/example-api-token \
  --secret-string "$TOKEN"
```

Its URI is
`ate-secret://secretsmanager.amazonaws.com/accounts/<account>/regions/<region>/secrets/ate/team-a/example-api-token/version-stages/AWSCURRENT`,
or `.../versions/<version-id>` to pin one version, subject to
[caching](#caching).

To keep several credentials in one secret, store a JSON object and name the key:

```bash
aws secretsmanager create-secret --region <region> --name ate/team-a/example-api \
  --secret-string "$(jq -cn --arg v "$TOKEN" '{api_key: $v}')"
```

`.../secrets/ate/team-a/example-api/version-stages/AWSCURRENT/keys/api_key` then
resolves to `$TOKEN`.

**Uninstall.** Redeploy the gateway without the provider first, with the other
providers it still serves or `{"enabled":false}`: removing the provider while
the gateway still points at it makes every credential fetch fail.

```bash
go run ./cmd/ate-setup deploy atenet --config ~/.cache/ate-setup/installs/<context>.yaml \
  --credential-provider='{"enabled":false}'   # from a substrate checkout
make undeploy                                 # from this repository
```

`{"enabled":false}` also removes the bundled Kubernetes Secrets provider; to keep
it, pass `{"name":"k8s.io"}`. `make undeploy` removes the provider's
ServiceAccount, Deployment, Service and NetworkPolicy, and leaves the secret
policy in place. The Pod Identity association, the IAM role, the image and the
secrets are yours to delete.

## Flags

| Flag | Default | Purpose |
|---|---|---|
| `--listen-address` | `:50051` | gRPC listen address |
| `--health-address` | `:9090` | HTTP address for `/healthz` and `/readyz` |
| `--server-cred-bundle` | required | Serving credential bundle: PKCS#8 key and certificate chain |
| `--client-ca-file` | required | Trust bundle the caller's certificate must chain to |
| `--injector-identity` | required | SPIFFE ID of substrate's egress gateway, the only caller the provider accepts; `spiffe://cluster.local/ns/ate-system/sa/atenet-egress` in a default install |
| `--secret-policy-file` | required | Atespace→secret policy YAML |
| `--fetch-timeout` | `2s` | Time limit for one Secrets Manager read, retry included; keep it under the gateway's 4s credential budget |
| `--secret-cache-ttl` | `10s` | How long a secret version's payload is reused before it is read again; `0` disables the cache |
| `--log-level` | `info` | `debug`, `info`, `warn` or `error` |
| `--drain-grace` | `5s` | How long in-flight calls may finish on shutdown |

## Development

```bash
make test               # go test -race ./...
make verify             # gofmt, go vet, go mod tidy check
make fmt                # gofmt -w .
make release-manifest   # manifests with the image pinned by digest
make release-images     # VERSION=<tag> KO_DOCKER_REPO=<repo>: push the release image
make e2e                # end-to-end tests against the AWS Emulator
```

### End-to-end tests

`make e2e` starts the [AWS Emulator](https://docs.aws.amazon.com/emulator/latest/userguide/what-is-service.html)
(`aws-emulator` on `PATH`, or `AWS_EMULATOR=<path>`; `make install-emulator`
installs it on Linux with apt-get or dnf), runs the provider's
gRPC server with mTLS and a secret policy, and fetches secrets through it:
a value, a JSON key, a binary payload, a rotation after the cache TTL with
`AWSPREVIOUS` and a pinned version, a missing secret, an atespace the policy
does not grant, a resource policy deny, and a caller other than the egress
gateway. No AWS account is needed. CI installs the emulator with the same script, which pins
the version and its checksum in `hack/install-emulator.sh`.

To run the same tests against AWS, with your own credentials and Region:

```bash
make e2e E2E_TARGET=aws AWS_REGION=us-west-2
```

The tests create secrets under `credprov-e2e/<random>/` and delete them when
they finish, with no recovery window. The emulator keeps one account, so a
secret in another account is only refused there.

Reading a secret in another account successfully is an opt-in test against
AWS, which needs a second account. Secrets Manager refuses such a read for a
secret on the default `aws/secretsmanager` key, so the owning account needs a
customer managed key that admits the reading account. Create it once, then
pass the profile of the owning account; your ambient credentials are the
reading account, which the provider runs as:

```bash
make e2e-xacct-key E2E_XACCOUNT_OWNER_PROFILE=<profile> AWS_REGION=us-west-2
make e2e E2E_TARGET=aws E2E_XACCOUNT_OWNER_PROFILE=<profile> AWS_REGION=us-west-2
```

`make e2e-xacct-key` makes `alias/credprov-e2e-xacct`, or updates its key
policy for the current reading account, and every later run reuses it: KMS
deletes a key no sooner than 7 days after it is scheduled, so the key is kept,
at about $1 a month. Set `E2E_XACCOUNT_KMS_KEY` to another alias, key ID or ARN
to use a different key. The test creates its secret in the owning account and
deletes it afterwards. In a real deployment the provider's role also needs
`kms:Decrypt` on that key in its own IAM policy, which the `Admin` role of a
test account hides.

Two packages are copies of substrate code kept in step by hand, since only
substrate's public `api/` and `pkg/` packages can be imported:
`internal/credbundle` of substrate's `internal/credbundle`, and `internal/mtls`
of the server credentials in `cmd/credential-provider/kubernetes-secrets`.
