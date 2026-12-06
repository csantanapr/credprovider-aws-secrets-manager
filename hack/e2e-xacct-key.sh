#!/usr/bin/env bash
# Copyright 2026 The Agent Substrate Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Creates, or updates, the customer managed KMS key that the cross-account e2e
# test encrypts its secret with. Secrets Manager refuses a read from another
# account of a secret on the default aws/secretsmanager key, so the secret's
# owning account needs a key of its own that admits the reading account.
#
# The key lives in the owning account, named by E2E_XACCOUNT_OWNER_PROFILE. The
# reading account is the one of the ambient credentials, which the provider
# runs as. The key is meant to be kept and reused: KMS deletes a key no sooner
# than 7 days after it is scheduled, so each run of the test uses the same one.
# Running this again repoints the key policy at the current reading account.
# The key is tagged auto-delete=no, and a run tags a key made without it.

set -euo pipefail

: "${E2E_XACCOUNT_OWNER_PROFILE:?set E2E_XACCOUNT_OWNER_PROFILE to the AWS profile of the account that owns the test secret}"
: "${AWS_REGION:?set AWS_REGION to the Region of the test}"
alias="${E2E_XACCOUNT_KMS_KEY:-alias/credprov-e2e-xacct}"
if [[ "$alias" != alias/* ]]; then
  echo "E2E_XACCOUNT_KMS_KEY must be an alias/<name> to create; to use an existing key, set it for make e2e only" >&2
  exit 1
fi

owner=(aws --profile "$E2E_XACCOUNT_OWNER_PROFILE" --region "$AWS_REGION")
owner_id="$("${owner[@]}" sts get-caller-identity --query Account --output text)"
reader_id="$(aws --region "$AWS_REGION" sts get-caller-identity --query Account --output text)"
if [[ "$owner_id" == "$reader_id" ]]; then
  echo "the profile ${E2E_XACCOUNT_OWNER_PROFILE} and the ambient credentials are both account ${owner_id}; the test needs two accounts" >&2
  exit 1
fi

policy="$(cat <<JSON
{"Version":"2012-10-17","Statement":[
 {"Sid":"OwnerAdmin","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::${owner_id}:root"},"Action":"kms:*","Resource":"*"},
 {"Sid":"ReaderViaSecretsManagerOnly","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::${reader_id}:root"},
  "Action":["kms:Decrypt","kms:DescribeKey"],"Resource":"*",
  "Condition":{"StringEquals":{"kms:ViaService":"secretsmanager.${AWS_REGION}.amazonaws.com"}}}]}
JSON
)"

if key_id="$("${owner[@]}" kms describe-key --key-id "$alias" --query KeyMetadata.KeyId --output text 2>/dev/null)"; then
  "${owner[@]}" kms put-key-policy --key-id "$key_id" --policy-name default --policy "$policy"
  "${owner[@]}" kms tag-resource --key-id "$key_id" --tags TagKey=auto-delete,TagValue=no
  echo "updated ${alias} (${key_id}) in account ${owner_id}"
else
  key_id="$("${owner[@]}" kms create-key --description "credprov e2e cross-account test; keep and reuse" \
    --policy "$policy" --tags TagKey=auto-delete,TagValue=no --query KeyMetadata.KeyId --output text)"
  "${owner[@]}" kms create-alias --alias-name "$alias" --target-key-id "$key_id"
  echo "created ${alias} (${key_id}) in account ${owner_id}"
fi
echo "the reading account ${reader_id} may decrypt through Secrets Manager in ${AWS_REGION}"
