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

# Runs the e2e tests against the AWS Emulator, which this script starts and
# stops, or with E2E_TARGET=aws against the AWS account and Region of the
# ambient credentials. AWS_EMULATOR names the emulator binary.

set -euo pipefail

target="${E2E_TARGET:-emulator}"
tests=(go test -tags e2e -race -count=1 -run '^TestE2E$' ./cmd/asm-credential-provider)

case "$target" in
aws)
  if [[ -n "${AWS_ENDPOINT_URL:-}" ]]; then
    echo "E2E_TARGET=aws with AWS_ENDPOINT_URL set; unset it to reach AWS" >&2
    exit 1
  fi
  E2E_TARGET=aws exec "${tests[@]}" -v
  ;;
emulator) ;;
*)
  echo "E2E_TARGET must be emulator or aws, got ${target}" >&2
  exit 1
  ;;
esac

emulator="${AWS_EMULATOR:-aws-emulator}"
port="${E2E_EMULATOR_PORT:-9297}"
# The emulator writes its keys and certificate under $HOME/.aws/emulator/,
# so give it a home of its own rather than the user's.
home="$(mktemp -d)"
dir="${home}/.aws/emulator/${port}"
HOME="$home" "$emulator" -p "$port" -t off --idle-timeout 600 >"${home}/emulator.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; rm -rf "$home"' EXIT

for _ in $(seq 30); do
  curl -sf --cacert "${dir}/ca.pem" "https://127.0.0.1:${port}/__admin/health" >/dev/null 2>&1 && break
  sleep 1
done
if ! curl -sf --cacert "${dir}/ca.pem" "https://127.0.0.1:${port}/__admin/health" >/dev/null; then
  cat "${home}/emulator.log" >&2
  echo "the emulator did not start" >&2
  exit 1
fi
"$emulator" -v | head -1

# Only the emulator's own keys, so a request can never reach AWS.
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE
export AWS_ENDPOINT_URL="https://127.0.0.1:${port}"
export AWS_SHARED_CREDENTIALS_FILE="${dir}/emulator_credentials"
export AWS_CONFIG_FILE="${dir}/config"
export AWS_CA_BUNDLE="${dir}/ca.pem"
export AWS_EC2_METADATA_DISABLED=true
export AWS_REGION=us-west-2
E2E_TARGET=emulator "${tests[@]}" -v
