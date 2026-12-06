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

# Installs the AWS Emulator that `make e2e` and CI run against.
#
# With apt-get on amd64 Linux, it installs the .deb pinned below after checking
# its SHA-256. To bump the pin, change both values together; versions are
# listed in
# https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/versions.json
#
# With dnf (Amazon Linux 2023, Fedora, RHEL), it installs the latest LTS .rpm
# after checking its GPG signature against AWS's publishing key. That package
# is not pinned.

set -euo pipefail

version="${AWS_EMULATOR_VERSION:-1.0.1046-1}"
sha256="${AWS_EMULATOR_SHA256:-cddf7eca2489453c07352a0803f34ed14ee51062d064d142f7e864dab069cb1e}"
base="https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS"

# Download into a directory of its own, and check each package before it is
# handed to the package manager.
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT

sudo=()
if [[ "$(id -u)" != 0 ]]; then sudo=(sudo); fi

arch="$(uname -m)"
if [[ "$(uname -s)" == Linux ]] && command -v apt-get >/dev/null && [[ "$arch" == x86_64 ]]; then
  deb="${dir}/aws-emulator.deb"
  curl -fsSLo "$deb" "${base}/aws-emulator_${version}_amd64.deb"
  echo "${sha256}  ${deb}" | sha256sum -c -
  "${sudo[@]}" apt-get install -y "$deb"
elif [[ "$(uname -s)" == Linux ]] && command -v dnf >/dev/null; then
  rpm="${dir}/aws-emulator-${arch}.rpm"
  curl -fsSLo "$rpm" "${base}/latest/aws-emulator-${arch}.rpm"
  curl -fsSLo "${rpm}.sig" "${base}/latest/aws-emulator-${arch}.rpm.sig"
  curl -fsSLo "${dir}/aws-publishing.asc" https://downloads.aws.com/keys/gpg/current.asc
  # A keyring file of its own, so the key is not added to the caller's. Plain
  # file operations need no gpg-agent, which gnupg2-minimal on Amazon Linux
  # does not ship. "untrusted key" is expected: only the signature is checked.
  export GNUPGHOME="${dir}/gnupg"
  mkdir -m 700 "$GNUPGHOME"
  gpg --batch --dearmor -o "${dir}/aws-publishing.gpg" "${dir}/aws-publishing.asc"
  gpg --batch --no-default-keyring --keyring "${dir}/aws-publishing.gpg" --verify "${rpm}.sig" "$rpm"
  "${sudo[@]}" dnf install -y "$rpm"
else
  echo "this script installs on Linux with apt-get (amd64) or dnf;" >&2
  echo "install the emulator for your platform and set AWS_EMULATOR=<path> for make e2e" >&2
  exit 1
fi
aws-emulator -v | head -1
