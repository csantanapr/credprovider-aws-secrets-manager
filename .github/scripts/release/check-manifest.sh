#!/usr/bin/env bash

# Copyright 2026 The Agent Substrate Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Fails unless the release manifest is YAML that holds exactly one
# ServiceAccount, Service, Deployment and NetworkPolicy, and the Deployment's
# image is pinned by digest. It stops a manifest that does not apply (for
# example one that starts with a stray line of command output) from shipping.
#
#   .github/scripts/release/check-manifest.sh <manifest>
#
# Used by write-manifest.sh. Needs yq (preinstalled on ubuntu-latest).

set -o errexit -o nounset -o pipefail

[[ $# -eq 1 ]] || {
  echo "usage: $0 <manifest>" >&2
  exit 2
}
manifest="$1"

kinds="$(yq -N '.kind | select(. != null)' "${manifest}" | sort | paste -sd ' ')" || {
  echo "::error::${manifest} does not parse as YAML" >&2
  exit 1
}
want="Deployment NetworkPolicy Service ServiceAccount"
if [[ "${kinds}" != "${want}" ]]; then
  echo "::error::${manifest} holds kinds '${kinds}', want '${want}'" >&2
  exit 1
fi

image="$(yq -N 'select(.kind == "Deployment") | .spec.template.spec.containers[].image' "${manifest}")"
if ! [[ "${image}" =~ ^[^[:space:]]+@sha256:[0-9a-f]{64}$ ]]; then
  echo "::error::Deployment image '${image}' is not pinned by digest" >&2
  exit 1
fi
