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

# Renders the release manifest into <dir> with the image pinned by digest, and
# writes its sha256 file next to it. Run it with the VERSION that
# release-images pushed.
#
#   VERSION=<tag> KO_DOCKER_REPO=<repo> .github/scripts/release/write-manifest.sh <dir>
#
# Fails if the written manifest is not the expected four kinds with the image
# pinned by digest (check-manifest.sh).
#
# Used by the draft job in .github/workflows/release.yaml.

set -o errexit -o nounset -o pipefail

[[ $# -eq 1 ]] || {
  echo "usage: VERSION=<tag> KO_DOCKER_REPO=<repo> $0 <dir>" >&2
  exit 2
}
dir="$1"
manifest=asm-credential-provider.yaml

mkdir -p "${dir}"
# -s and --no-print-directory: make would otherwise echo the recipe line into
# the manifest.
make -s --no-print-directory release-manifest >"${dir}/${manifest}"
"$(dirname "$0")/check-manifest.sh" "${dir}/${manifest}"
(cd "${dir}" && sha256sum "${manifest}" >"${manifest}.sha256")
