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

# Local settings for the AWS e2e, see .env.example.
-include .env
export AWS_REGION

# ko pushes to KO_DOCKER_REPO, e.g. localhost:5001 for kind. --base-import-paths
# names the image asm-credential-provider, without a hash suffix.
KO       ?= go run github.com/google/ko@v0.19.1
KO_FLAGS ?= --base-import-paths

# VERSION is the release tag .ko.yaml stamps into main.version. It is exported
# even when empty, since ko fails on an unset VERSION, and so release-images and
# release-manifest build the same binary when run with the same value.
VERSION ?=
export VERSION

# Release builds drop KO_DEFAULTPLATFORMS, so one left set for kind cannot
# narrow a release below .ko.yaml's defaultPlatforms.
KO_RELEASE := env -u KO_DEFAULTPLATFORMS $(KO)

# The toolchain's own gofmt, not whichever one is first on PATH.
GOFMT := $(shell go env GOROOT)/bin/gofmt

.PHONY: all
all: verify test

.PHONY: build
build:
	go build ./...

.PHONY: test
test:
	go test -race ./...

# Runs the e2e tests against the AWS Emulator (AWS_EMULATOR, on PATH by
# default), or with E2E_TARGET=aws against the account and Region of your AWS
# credentials, which then needs AWS_REGION set.
E2E_TARGET  ?= emulator
AWS_EMULATOR ?= aws-emulator

# Opt-in cross-account test, for E2E_TARGET=aws only. Set
# E2E_XACCOUNT_OWNER_PROFILE to the AWS profile of a second account, which
# owns the test secret; the ambient credentials are the account that reads it.
# The secret needs a customer managed key in the owning account, which
# `make e2e-xacct-key` creates once and later runs reuse. E2E_XACCOUNT_KMS_KEY
# names it, an alias or key ID or ARN.
E2E_XACCOUNT_OWNER_PROFILE ?=
E2E_XACCOUNT_KMS_KEY       ?= alias/credprov-e2e-xacct

.PHONY: e2e-xacct-key
e2e-xacct-key:
	E2E_XACCOUNT_OWNER_PROFILE=$(E2E_XACCOUNT_OWNER_PROFILE) E2E_XACCOUNT_KMS_KEY=$(E2E_XACCOUNT_KMS_KEY) hack/e2e-xacct-key.sh

.PHONY: install-emulator
install-emulator:
	hack/install-emulator.sh

.PHONY: e2e
e2e:
	E2E_TARGET=$(E2E_TARGET) AWS_EMULATOR=$(AWS_EMULATOR) E2E_XACCOUNT_OWNER_PROFILE=$(E2E_XACCOUNT_OWNER_PROFILE) E2E_XACCOUNT_KMS_KEY=$(E2E_XACCOUNT_KMS_KEY) hack/e2e.sh

.PHONY: fmt
fmt:
	$(GOFMT) -w .

.PHONY: verify
verify:
	@out="$$($(GOFMT) -l .)"; if [ -n "$$out" ]; then echo "gofmt needed on:"; echo "$$out"; exit 1; fi
	go vet ./...
	go mod tidy -diff

# Builds the image and applies the manifests to the current kubectl context.
.PHONY: deploy
deploy:
	kubectl kustomize config | $(KO) apply $(KO_FLAGS) -f -

# Renders the manifests with the image pinned by digest, for a release. Run it
# with the same VERSION as release-images, so it pins the digest that was pushed.
.PHONY: release-manifest
release-manifest:
	kubectl kustomize config | $(KO_RELEASE) resolve $(KO_FLAGS) -f -

# Builds the image for VERSION, a release tag, and pushes it to KO_DOCKER_REPO
# tagged VERSION. Run it from a clean checkout of the tag.
.PHONY: release-images
release-images:
	@if [ -z "$(VERSION)" ] || [ -z "$(KO_DOCKER_REPO)" ]; then echo "VERSION and KO_DOCKER_REPO must be set"; exit 1; fi
	$(KO_RELEASE) build $(KO_FLAGS) --tags $(VERSION) ./cmd/asm-credential-provider

.PHONY: undeploy
undeploy:
	kubectl delete -k config --ignore-not-found
