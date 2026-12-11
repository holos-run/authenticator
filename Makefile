# holos-authenticator: build, test, code generation and images.
#
# `make help` lists the targets. Tools are pinned and installed under bin/,
# the kubebuilder convention, so generation is reproducible without a
# system-wide install. Releases are not made here: they are the dispatch-only
# Release workflow, whose logic is cmd/release.

# VERSION is stamped into the binary and the image. On a tagged commit
# `git describe` returns the tag, vX.Y.Z; past it, vX.Y.Z-<n>-g<sha>.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# IMG is the image the docker and deploy targets build, push or deploy.
IMAGE_REPO ?= ghcr.io/holos-run/holos-authenticator
IMG        ?= $(IMAGE_REPO):dev
# PLATFORM is the single platform docker-build loads locally; PLATFORMS is the
# multi-arch set docker-buildx pushes, the same set a release builds.
PLATFORM  ?= linux/$(shell go env GOARCH)
PLATFORMS ?= linux/amd64,linux/arm64

# OCI image metadata, as labels on each image and annotations on the index.
# cmd/release sets the same values.
IMAGE_TITLE         ?= holos-authenticator
IMAGE_DESCRIPTION   ?= An Istio gRPC ext_authz authorizer that turns OIDC identities into Kubernetes impersonation.
IMAGE_SOURCE        ?= https://github.com/holos-run/authenticator
IMAGE_DOCUMENTATION ?= https://github.com/holos-run/authenticator\#readme
IMAGE_LICENSES      ?= Apache-2.0
IMAGE_VENDOR        ?= Open Infrastructure Operations LLC

LOCALBIN       ?= $(CURDIR)/bin
CONTROLLER_GEN ?= $(LOCALBIN)/controller-gen
KUSTOMIZE      ?= $(LOCALBIN)/kustomize
ENVTEST        ?= $(LOCALBIN)/setup-envtest
CONTROLLER_GEN_VERSION ?= v0.20.1
KUSTOMIZE_VERSION      ?= v5.6.0
# setup-envtest follows the controller-runtime release branch in go.mod.
ENVTEST_VERSION        ?= release-0.21
# The kube-apiserver and etcd the envtest reconciler tests run against.
ENVTEST_K8S_VERSION    ?= 1.33.0

CRD_OPTIONS ?= crd:generateEmbeddedObjectMeta=true

.DEFAULT_GOAL := help

.PHONY: help
help: ## List the targets.
	@awk 'BEGIN {FS = ":.*##"} /^[a-zA-Z0-9_-]+:.*##/ {printf "  %-18s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

$(LOCALBIN):
	mkdir -p $(LOCALBIN)

# The tool targets are phony so the version check runs every time and a tool
# at the wrong version is reinstalled.
.PHONY: controller-gen-tool
controller-gen-tool: | $(LOCALBIN) ## Install controller-gen under bin/ at the pinned version.
	@test -x $(CONTROLLER_GEN) && [ "$$($(CONTROLLER_GEN) --version 2>/dev/null | awk '{print $$2}')" = "$(CONTROLLER_GEN_VERSION)" ] || \
		GOBIN=$(LOCALBIN) go install sigs.k8s.io/controller-tools/cmd/controller-gen@$(CONTROLLER_GEN_VERSION)

.PHONY: kustomize-tool
kustomize-tool: | $(LOCALBIN) ## Install kustomize under bin/ at the pinned version.
	@test -x $(KUSTOMIZE) && [ "v$$($(KUSTOMIZE) version 2>/dev/null | sed -E 's/^v?([0-9.]+).*/\1/')" = "$(KUSTOMIZE_VERSION)" ] || \
		GOBIN=$(LOCALBIN) go install sigs.k8s.io/kustomize/kustomize/v5@$(KUSTOMIZE_VERSION)

.PHONY: envtest-tool
envtest-tool: | $(LOCALBIN) ## Install setup-envtest under bin/.
	@test -x $(ENVTEST) || GOBIN=$(LOCALBIN) go install sigs.k8s.io/controller-runtime/tools/setup-envtest@$(ENVTEST_VERSION)

##@ Development

.PHONY: generate
generate: controller-gen-tool ## Generate deepcopy methods (zz_generated.deepcopy.go).
	$(CONTROLLER_GEN) object:headerFile="hack/boilerplate.go.txt" paths="./api/..."

.PHONY: manifests
manifests: controller-gen-tool ## Generate the CRDs under config/crd, the manager RBAC under config/deploy and the CRD reference under docs/api.
	$(CONTROLLER_GEN) $(CRD_OPTIONS) paths="./api/authenticator/..." \
		output:crd:artifacts:config=config/crd/holos-authenticator/bases
	$(CONTROLLER_GEN) rbac:roleName=holos-authenticator-role \
		paths="./cmd/holos-authenticator/..." paths="./internal/controller/authenticator/..." \
		output:rbac:artifacts:config=config/deploy/holos-authenticator/rbac
	go generate ./...

# check-generated regenerates everything and fails if the tree changed, so a
# Go doc comment or marker change without its regenerated CRD and reference
# page is caught.
.PHONY: check-generated
check-generated: generate manifests ## Fail if generated code or manifests are out of date.
	@git diff --exit-code -- api config docs || { echo "ERROR: generated files are out of date; run make generate manifests and commit the result." >&2; exit 1; }
	@test -z "$$(git status --porcelain -- api config docs)" || { git status --porcelain -- api config docs; echo "ERROR: generation left untracked files." >&2; exit 1; }

.PHONY: fmt
fmt: ## Run go fmt.
	go fmt ./...

.PHONY: vet
vet: ## Run go vet.
	go vet ./...

.PHONY: lint
lint: ## Run golangci-lint, if installed.
	@command -v golangci-lint >/dev/null || { echo "golangci-lint is not installed; skipping lint"; exit 0; }; golangci-lint run

# test provisions kube-apiserver and etcd with setup-envtest and exports
# KUBEBUILDER_ASSETS, so the envtest reconciler tests under internal/controller
# run rather than skip.
.PHONY: test
test: fmt vet envtest-tool ## Run every test, envtest included, with the race detector.
	@set -e; \
	assets="$$($(ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN) -p path)"; \
	if [ -z "$$assets" ] || [ ! -x "$$assets/etcd" ]; then \
		echo "ERROR: setup-envtest did not provision kube-apiserver and etcd; the envtest tests would skip." >&2; \
		exit 1; \
	fi; \
	KUBEBUILDER_ASSETS="$$assets" go test -race ./...

.PHONY: version
version: ## Print the build version.
	@echo $(VERSION)

##@ Build

.PHONY: build
build: fmt vet ## Build bin/holos-authenticator.
	go build -ldflags "-X main.version=$(VERSION)" -o bin/holos-authenticator ./cmd/holos-authenticator

OCI_BUILD_ARGS = \
	--build-arg VERSION=$(VERSION) \
	--build-arg 'IMAGE_TITLE=$(IMAGE_TITLE)' \
	--build-arg 'IMAGE_DESCRIPTION=$(IMAGE_DESCRIPTION)' \
	--build-arg 'IMAGE_URL=$(IMAGE_SOURCE)' \
	--build-arg 'IMAGE_DOCUMENTATION=$(IMAGE_DOCUMENTATION)' \
	--build-arg 'IMAGE_LICENSES=$(IMAGE_LICENSES)' \
	--build-arg 'IMAGE_VENDOR=$(IMAGE_VENDOR)'

OCI_INDEX_ANNOTATIONS = \
	--annotation 'index:org.opencontainers.image.title=$(IMAGE_TITLE)' \
	--annotation 'index:org.opencontainers.image.description=$(IMAGE_DESCRIPTION)' \
	--annotation 'index:org.opencontainers.image.source=$(IMAGE_SOURCE)' \
	--annotation 'index:org.opencontainers.image.url=$(IMAGE_SOURCE)' \
	--annotation 'index:org.opencontainers.image.documentation=$(IMAGE_DOCUMENTATION)' \
	--annotation 'index:org.opencontainers.image.licenses=$(IMAGE_LICENSES)' \
	--annotation 'index:org.opencontainers.image.vendor=$(IMAGE_VENDOR)' \
	--annotation 'index:org.opencontainers.image.version=$(VERSION)'

.PHONY: docker-build
docker-build: ## Build $(IMG) for $(PLATFORM) and load it into the local docker.
	docker buildx build --platform $(PLATFORM) $(OCI_BUILD_ARGS) -f Dockerfile -t $(IMG) --load .

.PHONY: docker-push
docker-push: ## Build $(IMG) for $(PLATFORM) and push it.
	docker buildx build --platform $(PLATFORM) $(OCI_BUILD_ARGS) -f Dockerfile -t $(IMG) --push .

# A multi-platform build cannot load into the local docker, so this pushes. It
# needs a docker-container buildx builder (docker buildx create --use).
.PHONY: docker-buildx
docker-buildx: ## Build $(IMG) for $(PLATFORMS) and push the image index.
	docker buildx build --platform $(PLATFORMS) $(OCI_BUILD_ARGS) $(OCI_INDEX_ANNOTATIONS) -f Dockerfile -t $(IMG) --push .

##@ Deployment

# install, deploy and undeploy apply the kustomize bases with kubectl. The
# holos-authenticator Namespace must exist before deploy.
.PHONY: install
install: kustomize-tool ## Install the CRDs into the current cluster.
	$(KUSTOMIZE) build config/crd | kubectl apply --server-side -f -

.PHONY: uninstall
uninstall: kustomize-tool ## Remove the CRDs, and every custom resource of their kinds, from the current cluster.
	$(KUSTOMIZE) build config/crd | kubectl delete --ignore-not-found -f -

# deploy-manifests renders the manager with image $(IMG) through a throwaway
# overlay under config/, so the committed kustomization never changes.
.PHONY: deploy-manifests
deploy-manifests: kustomize-tool ## Render the manager with image $(IMG) to stdout.
	@set -e; \
	dir="$$(mktemp -d config/.deploy.XXXXXX)"; trap 'rm -rf "$$dir"' EXIT; \
	printf 'apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - ../deploy/holos-authenticator\n' > "$$dir/kustomization.yaml"; \
	( cd "$$dir" && $(KUSTOMIZE) edit set image $(IMAGE_REPO)=$(IMG) ); \
	$(KUSTOMIZE) build "$$dir"

.PHONY: deploy
deploy: ## Deploy the manager with image $(IMG) to the current cluster.
	@set -o pipefail; $(MAKE) --no-print-directory deploy-manifests | kubectl apply --server-side -f -

.PHONY: undeploy
undeploy: kustomize-tool ## Remove the manager; keeps the Namespace and the CRDs.
	$(KUSTOMIZE) build config/deploy | kubectl delete --ignore-not-found -f -
