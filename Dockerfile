# Build the holos-authenticator image. Two stages: a golang builder that
# cross-compiles a static binary, and a distroless non-root runtime. The
# authenticator has no UI and no cgo, so there is no other stage.
#
# Both base images are public and pinned by digest, so a release rebuilds from
# exactly the same bases until someone moves the pins on purpose.
#
# The builder runs on the native build platform (BUILDPLATFORM) and the Go
# toolchain cross-compiles to TARGETOS/TARGETARCH, so one Dockerfile builds
# linux/amd64 and linux/arm64 without emulation.
FROM --platform=$BUILDPLATFORM docker.io/library/golang:1.26.11@sha256:6e59e17a20f13c102e49d82dffab66d41cffe6c266b225d82794328aea859ab5 AS build
ARG TARGETOS
ARG TARGETARCH
# VERSION is stamped into the binary, which logs it once at manager startup.
# The build context excludes .git, so `make docker-build` and cmd/release pass
# it as --build-arg VERSION=...; it defaults to "dev" otherwise.
ARG VERSION=dev

WORKDIR /workspace
# Download dependencies first so this layer stays cached unless go.mod or
# go.sum change.
COPY go.mod go.mod
COPY go.sum go.sum
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

# cmd/holos-authenticator is the manager entrypoint, api/ holds the API types it
# registers and internal/ the authorizer and the Backend reconciler.
COPY cmd/holos-authenticator/ cmd/holos-authenticator/
COPY api/ api/
COPY internal/ internal/

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH} \
    go build -trimpath \
    -ldflags "-X main.version=${VERSION}" \
    -o /holos-authenticator ./cmd/holos-authenticator

# https://github.com/GoogleContainerTools/distroless
FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
# OCI image metadata. These labels stamp each per-platform image config; the
# multi-arch index gets the same values as buildx annotations, which is what
# ghcr.io shows for a multi-arch package. The Makefile and cmd/release pass
# them; they default empty, except the source, which every build carries so
# ghcr.io links the package to this repository.
ARG VERSION=dev
ARG IMAGE_TITLE=
ARG IMAGE_DESCRIPTION=
ARG IMAGE_URL=
ARG IMAGE_DOCUMENTATION=
ARG IMAGE_LICENSES=
ARG IMAGE_VENDOR=
WORKDIR /
COPY --from=build /holos-authenticator /holos-authenticator
USER 65532:65532

LABEL org.opencontainers.image.title="${IMAGE_TITLE}" \
      org.opencontainers.image.description="${IMAGE_DESCRIPTION}" \
      org.opencontainers.image.source="https://github.com/holos-run/authenticator" \
      org.opencontainers.image.url="${IMAGE_URL}" \
      org.opencontainers.image.documentation="${IMAGE_DOCUMENTATION}" \
      org.opencontainers.image.licenses="${IMAGE_LICENSES}" \
      org.opencontainers.image.vendor="${IMAGE_VENDOR}" \
      org.opencontainers.image.version="${VERSION}"

ENTRYPOINT ["/holos-authenticator"]
