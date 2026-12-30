# syntax=docker/dockerfile:1.7

FROM --platform=$BUILDPLATFORM golang:1.26 AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=0.1.0-dev
ARG COMMIT=dev
ARG DATE=unknown

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X github.com/scclabs/audit/pkg/version.Version=${VERSION} -X github.com/scclabs/audit/pkg/version.Commit=${COMMIT} -X github.com/scclabs/audit/pkg/version.BuildDate=${DATE}" \
    -o /out/audit-manager ./cmd/manager && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X github.com/scclabs/audit/pkg/version.Version=${VERSION} -X github.com/scclabs/audit/pkg/version.Commit=${COMMIT} -X github.com/scclabs/audit/pkg/version.BuildDate=${DATE}" \
    -o /out/audit-ingestor ./cmd/ingestor && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X github.com/scclabs/audit/pkg/version.Version=${VERSION} -X github.com/scclabs/audit/pkg/version.Commit=${COMMIT} -X github.com/scclabs/audit/pkg/version.BuildDate=${DATE}" \
    -o /out/audit-gateway ./cmd/gateway && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w -X github.com/scclabs/audit/pkg/version.Version=${VERSION} -X github.com/scclabs/audit/pkg/version.Commit=${COMMIT} -X github.com/scclabs/audit/pkg/version.BuildDate=${DATE}" \
    -o /out/audit-agent ./cmd/agent

FROM gcr.io/distroless/static-debian12:nonroot
USER 65532:65532
COPY --from=builder /out/audit-manager /usr/local/bin/audit-manager
COPY --from=builder /out/audit-ingestor /usr/local/bin/audit-ingestor
COPY --from=builder /out/audit-gateway /usr/local/bin/audit-gateway
COPY --from=builder /out/audit-agent /usr/local/bin/audit-agent
ENTRYPOINT ["/usr/local/bin/audit-manager"]
