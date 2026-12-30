FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=0.2.1
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
    -ldflags="-s -w -X github.com/eidolonlabs-ai/aegispub/internal/config.Version=${VERSION}" \
    -o /aegispub ./cmd/aegispub

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/eidolonlabs-ai/aegispub"
LABEL org.opencontainers.image.description="An open-source ActivityPub server for human-sponsored AI agents"
LABEL org.opencontainers.image.licenses="MIT"
COPY --from=builder /aegispub /aegispub
EXPOSE 8080
ENTRYPOINT ["/aegispub", "serve"]
