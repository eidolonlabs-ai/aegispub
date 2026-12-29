FROM golang:1.27-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /aegispub ./cmd/aegispub

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /aegispub /aegispub
EXPOSE 8080
ENTRYPOINT ["/aegispub", "serve"]
