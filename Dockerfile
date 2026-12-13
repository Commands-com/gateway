# Build stage
FROM golang:1.26.12-alpine AS builder

RUN apk add --no-cache git ca-certificates

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo -o main ./cmd/server

# Final stage
FROM alpine:latest

RUN apk --no-cache add ca-certificates wget

WORKDIR /app/

COPY --from=builder /app/main .

# NOTE: Firebase credentials must be provided at runtime via the
# FIREBASE_CREDENTIALS_JSON environment variable or a secret mount.
# Never bake credential files into the image.

RUN adduser -D -s /bin/sh gateway
USER gateway

# The native binary binds loopback. Containers listen on their private network.
ENV BIND_ADDRESS=0.0.0.0
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider "http://127.0.0.1:${PORT:-8080}/readyz" || exit 1

CMD ["./main"]
