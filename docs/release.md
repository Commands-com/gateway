# OSS Gateway Release Checklist

## Pre-release gates

1. Run `go test -count=1 ./...` with separate disposable databases for `TEST_REDIS_URL` and `TEST_OAUTH_REDIS_URL`. Gateway tests flush their database. Check both memory and Redis cases.
2. `go vet ./...` passes locally.
3. `gofmt -w $(find . -name '*.go' -type f)` yields no diffs.
4. `go mod tidy` yields no `go.mod`/`go.sum` diffs.
5. Run `node internal/console/check-pq-crypto.mjs` and `node internal/console/check-pq-console.mjs` with Node 24.7+.
6. CI workflow (`.github/workflows/ci.yml`) is green on the release commit.

## Contract and compatibility checks

1. Review [OpenAPI contract](./openapi.yaml) for any endpoint shape/status changes.
2. If contract changed, document breaking changes in release notes.
3. Validate websocket compatibility for:
   - `/gateway/v1/agent/connect`
   - `/gateway/v1/integrations/tunnel/connect`
4. Validate public webhook ingress contract:
   - `/integrations/{route_id}/{route_token}`
   - status behavior for `404`, `503`, `504`, and forwarded responses.

## Runtime smoke checks

1. Start server with `AUTH_MODE=demo` and `STATE_BACKEND=memory`.
2. Verify health endpoints:
   - `GET /healthz`
   - `GET /readyz`
3. Verify OAuth flow (`/oauth/authorize` -> `/oauth/token`).
4. Check access with a basic authenticated token. Confirm missing and invalid tokens fail, owners control their devices and grantees can only manage their own sessions with an active grant. Verify the headless grant and route bootstrap are restricted to demo mode.
5. Verify reconnect behavior:
   - agent websocket replacement on same `device_id`.
   - tunnel websocket replacement on same `device_id`.
6. Verify relay security behavior:
   - `POST /gateway/v1/sessions/:session_id/messages` rejects missing `X-Idempotency-Key`.
   - encrypted envelope violations are rejected when `REQUIRE_ENCRYPTED_FRAMES=true`.
   - duplicate/replayed `seq` is rejected for both directions.
   - when transport token is enabled, outbound agent frames without valid `transport_token`/`t_seq` are dropped.
7. Check [v2](./handshake-v2.md) on HTTP and WebSocket, including reconnects, both identity signatures, replay rejection and mixed-version rejection. Verify the console rejects unsupported peers and v1 clients can still use a compatible agent.
8. Check cancellation, SSE catch-up, usage limits and refresh-token replay revocation. Upgrade all nodes together and plan for a one-time OAuth sign-in.
9. Confirm the native bind address or Docker network, the proxy header and trusted peers, and the Redis requirement for any configured usage table. Verify rate limits behind the trusted proxy, durable restore and revocation, Redis journal availability, and ordered stream replay after a missed notification. Review the [upgrade notes](../README.md#upgrading-a-self-hosted-gateway).

## Release notes minimum template

- Version:
- Date:
- Summary:
- Contract changes:
- Migration notes:
- Known limitations:
