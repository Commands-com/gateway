# OSS Gateway Release Checklist

## Pre-release gates

1. Run `go test -race -count=1 ./...` with separate disposable databases for `TEST_REDIS_URL` and `TEST_OAUTH_REDIS_URL`. Gateway tests flush their database. Check both memory and Redis cases.
2. Run `go vet ./...` and confirm `go mod tidy -diff` reports no changes.
3. Check that `gofmt -l` reports no unformatted Go files.
4. Run `node internal/console/check-pq-crypto.mjs` and `node internal/console/check-pq-console.mjs` with Node 24.7+.
5. Confirm the release commit passes [CI](../.github/workflows/ci.yml), including the [Go advisory check](../.github/workflows/go-advisories.yml). The advisory check compares the standard library and linked modules in the Linux ARM64 binary with published advisories on every CI run and weekly.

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
4. Check authorization with a device owner, a grantee and an unrelated user.
   - Expect `401` for missing or invalid tokens on protected HTTP routes and before agent or integration tunnel WebSocket upgrades.
   - With a basic owner token lacking the `device` scope, update the device identity key, connect the agent and tunnel, acknowledge a valid handshake and create a share invitation. Confirm an unrelated user cannot control that device.
   - Confirm the owner can manage all sessions on that device. The grantee can manage only sessions they requested while their grant is active. Revoke the grant and confirm the grantee loses access to those sessions.
   - Confirm only demo mode accepts the `client_credentials` grant and automatically registers an unknown device during integration route creation.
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
