# Commands.com Gateway (OSS)

A self-hosted Go relay for authenticated devices, encrypted chat, sharing and webhook tunnels. Run a single binary with in-memory state, or use Redis for shared state and reconnects. The embedded console works without a separate website.

## Quick start

Use Go 1.26.12 or newer. On an isolated development host, run the following from the checkout.

```bash
export JWT_SIGNING_KEY="$(openssl rand -hex 32)"
export AUTH_MODE=demo
go run ./cmd/server
```

Open [the console](http://localhost:8080/console). Check `/healthz` for liveness and `/readyz` for readiness. The native binary and the Compose host port both default to IPv4 loopback. Keep demo mode off public networks.

For a persistent configuration, copy [`.env.example`](./.env.example) to `.env` and fill in a strong, stable `JWT_SIGNING_KEY` of at least 32 bytes. Set `AUTH_MODE` explicitly. The binary reads the process environment. For a trusted shell-compatible file use `set -a`, then `source .env` and `set +a` before starting it.

## Upgrading a self-hosted gateway

- Upgrade all nodes together. Existing production gateway OAuth sessions require a one-time sign-in. Access tokens, codes and refresh families now identify the gateway and upstream provider. Old Redis entries expire on their own. Direct upstream ID tokens are unaffected.
- Set `AUTH_MODE` explicitly. Use `oidc` or `firebase` for public deployments. Set `TRANSPORT_TOKEN_TTL_SECONDS` to at least `180` seconds or leave it unset for the default of `3600`.
- Native binaries now bind to `127.0.0.1` by default. Set `BIND_ADDRESS` to an explicit IPv4 or IPv6 address if the proxy runs elsewhere. The Docker image listens on `0.0.0.0` inside its network. Keep the upstream port private.
- A configured `REDIS_URL` must be reachable even with `STATE_BACKEND=memory`, because OAuth and event delivery use it. Both `STATE_BACKEND=redis` and `GATEWAY_USAGE_TABLE_NAME` require Redis. For standalone memory operation leave `REDIS_URL` and the usage table unset. Docker now checks `/readyz`.
- If using DynamoDB for routes or grants, compare the tables with live state before the first restart. The gateway cannot infer earlier failed deletes from a stale backup. Keep the compact revocation records to prevent delayed writes from restoring access. Startup processes the tables in bounded pages. Large tables still take longer to scan, so allow enough time for readiness.
- Legacy grants with an expiry outside the supported integer range are treated as revoked. Owners can finish revoking them and issue fresh invitations. After a storage failure during route creation, retry deletion by the returned route ID before creating a replacement.
- Configure `PROXY_HEADER` and `TRUSTED_PROXY_IPS` together. Startup rejects a partial configuration. For direct connections, leave both empty. For host Caddy, add `header_up X-Real-IP {remote_host}` to the reverse proxy, set `PROXY_HEADER=X-Real-IP` and trust only the immediate proxy IP. With a native gateway on IPv4 loopback set `TRUSTED_PROXY_IPS=127.0.0.1`. For Docker, check the [bridge address](#single-host-with-redis-and-caddy) before replacing the old gateway.
- Keep your existing signing key. Check the OAuth client ID and allowed redirects. The Mac app uses `commands-agent`, now the default. If an older deployment configured a different client ID, coordinate changes with clients and sign in again. Authorization requires PKCE and the configured public client ID.
- Upgrade every gateway node before connecting v2 clients. A restart drops active sockets and clears in-memory state. Older servers can strip v2 fields from Redis records. See the [handshake and rollout contract](./docs/handshake-v2.md).
- The gateway accepts existing v1 clients. The Mac app and this console require v2 and stop if the peer lacks support. Serve the console over HTTPS or localhost in a browser with native ML-KEM-768 and ML-DSA-65 WebCrypto support. There is no fallback to v1 or plaintext in the console.
- With the hosted API's authorization model, authenticated routes check device ownership, requester identity and active grants. Extra scope strings do not confer access to another user's resources. The new usage, rate and session limits are described below.

## Single host with Redis and Caddy

1. Prepare `.env` as above. For a new installation leave both proxy settings blank until step 3. For public service, configure Firebase or OIDC, set `DEMO_AUTH_DISABLED=true`, set `PUBLIC_BASE_URL=https://gateway.example.com` using your domain and restrict `ALLOW_ORIGINS` and `REDIRECT_ALLOWLIST` to your clients.
2. Run `docker compose up -d --build`. [Compose](./docker-compose.yml) uses a private Redis service with an append-only volume and publishes the gateway on `127.0.0.1:8080`. Its bind address, Redis and port settings override the corresponding values in `.env`. Keep other applications off this network. Back up the Redis volume and signing configuration separately.
3. Configure the gateway to trust only the immediate proxy. Set `PROXY_HEADER=X-Real-IP` and set `TRUSTED_PROXY_IPS` to the proxy address seen by the gateway. With Caddy on the host and a Linux Compose bridge, check the bridge address with the following command.

   ```bash
   docker inspect -f '{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}' "$(docker compose ps -q gateway)"
   ```

   For a native gateway behind Caddy on the same host, use `127.0.0.1`. Leave both variables empty for direct connections. Run `docker compose up -d` after updating the file.
4. Point DNS at the host, replace the sample domain in the [Caddy example](./docs/Caddyfile.example) and open ports 80 and 443. Keep port 8080 on loopback. Caddy overwrites `X-Real-IP` with the direct client address so each client gets its own quota. It also streams SSE and forwards WebSockets.
5. Check `/readyz`, sign in, reconnect an agent and open an encrypted session before directing clients to the new host.

## Webhook isolation and limits

For public deployments, point a separate HTTPS hostname at the same gateway and preserve the original HTTP Host. Set `PUBLIC_INGRESS_BASE_URL=https://hooks.example.com`. Use the URL returned by creation or token rotation. Keep the console, OAuth callbacks and authenticated tunnel connection on `PUBLIC_BASE_URL`. Only webhook paths and health checks are served on the dedicated hostname. Existing server callbacks and cross-origin Web Chat requests to the original hostname remain supported. Include the new hostname in your widget site's CSP `connect-src` when switching URLs.

Webhook responses are sandboxed. JSON, plain text, event streams, form data and supported raster images retain their media type. Active, unknown or ambiguous content types, including HTML, JavaScript, SVG and XML, are delivered as binary attachments. The gateway rejects service worker requests and owns browser security headers. Token rotation never extends the old token's expiration.

Tunnel activation and deactivation accept up to 100 route IDs per batch and 64 KiB per control message. Device-event streams share one subscription per instance, with limits of 8 streams per user and 512 per instance. A full gateway returns HTTP 429 for additional streams. Console sign-out requests refresh-token revocation and clears local state even when offline. Existing access tokens expire normally.

## Deploy to Railway

With `RAILWAY_PUBLIC_DOMAIN` set, startup requires `PROXY_HEADER=X-Real-IP` and `TRUSTED_PROXY_IPS` containing only the verified immediate proxy addresses or their dedicated subnets. [Railway's edge supplies the client IP](https://docs.railway.com/networking/public-networking/specs-and-limits). Confirm the peer addresses for your deployment before enabling trust. Never use a catch-all CIDR. Verify two different clients receive separate OAuth quotas after a proxy change. The same settings apply when you override `PUBLIC_BASE_URL`.

Use the included Dockerfile and Railway configuration. Configure the signing key, public authentication, origins and redirects in Railway. The public URL is inferred from `RAILWAY_PUBLIC_DOMAIN` unless you specify `PUBLIC_BASE_URL`. Attach private Redis and set `STATE_BACKEND=redis` and `REDIS_URL` for shared or persistent state.

### Firebase on Railway

For Google/GitHub sign-in via Firebase, add these vars:

| Variable | Value |
|---|---|
| `AUTH_MODE` | `oidc` |
| `OIDC_ISSUER_URL` | `https://securetoken.google.com/<project-id>` |
| `OIDC_CLIENT_ID` | `<project-id>` |
| `FIREBASE_API_KEY` | Your Firebase web API key (public) |
| `FIREBASE_PROJECT_ID` | Your Firebase project ID |

Then add your Railway domain to **Firebase Console > Authentication > Settings > Authorized domains**.

No credentials file needed — OIDC validates tokens via Firebase's public JWKS.

## Auth Modes

| Mode | Use case | Required vars |
|---|---|---|
| `demo` | Local dev, testing | None beyond `JWT_SIGNING_KEY` |
| `firebase` | Firebase Admin SDK verification | `FIREBASE_PROJECT_ID` |
| `oidc` | Any OIDC provider (inc. Firebase) | `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID` |

In `demo` mode, the token endpoint additionally accepts the `client_credentials`
grant and `POST /gateway/v1/integrations/routes` auto-registers an unknown
`device_id` on first use. Both affordances exist so headless agents can
bootstrap without a browser redirect or prior identity-key PUT. They are
unavailable in any other auth mode.

When `FIREBASE_API_KEY` and `FIREBASE_PROJECT_ID` are set, the authorize page shows
Google and GitHub popup sign-in buttons. Works with both `firebase` and `oidc` modes.

## State and usage

With `STATE_BACKEND=memory` and blank `REDIS_URL`, no external database is required. For multiple processes, use `STATE_BACKEND=redis`, share Redis and signing secrets, and ensure each running node has a distinct `NODE_ID`. Blank IDs are generated from the hostname and PID. Startup checks Redis whenever `REDIS_URL` is configured, including when the session store is in memory.

DynamoDB integrations are optional. Leave table names empty to run independently of AWS. Configure `AWS_REGION` and the appropriate runtime credentials when using tables. `GATEWAY_SHARE_GRANTS_TABLE_NAME` and `GATEWAY_INTEGRATION_ROUTES_TABLE_NAME` enable durable grant and route storage. Usage snapshots require Redis for recovery of pending adjustments. Keep privileged `SUPER_ADMIN_UIDS` empty unless explicitly needed.

For configured route and grant tables, allow `dynamodb:Scan` and `dynamodb:PutItem`. Route lookups additionally need `dynamodb:Query` on `RouteIdIndex` and `dynamodb:GetItem` on the base table. The gateway stops startup if it cannot restore configured tables or reach the Redis journal required by usage snapshots. This applies even with in-memory session state.

| Setting | Default or example | Effect |
|---|---|---|
| `GATEWAY_USAGE_TABLE_NAME` | `<table>` | Optional DynamoDB usage snapshot table; requires `REDIS_URL`. Corrective refunds write a non-expiring Redis intent under `gateway:usage:snapshot:pending:<uid>:<day>` before either meter changes, then drain it at startup and every 5 min. Startup rejects the crash-unsafe memory+Dynamo-only combination. |
| `USER_SUBSCRIPTIONS_TABLE_NAME` | `<table>` | Optional; DynamoDB subscription tier table |
| `ENFORCE_USAGE_ENTITLEMENTS` | `true`/`false` | Enforce daily message limits in `POST /gateway/v1/sessions/:id/messages` |
| `FREE_DAILY_MESSAGE_LIMIT` | `50` | Daily free-tier limit when entitlement enforcement is enabled |
| `ATTACHMENT_DAILY_BYTE_LIMIT` | `0` | Daily cap on total encrypted `session.message` payload bytes (request body of EVERY frame, any size or `message_kind`) charged to the device owner; `0` disables. Exceeding it returns 413 `attachment_byte_limit_exceeded` |
| `SESSION_FRAMES_PER_SECOND` | `20` | Per-session ceiling on `POST /sessions/:id/messages` of any kind; `0` disables. Exceeding it returns 429 `session_rate_limited`. Cross-node (Redis) when `REDIS_URL` is set |
| `ATTACHMENT_FRAMES_PER_SECOND` | `0` | Stricter per-session ceiling for attachment-class frames (`message_kind: attachment`, or any body above `ATTACHMENT_HINT_FREE_BYTES`); `0` disables. Exceeding it returns 429 `attachment_rate_limited` |
| `ATTACHMENT_HINT_FREE_BYTES` | `16384` | Largest request body that may rely on its `message_kind` hint; larger frames are attachment-class regardless of hint. Residual for hint-free frames is bounded by the general limiter: bytes/s ≤ `SESSION_FRAMES_PER_SECOND` × `ATTACHMENT_HINT_FREE_BYTES` (20 × 16 KiB = 320 KiB/s by default), and bytes/day by `ATTACHMENT_DAILY_BYTE_LIMIT`; real upload chunks are 1 MiB and always attachment-class |
| `SESSION_CANCEL_GRACE_SECONDS` | `30` | How long a cancelled session's record and events are kept after the device's `session.cancelled` so open SSE streams can observe it. Must be greater than `SSE_CATCHUP_INTERVAL_SECONDS` (validated at startup) |
| `SSE_CATCHUP_INTERVAL_SECONDS` | `15` | Heartbeat / durable-log catch-up interval of `GET /sessions/:id/events` |
| `SESSION_CANCEL_CONFIRM_CAP_SECONDS` | `30` | Extra margin added to `2×SESSION_CANCEL_GRACE_SECONDS` to form the hard cap on how long SSE streams stay open/admittable for a cancelled session awaiting the device's `session.cancelled`. A confirmation arriving after the initial grace is still delivered to a reconnecting stream, up to this cap |

## Relay Security

- **Handshake**: v2 ML-KEM-768 with Ed25519 + ML-DSA-65 identity signatures; v1 X25519 + Ed25519 remains compatible
- **Protocol contract**: [Versioned post-quantum handshake](docs/handshake-v2.md), including strict v2 validation and rollout order
- **Key derivation**: HKDF-SHA256 with transcript hash salt, direction-split keys
- **Encryption**: AES-256-GCM with deterministic nonces and AAD binding
- **Replay protection**: Monotonic sequence enforcement, idempotency keys, transport tokens
- **Frame validation**: `REQUIRE_ENCRYPTED_FRAMES=true` by default

| Config | Default | Description |
|---|---|---|
| `REQUIRE_ENCRYPTED_FRAMES` | `true` | Reject unencrypted session frames |
| `IDEMPOTENCY_TTL_SECONDS` | `300` | Dedup window for message delivery. Minimum `300`: the key and usage-outcome tokens must outlive the longest bounded cross-node relay attempt. |
| `RETAINED_GUARD_TTL_SECONDS` | `86400` | Durability of the key-based retained guard (`poisonseq~` marker + idempotency key, which also records the per-attempt nonce the length-prefixed `(session, uid, key)` usage-outcome tokens derive from) when a message's usage charge may stand but its relay did not complete. Must be `>= IDEMPOTENCY_TTL_SECONDS`. The marker is only a fast path: the poisoned seq is also stored in the session record (`PoisonedSeqs`, capped at 256) and refused by the seq CAS for the life of the session, and the guard is written atomically with the seq rollback (never a rollback without the guard) |
| `TRANSPORT_TOKEN_SECRET` | derived from `JWT_SIGNING_KEY` | WebSocket transport auth |
| `TRANSPORT_TOKEN_TTL_SECONDS` | `3600` | Transport token lifetime; minimum `180` so half-life renewal retains headroom for one maximum bounded fenced write |

### Session message contract (`POST /gateway/v1/sessions/:id/messages`)

Session authorization is requester-scoped: the current device owner may manage
any session, while a grantee may manage only sessions whose `RequesterUID`
matches that grantee and whose grant is still active. Creating handshakes is
atomically capped at 50 **live** sessions per `(device, requester)`. Only
`cancelled`, `agent_error`, and `handshake_failed` are terminal for this
accounting; unknown/new statuses count live fail-closed. New IDs over the cap
receive 429 `too_many_active_sessions`. Cancellation, terminal handshake
errors, and a device-originated `session.cancelled` (including `idle_timeout`)
release that active slot immediately while their record and events remain
available for normal SSE/grace cleanup.

Official clients may send an optional stable `client_instance_id` (1–96 ASCII
letters, digits, `.`, `_`, `:`, or `-`, beginning with an alphanumeric). It is
scoped to `(device, requester)`. Same-instance sessions coexist below the live
ceiling so browser tabs do not displace one another. Only when admission would
exceed 50 does the gateway atomically retire the minimum oldest same-instance
session(s); during migration it may then retire the minimum oldest same-scope
legacy sessions whose instance id is empty, never another identified client.

Separately, one requester may retain at most 100 records per device (429
`too_many_retained_sessions`, scope `requester_device`) and a device may retain
at most 1,000 records across requesters (the same error, scope `device`). A
24-hour idle record is reaped when the device is disconnected; connected live
sessions are not deleted from wall-clock age alone because gateway nodes do
not share a trusted monotonic clock.

With Redis, the existing requester index remains an all-retained index for
rolling compatibility. Steady-state admission decodes at most that requester's
100 records and uses `SCARD` for the 1,000-device ceiling. A bounded repair of
the device and exact requester sets runs only when an index is inconsistent,
oversized, or at its cap. Startup and five-minute background reconciliation
repair the narrow rolling-deploy case where an older gateway adopts the
requester of a legacy blank-requester record after a newer task starts; during
that mixed-version window, the record can remain absent from the requester
index until the next successful maintenance pass.

`X-Idempotency-Key` is required and must contain 1–128 ASCII letters, digits,
`-`, `_`, `.`, or `:`. Its internal store identity is an injective
length-prefixed tuple with the session and requester, so distinct components
cannot alias one guard.

Device→client WebSocket frames are capped at 512 KiB after JSON normalization,
and each session retains up to the newest 64 events (at most 32 MiB of event
payload). Sequence admission and event append are one atomic operation, so a
failed append never burns a sequence number or creates an SSE gap.

The following are fixed defensive ceilings, not tuning knobs. They bound
attacker-controlled memory/Redis cardinality even when an operator disables a
billable quota. Redis-backed retained-event and device-inbound dimensions are
shared across nodes; SSE and in-flight relay dimensions protect each gateway
process (and therefore multiply only with the deliberately provisioned node
count).

| Resource | Fixed ceilings |
|---|---|
| Retained event payload | 32 MiB/session, 128 MiB/device, 512 MiB/device owner, 2 GiB/state store |
| Session SSE subscribers | 8/session, 64/authenticated UID, 4,096/gateway process |
| Device→gateway WebSocket input | 100 frames/s and 8 MiB/s per device; 1,000 frames/s and 64 MiB/s per owner; 10,000 frames/s and 512 MiB/s globally |
| Client→device relay operations | 1 operation/session; 16 operations / 32 MiB per device; 64 operations / 128 MiB per owner; 512 operations / 512 MiB per gateway process |
| Cross-node agent relay queue | 4-entry Redis ingress buffer + 4-entry gateway worker queue (at most 8 queued frames on the receiving node), each payload at most 2 MiB + 16 KiB (3 MiB encoded-envelope ceiling) |

Encrypted frames carry a `seq`; the gateway admits **only `seq == last+1`** in both directions (client→device on this endpoint, device→client on the agent WebSocket, where a gap is dropped and logged). Responses the clients rely on:

| Status | `error` / `status` | Meaning |
|---|---|---|
| 202 | `forwarded_to_agent` | Delivered to the device (local write or cross-node ACK) |
| 202 | `delivery_unconfirmed` | A write/publish was attempted, outcome unknown. The seq, the idempotency key and the usage charge are kept; retry only after a fresh handshake |
| 409 | `replay_detected` (`expected`) | `seq` ≤ last admitted |
| 409 | `unexpected_seq` (`expected`, `seq`) | `seq` > last+1 (gap). Nothing admitted, billed or relayed; the idempotency key is released |
| 409 | `duplicate_request` | Same `X-Idempotency-Key` as an admitted (or still-guarded) message — never a second charge |
| 409 | `session_cancelled` | Session is terminal |
| 503 | `usage_unavailable` (`retryable`) | A **definite** usage-backend failure (nothing applied) rolls back seq/key and returns `retryable: true`. An ambiguous reply is resolved from its per-attempt token: CHARGED proceeds, LIMITED returns the limit response, and an unreadable outcome fails closed without relay while retaining the guards (`retryable: false`) |
| 503 | `agent_unavailable` | Definite non-delivery: usage refunded, seq rolled back. If a refund fails or the reservation was ambiguous, the idempotency key is **kept** so a retry answers `duplicate_request` instead of charging again |
| 503 | `cancel_not_persisted` | `POST /cancel` could not retire the record; nothing relayed |

Ordering guarantee: on one node the seq CAS and the relay attempt of a session run under a per-session gate, so `N+1` is not admitted until the relay of `N` has returned — concurrent POSTs cannot reach the device out of order. Across nodes the store CAS only guarantees `N+1` is admitted after `N`'s CAS committed, not after `N`'s relay finished; a client that waits for the response of `N` before sending `N+1` (all shipped clients do) always sees in-order delivery on any topology.

## Built-in Console

The gateway serves an admin console at `/console`:

- **Dashboard** — health and personal usage, with gateway-wide counters for super-admins
- **Devices** — online/offline status, identity keys, quick session launch
- **Sessions** — E2E encrypted chat with agents, handshake status
- **Shares** — invite management, grant lifecycle, revoke controls

The console uses the same OAuth flow as other clients. Choose **End session** to discard the local keys and cancel a session on the gateway. If cancellation is unconfirmed, the button remains available for a retry.

If a send has uncertain delivery, the console keeps the draft and pauses sending on that session. A matching authenticated reply resolves the uncertainty. Check the conversation before retrying in another session to avoid duplicating work.

## API Endpoints

<details>
<summary><strong>System</strong></summary>

- `GET /healthz` — liveness
- `GET /readyz` — readiness
- `GET /console` — admin UI

</details>

<details>
<summary><strong>OAuth</strong></summary>

- `GET /.well-known/oauth-authorization-server`
- `GET /.well-known/jwks.json`
- `GET|POST /oauth/authorize`
- `POST /oauth/token`
- `POST /oauth/token/revoke`
- `POST /register` — dynamic client registration

</details>

<details>
<summary><strong>Gateway — Devices & Sessions</strong></summary>

- `GET /gateway/v1/health`
- `GET /gateway/v1/devices`
- `GET /gateway/v1/devices/events` (SSE)
- `GET /gateway/v1/usage`
- `PUT /gateway/v1/devices/:device_id/identity-key`
- `GET /gateway/v1/devices/:device_id/identity-key`
- `POST /gateway/v1/sessions/:session_id/handshake/client-init`
- `GET /gateway/v1/sessions/:session_id/handshake/:handshake_id`
- `POST /gateway/v1/sessions/:session_id/handshake/agent-ack`
- `POST /gateway/v1/sessions/:session_id/messages`
- `POST /gateway/v1/sessions/:session_id/cancel`
- `GET /gateway/v1/sessions/:session_id/events` (SSE)
- `GET /gateway/v1/agent/connect` (WebSocket)

</details>

<details>
<summary><strong>Gateway — Shares</strong></summary>

- `POST /gateway/v1/shares/invites`
- `POST /gateway/v1/shares/invites/accept`
- `GET /gateway/v1/shares/devices/:device_id/grants`
- `POST /gateway/v1/shares/grants/:grant_id/revoke`
- `POST /gateway/v1/shares/grants/:grant_id/leave`

</details>

<details>
<summary><strong>Integrations & Webhook Tunnel</strong></summary>

- `POST /gateway/v1/integrations/routes`
- `PUT /gateway/v1/integrations/routes/:route_id`
- `DELETE /gateway/v1/integrations/routes/:route_id`
- `GET /gateway/v1/integrations/routes`
- `POST /gateway/v1/integrations/routes/:route_id/rotate-token`
- `GET /gateway/v1/integrations/tunnel/connect` (WebSocket)
- `ALL /integrations/:route_id/:route_token` (public ingress)

</details>

## Rate Limits

Public ingress uses in-memory fixed-window rate limiting:

| Config | Default |
|---|---|
| `INGRESS_RATE_WINDOW_SECONDS` | `60` |
| `INGRESS_GLOBAL_LIMIT_PER_WINDOW` | `3000` |
| `INGRESS_IP_LIMIT_PER_WINDOW` | `600` |
| `INGRESS_ROUTE_LIMIT_PER_WINDOW` | `300` |

## Project Layout

```
cmd/server          Process entrypoint
internal/app        Dependency wiring and route registration
internal/config     Environment contract and validation
internal/console    Built-in admin UI and v2 WebCrypto client
internal/oauth      OAuth/OIDC (authorize, token, views)
internal/gateway    Device, share, session, tunnel handlers
internal/jwt        Token signing and verification
internal/idtoken    Upstream identity token verifiers
internal/health     Health/readiness handlers
docs/openapi.yaml   Endpoint contract
```

## Testing

```bash
go test ./...
go vet ./...
go mod tidy -diff
node internal/console/check-pq-crypto.mjs
node internal/console/check-pq-console.mjs
```

Use Node 24.7+ for the console checks. For the full Go suite, point `TEST_REDIS_URL` and `TEST_OAUTH_REDIS_URL` at **two separate disposable Redis databases** on a test-only instance. For example, use databases 15 and 14. Gateway tests flush their database while OAuth tests run in parallel. Local runs skip cases without their respective URLs. CI requires both.

## CORS

Default `ALLOW_ORIGINS=*` is suitable for demo mode. For production, restrict to your app's origin:

```env
ALLOW_ORIGINS=https://app.example.com
```

## Additional Docs

- [Contributing](./CONTRIBUTING.md)
- OpenAPI spec: [`docs/openapi.yaml`](./docs/openapi.yaml)
- Release checklist: [`docs/release.md`](./docs/release.md)
