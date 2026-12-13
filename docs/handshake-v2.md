# Post-quantum relay handshake v2

Existing endpoints and encrypted message envelopes are unchanged. Missing
`protocol_version` selects v1; explicit v1 remains supported. V2 requires
`protocol_version: 2` and
`crypto_suite: "mlkem768-mldsa65-ed25519-aes256gcm-v2"`. Unknown versions, unknown
suites, mixed fields, and attempts to change a session's version are rejected.
V2 clients must fail closed when a gateway or agent does not support v2; they
must not retry with v1.

Identity PUT/GET keeps `algorithm: "ed25519"` and `public_key` (32 raw bytes),
adding `pq_algorithm: "ml-dsa-65"` and `pq_public_key` (1952 raw bytes). Supply
both PQ fields together. Omission preserves an existing PQ identity; empty or
invalid values cannot clear it. Both keys are committed atomically. V2 requires
this paired identity and checks both keys again at the atomic ACK commit.

All binary wire values are canonical padded standard base64. Client init uses
`client_ephemeral_public_key` for the raw ML-KEM-768 public key (1184 bytes) and
`client_session_nonce` (16 bytes). `conversation_id` follows the existing `conv_`
namespace; when omitted the gateway assigns its normal deterministic value.
The agent must sign the assigned conversation ID forwarded in the request.

V2 ACKs contain `agent_kem_ciphertext` (1088 bytes), `agent_identity_signature`
(Ed25519, 64 bytes), `agent_pq_identity_signature` (ML-DSA-65, 3309 bytes), and
`transcript_hash` (SHA-512, 64 bytes). `agent_ephemeral_public_key` must be absent,
even if empty. HTTP, WebSocket, reconnect reconstruction, durable lifecycle
events, and handshake polling retain these versioned fields. Identical ACKs are
idempotent; a different ciphertext, signature, or protocol cannot replace an
accepted result.

The signed transcript is SHA-512 over the following UTF-8 strings in order,
each prefixed by its **four-byte unsigned big-endian byte length**:

1. `commands.com/gateway/handshake/v2`
2. The exact crypto suite
3. Session ID
4. Handshake ID
5. Device ID
6. Assigned conversation ID
7. Client public key base64
8. Client nonce base64
9. Agent KEM ciphertext base64
10. Registered Ed25519 public key base64
11. Registered ML-DSA-65 public key base64

Both signatures sign the 64 digest bytes. The gateway verifies the transcript
and Ed25519 signature and validates the PQ signature's encoding and size. Each
client must verify **both signatures cryptographically** against the registered
identity before using the KEM-derived session keys. HKDF-SHA256 uses the 64-byte
transcript digest as salt. The gateway never receives the shared secret or
session encryption keys. Identity distribution still depends on the gateway's
authenticated identity endpoint; this upgrade does not introduce independent
identity pinning or remove that trust requirement.

Deploy the v2-capable gateway across all nodes before enabling strict-v2
clients. Older gateway binaries do not retain the new fields when rewriting
Redis records, so v2 must not be activated during a mixed-version rollout.
The handshake itself requires no data migration. Restarting drops active
sockets and in-memory state. Redis state survives. Existing v1 clients can
continue using the upgraded gateway. See the [upgrade notes](../README.md#upgrading-a-self-hosted-gateway)
for the separate OAuth sign-in and proxy configuration changes.

A fast agent can complete the handshake before client-init returns. When
the response already reports `agent_acknowledged`, verify the full signed
acknowledgment. If any required fields are missing, fetch the handshake
by ID before verification. A status string alone never establishes a session.

Tests include public fields from a real native/Node interoperability fixture,
HTTP and fenced WebSocket ACKs, both state stores, identity rotation CAS,
canonical encoding, protocol rejection, and exact retry behavior. Set
`TEST_REDIS_URL` to an isolated test Redis instance: conformance tests flush its
database. Never point test execution at production Redis.
