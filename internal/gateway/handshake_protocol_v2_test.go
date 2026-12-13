package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/gofiber/fiber/v3"
	"oss-commands-gateway/internal/gatewaycrypto"
)

func pqTestBytes(size int, seed byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{seed}, size))
}

type pqHandshakeFixture struct {
	h         *Handler
	app       *fiber.App
	device    deviceRecord
	private   ed25519.PrivateKey
	state     *sessionState
	forwarded []map[string]any
}

func newPQHandshakeFixture(t *testing.T, store StateStore) *pqHandshakeFixture {
	t.Helper()
	if store == nil {
		store = NewInMemoryStateStore()
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	f := &pqHandshakeFixture{h: h, app: newGatewayTestApp(h)}
	public, private := testEd25519Identity("pq-owner")
	f.private = private
	f.device = deviceRecord{DeviceID: "pq-device", OwnerUID: "pq-owner", IdentityKey: public,
		PQIdentityAlgorithm: pqIdentityAlgorithm, PQIdentityKey: pqTestBytes(mldsa65PublicKeyBytes, 17)}
	mustDoJSON(t, f.app, "PUT", "/gateway/v1/devices/pq-device/identity-key", map[string]any{
		"algorithm": "ed25519", "public_key": public, "pq_algorithm": pqIdentityAlgorithm, "pq_public_key": f.device.PQIdentityKey,
	}, "pq-owner", "owner@example.com", fiber.StatusNoContent)
	h.mu.Lock()
	h.agents[f.device.DeviceID] = &agentConn{deviceID: f.device.DeviceID, ownerUID: f.device.OwnerUID, connID: "pq-test"}
	h.mu.Unlock()
	h.agentWriteFn = func(_ *agentConn, payload map[string]any) error {
		f.forwarded = append(f.forwarded, payload)
		return nil
	}
	f.state = &sessionState{SessionID: "pq-session", HandshakeID: "pq-handshake", DeviceID: f.device.DeviceID, OwnerUID: f.device.OwnerUID,
		ConversationID: "conv_pq_conversation", ProtocolVersion: 2, CryptoSuite: pqHandshakeSuite,
		ClientEphemeralPublicKey: pqTestBytes(mlkem768PublicKeyBytes, 18), ClientSessionNonce: testNonce("pq-client")}
	return f
}
func (f *pqHandshakeFixture) initBody() map[string]any {
	return map[string]any{"device_id": f.state.DeviceID, "handshake_id": f.state.HandshakeID, "conversation_id": f.state.ConversationID,
		"protocol_version": 2, "crypto_suite": pqHandshakeSuite, "client_ephemeral_public_key": f.state.ClientEphemeralPublicKey,
		"client_session_nonce": f.state.ClientSessionNonce}
}
func (f *pqHandshakeFixture) initialize(t *testing.T) {
	t.Helper()
	mustDoJSON(t, f.app, "POST", "/gateway/v1/sessions/pq-session/handshake/client-init", f.initBody(), "pq-owner", "owner@example.com", fiber.StatusAccepted)
}
func (f *pqHandshakeFixture) ack(seed byte) map[string]any {
	ciphertext := pqTestBytes(mlkem768CiphertextBytes, seed)
	hash := gatewaycrypto.BuildTranscriptHashV2(pqHandshakeSuite, f.state.SessionID, f.state.HandshakeID, f.state.DeviceID,
		f.state.ConversationID, f.state.ClientEphemeralPublicKey, f.state.ClientSessionNonce, ciphertext, f.device.IdentityKey, f.device.PQIdentityKey)
	raw, _ := base64.StdEncoding.DecodeString(hash)
	return map[string]any{"device_id": f.state.DeviceID, "handshake_id": f.state.HandshakeID, "protocol_version": 2, "crypto_suite": pqHandshakeSuite,
		"agent_kem_ciphertext": ciphertext, "agent_identity_signature": base64.StdEncoding.EncodeToString(ed25519.Sign(f.private, raw)),
		"agent_pq_identity_signature": pqTestBytes(mldsa65SignatureBytes, 19), "transcript_hash": hash}
}
func (f *pqHandshakeFixture) postAck(t *testing.T, body map[string]any, status int) map[string]any {
	t.Helper()
	return mustDoJSON(t, f.app, "POST", "/gateway/v1/sessions/pq-session/handshake/agent-ack", body, "pq-owner", "owner@example.com", status)
}
func (f *pqHandshakeFixture) poll(t *testing.T) map[string]any {
	t.Helper()
	return mustDoJSON(t, f.app, "GET", "/gateway/v1/sessions/pq-session/handshake/pq-handshake", nil, "pq-owner", "owner@example.com", fiber.StatusOK)
}

func TestPQIdentityRegistrationPreservesOnLegacyPut(t *testing.T) {
	f := newPQHandshakeFixture(t, nil)
	mustDoJSON(t, f.app, "PUT", "/gateway/v1/devices/pq-device/identity-key", identityPayload(f.device.IdentityKey), "pq-owner", "owner@example.com", fiber.StatusNoContent)
	got := mustDoJSON(t, f.app, "GET", "/gateway/v1/devices/pq-device/identity-key", nil, "pq-owner", "owner@example.com", fiber.StatusOK)
	if got["pq_algorithm"] != pqIdentityAlgorithm || got["pq_public_key"] != f.device.PQIdentityKey {
		t.Fatalf("legacy PUT erased PQ identity: %v", got["pq_algorithm"])
	}
	for name, fields := range map[string]map[string]any{
		"missing_key": {"pq_algorithm": pqIdentityAlgorithm}, "missing_algorithm": {"pq_public_key": f.device.PQIdentityKey},
		"unsupported":  {"pq_algorithm": "other", "pq_public_key": f.device.PQIdentityKey},
		"short":        {"pq_algorithm": pqIdentityAlgorithm, "pq_public_key": pqTestBytes(1951, 1)},
		"noncanonical": {"pq_algorithm": pqIdentityAlgorithm, "pq_public_key": f.device.PQIdentityKey + "\n"},
	} {
		t.Run(name, func(t *testing.T) {
			fields["public_key"] = f.device.IdentityKey
			mustDoJSON(t, f.app, "PUT", "/gateway/v1/devices/pq-device/identity-key", fields, "pq-owner", "owner@example.com", fiber.StatusBadRequest)
		})
	}
	// The paired registry must not accept an Ed key that v2 later cannot use.
	mustDoJSON(t, f.app, "PUT", "/gateway/v1/devices/pq-device/identity-key", map[string]any{
		"algorithm": "ed25519", "public_key": f.device.IdentityKey[:8] + "\n" + f.device.IdentityKey[8:],
		"pq_algorithm": pqIdentityAlgorithm, "pq_public_key": f.device.PQIdentityKey,
	}, "pq-owner", "owner@example.com", fiber.StatusBadRequest)
	device, _, _ := f.h.store.GetDevice(context.Background(), f.device.DeviceID)
	if device.PQIdentityKey != f.device.PQIdentityKey {
		t.Fatal("invalid PUT changed identity")
	}
}

func TestPQHandshakeHTTPRoundTripAndExactRetries(t *testing.T) {
	f := newPQHandshakeFixture(t, nil)
	f.initialize(t)
	if len(f.forwarded) != 1 || f.forwarded[0]["protocol_version"] != 2 || f.forwarded[0]["crypto_suite"] != pqHandshakeSuite || f.forwarded[0]["client_ephemeral_public_key"] != f.state.ClientEphemeralPublicKey {
		t.Fatal("client-init lost v2 fields")
	}
	ack := f.ack(23)
	f.postAck(t, ack, fiber.StatusAccepted)
	state, _, _ := f.h.store.GetSession(context.Background(), f.state.SessionID)
	eventID := state.HandshakeAckEventID
	if state.ProtocolVersion != 2 || state.AgentKEMCiphertext != ack["agent_kem_ciphertext"] || state.AgentPQIdentitySignature != ack["agent_pq_identity_signature"] || eventID == "" {
		t.Fatal("v2 outcome lost from stored session")
	}
	f.postAck(t, ack, fiber.StatusAccepted)
	f.postAck(t, f.ack(24), fiber.StatusConflict)
	changed := f.ack(23)
	changed["agent_pq_identity_signature"] = pqTestBytes(mldsa65SignatureBytes, 29)
	f.postAck(t, changed, fiber.StatusConflict)
	state, _, _ = f.h.store.GetSession(context.Background(), f.state.SessionID)
	if state.HandshakeAckEventID != eventID || state.AgentKEMCiphertext != ack["agent_kem_ciphertext"] {
		t.Fatal("conflicting retry overwrote first outcome")
	}
	poll := f.poll(t)
	if poll["protocol_version"] != float64(2) || poll["crypto_suite"] != pqHandshakeSuite || poll["agent_kem_ciphertext"] != ack["agent_kem_ciphertext"] || poll["agent_pq_identity_signature"] != ack["agent_pq_identity_signature"] {
		t.Fatal("poll lost v2 outcome")
	}
	if _, exists := poll["agent_ephemeral_public_key"]; exists {
		t.Fatal("v2 poll mixed classical exchange key")
	}
	// JSON storage round trip and the normal reconnect reconstruction retain v2.
	raw, _ := json.Marshal(state)
	var restored sessionState
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	forwarded := f.h.buildHandshakeRequestFrame(&restored)
	if forwarded["protocol_version"] != 2 || forwarded["crypto_suite"] != pqHandshakeSuite {
		t.Fatal("reconstruction downgraded protocol")
	}
}

func TestPQHandshakeRejectsProtocolDowngradeAndMixedFields(t *testing.T) {
	f := newPQHandshakeFixture(t, nil)
	for name, mutate := range map[string]func(map[string]any){
		"missing_version":    func(m map[string]any) { delete(m, "protocol_version") },
		"missing_suite":      func(m map[string]any) { delete(m, "crypto_suite") },
		"unknown_suite":      func(m map[string]any) { m["crypto_suite"] = "unknown" },
		"unknown_version":    func(m map[string]any) { m["protocol_version"] = 3 },
		"string_version":     func(m map[string]any) { m["protocol_version"] = "2" },
		"boolean_version":    func(m map[string]any) { m["protocol_version"] = true },
		"fraction_version":   func(m map[string]any) { m["protocol_version"] = 2.1 },
		"classical_key":      func(m map[string]any) { m["client_ephemeral_public_key"] = testX25519Public("wrong") },
		"mixed_agent_fields": func(m map[string]any) { m["agent_ephemeral_public_key"] = testX25519Public("wrong") },
		"noncanonical_key":   func(m map[string]any) { m["client_ephemeral_public_key"] = f.state.ClientEphemeralPublicKey + "\n" },
		"noncanonical_nonce": func(m map[string]any) { m["client_session_nonce"] = f.state.ClientSessionNonce + "\n" },
	} {
		t.Run("init_"+name, func(t *testing.T) {
			body := f.initBody()
			mutate(body)
			mustDoJSON(t, f.app, "POST", "/gateway/v1/sessions/pq-session/handshake/client-init", body, "pq-owner", "owner@example.com", fiber.StatusBadRequest)
		})
	}
	f.initialize(t)
	for name, mutate := range map[string]func(map[string]any){
		"missing_version":           func(m map[string]any) { delete(m, "protocol_version") },
		"missing_suite":             func(m map[string]any) { delete(m, "crypto_suite") },
		"wrong_suite":               func(m map[string]any) { m["crypto_suite"] = "wrong" },
		"mixed_key":                 func(m map[string]any) { m["agent_ephemeral_public_key"] = testX25519Public("wrong") },
		"mixed_empty_key":           func(m map[string]any) { m["agent_ephemeral_public_key"] = "" },
		"mixed_alias_key":           func(m map[string]any) { m["agentEphemeralPublicKey"] = "" },
		"noncanonical_ed_signature": func(m map[string]any) { m["agent_identity_signature"] = m["agent_identity_signature"].(string) + "\n" },
		"noncanonical_hash":         func(m map[string]any) { m["transcript_hash"] = m["transcript_hash"].(string) + "\n" },
		"classical_hash":            func(m map[string]any) { m["transcript_hash"] = pqTestBytes(32, 1) },
		"short_kem":                 func(m map[string]any) { m["agent_kem_ciphertext"] = pqTestBytes(1087, 1) },
		"short_signature":           func(m map[string]any) { m["agent_pq_identity_signature"] = pqTestBytes(3308, 1) },
		"noncanonical_signature":    func(m map[string]any) { m["agent_pq_identity_signature"] = pqTestBytes(3309, 1) + "\n" },
		"transcript_changed":        func(m map[string]any) { m["transcript_hash"] = pqTestBytes(64, 0) },
	} {
		t.Run("ack_"+name, func(t *testing.T) { ack := f.ack(23); mutate(ack); f.postAck(t, ack, fiber.StatusBadRequest) })
	}
	classical := testSignedHandshakeAck(t, f.state.SessionID, f.state.HandshakeID, testX25519Public("wrong"), f.state.ClientSessionNonce, f.private)
	classical["device_id"] = f.state.DeviceID
	classical["handshake_id"] = f.state.HandshakeID
	f.postAck(t, classical, fiber.StatusBadRequest)
	badSignature := f.ack(23)
	badSignature["agent_identity_signature"] = pqTestBytes(64, 0)
	f.postAck(t, badSignature, fiber.StatusUnauthorized)
	state, _, _ := f.h.store.GetSession(context.Background(), f.state.SessionID)
	if state.Status == "agent_acknowledged" {
		t.Fatal("invalid ack advanced session")
	}
}

func TestPQHandshakeRequiresRegisteredIdentityAndPreventsInitVersionReuse(t *testing.T) {
	f := newPQHandshakeFixture(t, nil)
	f.h.store.UpdateDeviceIdentity(context.Background(), f.device.DeviceID, func(d *deviceRecord) { d.PQIdentityKey = "" })
	mustDoJSON(t, f.app, "POST", "/gateway/v1/sessions/pq-session/handshake/client-init", f.initBody(), "pq-owner", "owner@example.com", fiber.StatusConflict)
	f.h.store.UpdateDeviceIdentity(context.Background(), f.device.DeviceID, func(d *deviceRecord) { d.PQIdentityKey = f.device.PQIdentityKey })
	f.initialize(t)
	body := f.initBody()
	delete(body, "protocol_version")
	delete(body, "crypto_suite")
	body["client_ephemeral_public_key"] = testX25519Public("old")
	mustDoJSON(t, f.app, "POST", "/gateway/v1/sessions/pq-session/handshake/client-init", body, "pq-owner", "owner@example.com", fiber.StatusConflict)
}

func TestPQHandshakeWebSocketAndHTTPShareExactOutcome(t *testing.T) {
	f := newPQHandshakeFixture(t, nil)
	f.initialize(t)
	ack := f.ack(23)
	ack["type"] = "session.handshake.ack"
	ack["status"] = "ok"
	if !f.h.processAgentHandshakeAckFrame(context.Background(), f.state.DeviceID, f.state.SessionID, f.state.HandshakeID, ack, nil, nil, false) {
		t.Fatal("valid websocket v2 ack rejected")
	}
	f.postAck(t, f.ack(23), fiber.StatusAccepted)
	if f.h.processAgentHandshakeAckFrame(context.Background(), f.state.DeviceID, f.state.SessionID, f.state.HandshakeID, f.ack(24), nil, nil, false) {
		t.Fatal("conflicting websocket ack accepted")
	}
	if f.poll(t)["agent_kem_ciphertext"] != f.ack(23)["agent_kem_ciphertext"] {
		t.Fatal("websocket conflict replaced outcome")
	}
}

func TestPQHandshakeIdentityCASAndOutcomeFieldsAcrossStores(t *testing.T) {
	runForEachStore(t, "PQIdentityCAS", func(t *testing.T, store StateStore) {
		f := newPQHandshakeFixture(t, store)
		f.initialize(t)
		ack, err := parseHandshakeAcknowledgment(f.ack(23))
		if err != nil {
			t.Fatal(err)
		}
		token := handshakeIdentityToken(f.device, f.state)
		if err := store.UpdateDeviceIdentity(context.Background(), f.state.DeviceID, func(d *deviceRecord) { d.PQIdentityKey = pqTestBytes(mldsa65PublicKeyBytes, 31) }); err != nil {
			t.Fatal(err)
		}
		_, _, err = store.UpdateSessionAndAppendLifecycleEvent(context.Background(), f.state.SessionID, f.state.DeviceID, f.device.OwnerUID, token, []byte(`{"type":"session.handshake.ack"}`), 10, func(s *sessionState) error { ack.apply(s); s.Status = "agent_acknowledged"; return nil })
		if !errors.Is(err, ErrDeviceIdentityMismatch) {
			t.Fatalf("PQ-only rotation wasn't caught: %v", err)
		}
		if err := store.UpdateDeviceIdentity(context.Background(), f.state.DeviceID, func(d *deviceRecord) { d.PQIdentityKey = f.device.PQIdentityKey }); err != nil {
			t.Fatal(err)
		}
		f.postAck(t, f.ack(23), fiber.StatusAccepted)
		f.postAck(t, f.ack(24), fiber.StatusConflict)
		changed := f.ack(23)
		changed["agent_pq_identity_signature"] = pqTestBytes(mldsa65SignatureBytes, 29)
		f.postAck(t, changed, fiber.StatusConflict)
		got := f.poll(t)
		if got["agent_kem_ciphertext"] != f.ack(23)["agent_kem_ciphertext"] {
			t.Fatal("store lost v2 ciphertext")
		}
	})
}

// Generated by the native OpenSSL provider and independently verified by Node.
// Public wire fields only: no private identity, KEM secret or session keys.
func TestPQRealNativeFixtureHTTPAndFencedWebSocket(t *testing.T) {
	raw, err := os.ReadFile("testdata/gateway-pq-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture map[string]any
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	value := func(key string) string {
		v, ok := fixture[key].(string)
		if !ok {
			t.Fatalf("missing fixture field %s", key)
		}
		return v
	}
	for _, mode := range []string{"http", "websocket"} {
		t.Run(mode, func(t *testing.T) {
			runForEachStore(t, "real_fixture", func(t *testing.T, store StateStore) {
				const owner = "pq-fixture-owner"
				deviceID, sessionID, handshakeID := value("deviceId"), value("sessionId"), value("handshakeId")
				h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: "pq-fixture-node"})
				agent, ctx := installOwnedMaintenanceAgent(t, store, h, deviceID, owner, h.nodeID, "pq-fixture-connection")
				h.agentWriteFn = func(_ *agentConn, frame map[string]any) error { return nil }
				app := newGatewayTestApp(h)
				identityPath := "/gateway/v1/devices/" + deviceID + "/identity-key"
				mustDoJSON(t, app, "PUT", identityPath, map[string]any{"algorithm": "ed25519", "public_key": value("agentIdentityPublicKey"), "pq_algorithm": pqIdentityAlgorithm, "pq_public_key": value("agentPqIdentityPublicKey")}, owner, "owner@example.com", fiber.StatusNoContent)
				identity := mustDoJSON(t, app, "GET", identityPath, nil, owner, "owner@example.com", fiber.StatusOK)
				if identity["algorithm"] != "ed25519" || identity["pq_algorithm"] != pqIdentityAlgorithm || identity["pq_public_key"] != value("agentPqIdentityPublicKey") {
					t.Fatal("identity GET lost paired public keys")
				}
				path := "/gateway/v1/sessions/" + sessionID + "/handshake"
				mustDoJSON(t, app, "POST", path+"/client-init", map[string]any{"device_id": deviceID, "handshake_id": handshakeID, "conversation_id": value("conversationId"), "protocol_version": 2, "crypto_suite": value("cryptoSuite"), "client_ephemeral_public_key": value("clientEphemeralPublicKey"), "client_session_nonce": value("clientSessionNonce")}, owner, "owner@example.com", fiber.StatusAccepted)
				ack := map[string]any{"type": "session.handshake.ack", "status": "ok", "device_id": deviceID, "session_id": sessionID, "handshake_id": handshakeID, "protocol_version": 2, "crypto_suite": value("cryptoSuite"), "agent_kem_ciphertext": value("agentKemCiphertext"), "agent_identity_signature": value("agentIdentitySignature"), "agent_pq_identity_signature": value("agentPqIdentitySignature"), "transcript_hash": value("transcriptHash")}
				if mode == "http" {
					mustDoJSON(t, app, "POST", path+"/agent-ack", ack, owner, "owner@example.com", fiber.StatusAccepted)
				} else {
					lease, valid, err := h.acquireAgentConnectionOwnershipFence(ctx, deviceID, agent)
					if err != nil || !valid {
						t.Fatalf("acquire fence: valid=%v err=%v", valid, err)
					}
					defer lease.Release()
					if !h.processAgentHandshakeAckFrame(ctx, deviceID, sessionID, handshakeID, ack, agent, lease, true) {
						t.Fatal("real fixture failed fenced websocket validation")
					}
					if !h.processAgentHandshakeAckFrame(ctx, deviceID, sessionID, handshakeID, ack, agent, lease, true) {
						t.Fatal("exact websocket retry rejected")
					}
				}
				poll := mustDoJSON(t, app, "GET", path+"/"+handshakeID, nil, owner, "owner@example.com", fiber.StatusOK)
				if poll["status"] != "agent_acknowledged" || poll["agent_kem_ciphertext"] != value("agentKemCiphertext") || poll["agent_pq_identity_signature"] != value("agentPqIdentitySignature") || poll["transcript_hash"] != value("transcriptHash") {
					t.Fatal("fixture ack lost in poll")
				}
				if _, exists := poll["agent_ephemeral_public_key"]; exists {
					t.Fatal("mixed classical key in v2 poll")
				}
				events, err := store.ListSessionEvents(ctx, sessionID)
				if err != nil || len(events) != 1 {
					t.Fatalf("ack should persist exactly one event: count=%d err=%v", len(events), err)
				}
			})
		})
	}
}
