package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"oss-commands-gateway/internal/config"
)

// establishAcknowledgedSession registers an owner device, runs client-init as
// `requesterUID`, and completes the agent ack so the session is
// `agent_acknowledged`. Returns the captured frames forwarded to the agent.
func establishAcknowledgedSession(
	t *testing.T,
	h *Handler,
	app *fiber.App,
	sessionID, handshakeID, requesterUID, requesterEmail string,
) []map[string]any {
	t.Helper()

	ownerIdentityKey, ownerIdentityPriv := testEd25519Identity("owner:" + sessionID)
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(ownerIdentityKey), "owner1", "owner@example.com", fiber.StatusNoContent)

	var forwarded []map[string]any
	h.mu.Lock()
	h.agents["devowner1"] = &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-test"}
	h.mu.Unlock()
	h.agentWriteFn = func(_ *agentConn, payload map[string]any) error {
		forwarded = append(forwarded, payload)
		return nil
	}

	clientEphemeral := testX25519Public("client-ephemeral:" + sessionID)
	clientNonce := testNonce("client-nonce:" + sessionID)
	mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/"+sessionID+"/handshake/client-init", map[string]any{
		"device_id":                   "devowner1",
		"client_ephemeral_public_key": clientEphemeral,
		"client_session_nonce":        clientNonce,
		"handshake_id":                handshakeID,
	}, requesterUID, requesterEmail, fiber.StatusAccepted, map[string]string{"X-Test-Name": "Requester Name"})

	ackPayload := testSignedHandshakeAck(t, sessionID, handshakeID, clientEphemeral, clientNonce, ownerIdentityPriv)
	ackPayload["device_id"] = "devowner1"
	ackPayload["handshake_id"] = handshakeID
	mustDoJSON(t, app, "POST", "/gateway/v1/sessions/"+sessionID+"/handshake/agent-ack", ackPayload, "owner1", "owner@example.com", fiber.StatusAccepted)

	return forwarded
}

func encryptedMessage(messageID string, seq int, extra map[string]any) map[string]any {
	payload := map[string]any{
		"message_id": messageID,
		"encrypted":  true,
		"ciphertext": "abc",
		"nonce":      "def",
		"tag":        "ghi",
		"seq":        seq,
	}
	for k, v := range extra {
		payload[k] = v
	}
	return payload
}

func agentFrameJSON(t *testing.T, frame map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(frame)
	if err != nil {
		t.Fatalf("marshal frame: %v", err)
	}
	return raw
}

func newFollowupHandler(mutate func(cfg *config.Config)) *Handler {
	cfg := &config.Config{
		FrontendURL:             "https://frontend.example",
		StateBackend:            config.StateBackendMemory,
		PublicBaseURL:           "http://localhost:8080",
		RequireEncryptedFrames:  true,
		AttachmentHintFreeBytes: config.DefaultAttachmentHintFreeBytes,
	}
	if mutate != nil {
		mutate(cfg)
	}
	return NewHandler(cfg)
}

// Follow-up 1: session.control is enforced like session.result.
func TestSessionControlFrameEnforcedLikeResult(t *testing.T) {
	h := newFollowupHandler(nil)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessctrl1", "hs_ctrl_1", "owner1", "owner@example.com")

	ctx := context.Background()
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-ctrl"}
	countEvents := func() int {
		return len(h.replayEvents(ctx, "sessctrl1", ""))
	}
	base := countEvents() // handshake ack event

	control := func(seq any, encrypted bool) map[string]any {
		frame := map[string]any{
			"type":         "session.control",
			"session_id":   "sessctrl1",
			"handshake_id": "hs_ctrl_1",
			"message_id":   "ctrl-1",
			"direction":    "agent_to_client",
		}
		if encrypted {
			frame["encrypted"] = true
			frame["ciphertext"] = "abc"
			frame["nonce"] = "def"
			frame["tag"] = "ghi"
			frame["seq"] = seq
		}
		return frame
	}

	// Plaintext control frame is rejected under REQUIRE_ENCRYPTED_FRAMES.
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, control(nil, false)), conn)
	if got := countEvents(); got != base {
		t.Fatalf("plaintext session.control should be dropped, events=%d base=%d", got, base)
	}

	// seq 1 is appended.
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, control(1, true)), conn)
	if got := countEvents(); got != base+1 {
		t.Fatalf("expected session.control seq=1 appended, events=%d base=%d", got, base)
	}

	// Replay of seq 1 is dropped.
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, control(1, true)), conn)
	if got := countEvents(); got != base+1 {
		t.Fatalf("expected stale seq to be dropped, events=%d", got)
	}

	// Next seq is appended and the record advanced.
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, control(2, true)), conn)
	if got := countEvents(); got != base+2 {
		t.Fatalf("expected session.control seq=2 appended, events=%d", got)
	}
	state, found, err := h.store.GetSession(ctx, "sessctrl1")
	if err != nil || !found {
		t.Fatalf("session lookup failed: %v found=%v", err, found)
	}
	if state.SeqAgentToClient != 2 {
		t.Fatalf("expected SeqAgentToClient=2, got %d", state.SeqAgentToClient)
	}
	events := h.replayEvents(ctx, "sessctrl1", "")
	var last map[string]any
	if err := json.Unmarshal(events[len(events)-1].Data, &last); err != nil {
		t.Fatalf("decode last event: %v", err)
	}
	if last["type"] != "session.control" {
		t.Fatalf("expected last event to be session.control, got %v", last["type"])
	}
}

// Follow-up 2: message_kind validation, per-message billing for every kind,
// attachment byte metering and cap, per-second attachment rate limit.
func TestSessionMessageKindMeteringAndLimits(t *testing.T) {
	h := newFollowupHandler(func(cfg *config.Config) {
		cfg.AttachmentDailyByteLimit = 1 << 20 // tightened below once the frame size is known
		cfg.AttachmentFramesPerSecond = 2
	})
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sesskind1", "hs_kind_1", "owner1", "owner@example.com")

	post := func(seq int, extra map[string]any, status int, idem string) map[string]any {
		return mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sesskind1/messages",
			encryptedMessage("kind-msg", seq, extra), "owner1", "owner@example.com", status,
			map[string]string{"X-Idempotency-Key": idem})
	}

	resp := post(1, map[string]any{"message_kind": "bogus"}, fiber.StatusBadRequest, "kind-idem-0")
	if resp["error"] != "invalid_message_kind" {
		t.Fatalf("expected invalid_message_kind, got %v", resp["error"])
	}

	post(1, nil, fiber.StatusAccepted, "kind-idem-1")
	post(2, map[string]any{"message_kind": "control"}, fiber.StatusAccepted, "kind-idem-2")
	// Hardening round 2: every frame's body is metered, not only attachments.
	smallBytes := h.usage.readCurrentAttachmentBytes(context.Background(), "owner1")
	if smallBytes <= 0 {
		t.Fatalf("prompt/control frames must meter their payload bytes, got %d", smallBytes)
	}
	post(3, map[string]any{"message_kind": "attachment"}, fiber.StatusAccepted, "kind-idem-3")

	usage := h.usage.readCurrentMessageUsage(context.Background(), "owner1")
	if usage.MessagesToday != 3 {
		t.Fatalf("every kind must cost one message; got messagesToday=%d", usage.MessagesToday)
	}
	totalBytes := h.usage.readCurrentAttachmentBytes(context.Background(), "owner1")
	attachBytes := totalBytes - smallBytes
	if attachBytes <= 0 {
		t.Fatalf("expected attachment bytes to be metered, got %d", attachBytes)
	}
	// Exactly two more attachment frames fit the daily cap from here on.
	h.cfg.AttachmentDailyByteLimit = totalBytes + 2*attachBytes

	// Second attachment frame in the same second is allowed (limit 2); the
	// third is rate limited before any accounting happens.
	waitForFreshSecond := func() {
		now := time.Now()
		next := now.Truncate(time.Second).Add(time.Second)
		time.Sleep(next.Sub(now) + 5*time.Millisecond)
	}
	waitForFreshSecond()
	post(4, map[string]any{"message_kind": "attachment"}, fiber.StatusAccepted, "kind-idem-4")
	post(5, map[string]any{"message_kind": "attachment"}, fiber.StatusAccepted, "kind-idem-5")
	rateResp := post(6, map[string]any{"message_kind": "attachment"}, fiber.StatusTooManyRequests, "kind-idem-6")
	if rateResp["error"] != "attachment_rate_limited" {
		t.Fatalf("expected attachment_rate_limited, got %v", rateResp["error"])
	}

	// Byte cap: the budget is spent; the next frame exceeds it and is
	// rejected without being billed.
	waitForFreshSecond()
	capResp := post(6, map[string]any{"message_kind": "attachment"}, fiber.StatusRequestEntityTooLarge, "kind-idem-7")
	if capResp["error"] != "attachment_byte_limit_exceeded" {
		t.Fatalf("expected attachment_byte_limit_exceeded, got %v", capResp["error"])
	}
	usageAfter := h.usage.readCurrentMessageUsage(context.Background(), "owner1")
	if usageAfter.MessagesToday != 5 {
		t.Fatalf("rejected frames must not be billed; got messagesToday=%d", usageAfter.MessagesToday)
	}

	// A prompt still goes through and is billed as a message (no exemption
	// for control/attachment, no penalty for prompt) once the cap allows it.
	h.cfg.AttachmentDailyByteLimit = 1 << 20
	post(6, nil, fiber.StatusAccepted, "kind-idem-8")
	usageFinal := h.usage.readCurrentMessageUsage(context.Background(), "owner1")
	if usageFinal.MessagesToday != 6 {
		t.Fatalf("expected messagesToday=6, got %d", usageFinal.MessagesToday)
	}

	usageResp := mustDoJSON(t, app, "GET", "/gateway/v1/usage", nil, "owner1", "owner@example.com", fiber.StatusOK)
	wantBytes := h.usage.readCurrentAttachmentBytes(context.Background(), "owner1")
	if usageResp["attachment_bytes_today"] != float64(wantBytes) || usageResp["attachment_daily_byte_limit"] != float64(1<<20) {
		t.Fatalf("expected attachment metering in usage response (bytes=%d), got %v", wantBytes, usageResp)
	}
}

// Follow-up 3: requester identity on the handshake request frame.
func TestHandshakeRequestFrameCarriesRequester(t *testing.T) {
	h := newFollowupHandler(nil)
	app := newGatewayTestApp(h)

	ownerIdentityKey, _ := testEd25519Identity("owner-hs-req")
	collabIdentityKey, _ := testEd25519Identity("collab-hs-req")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(ownerIdentityKey), "owner1", "owner@example.com", fiber.StatusNoContent)

	inviteResp := mustDoJSON(t, app, "POST", "/gateway/v1/shares/invites", map[string]any{
		"deviceId": "devowner1",
		"email":    "collab@example.com",
	}, "owner1", "owner@example.com", fiber.StatusCreated)
	inviteURL, _ := inviteResp["inviteUrl"].(string)
	token := inviteURL[len(inviteURL)-len(inviteURL[lastSlash(inviteURL)+1:]):]

	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devcollab1/identity-key", identityPayload(collabIdentityKey), "collab1", "collab@example.com", fiber.StatusNoContent)
	mustDoJSON(t, app, "POST", "/gateway/v1/shares/invites/accept", map[string]any{
		"token":    token,
		"deviceId": "devcollab1",
	}, "collab1", "collab@example.com", fiber.StatusOK)

	var forwarded []map[string]any
	h.mu.Lock()
	h.agents["devowner1"] = &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-hs"}
	h.mu.Unlock()
	h.agentWriteFn = func(_ *agentConn, payload map[string]any) error {
		forwarded = append(forwarded, payload)
		return nil
	}

	mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sesshsreq1/handshake/client-init", map[string]any{
		"device_id":                   "devowner1",
		"client_ephemeral_public_key": testX25519Public("client-ephemeral-hs"),
		"client_session_nonce":        testNonce("client-nonce-hs"),
		"handshake_id":                "hs_req_1",
		"conversation_id":             "conv_hs_req_1",
	}, "collab1", "collab@example.com", fiber.StatusAccepted, map[string]string{"X-Test-Name": "Collab One"})

	if len(forwarded) == 0 {
		t.Fatalf("expected a forwarded handshake request frame")
	}
	frame := forwarded[len(forwarded)-1]
	if frame["type"] != "session.handshake.request" {
		t.Fatalf("expected session.handshake.request, got %v", frame["type"])
	}
	if frame["requester_uid"] != "collab1" || frame["requester_email"] != "collab@example.com" || frame["requester_display_name"] != "Collab One" {
		t.Fatalf("expected requester identity on handshake frame, got %v", frame)
	}
	requester, _ := frame["requester"].(map[string]any)
	if requester == nil || requester["uid"] != "collab1" || requester["email"] != "collab@example.com" {
		t.Fatalf("expected nested requester map on handshake frame, got %v", frame["requester"])
	}
	if frame["conversation_id"] != "conv_hs_req_1" {
		t.Fatalf("expected conversation_id preserved, got %v", frame["conversation_id"])
	}

	state, found, err := h.store.GetSession(context.Background(), "sesshsreq1")
	if err != nil || !found {
		t.Fatalf("session lookup failed: %v found=%v", err, found)
	}
	if state.RequesterUID != "collab1" || state.RequesterEmail != "collab@example.com" || state.RequesterDisplayName != "Collab One" {
		t.Fatalf("expected requester persisted on session state, got %+v", state)
	}
}

func lastSlash(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '/' {
			return i
		}
	}
	return -1
}

// Follow-up 4: cancel retires the record.
func TestSessionCancelRetiresRecord(t *testing.T) {
	prevGrace := sessionCancelGrace
	sessionCancelGrace = time.Second
	t.Cleanup(func() { sessionCancelGrace = prevGrace })

	h := newFollowupHandler(nil)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sesscancel1", "hs_cancel_1", "owner1", "owner@example.com")
	ctx := context.Background()

	cancelResp := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/sesscancel1/cancel", map[string]any{
		"reason": "new_conversation",
	}, "owner1", "owner@example.com", fiber.StatusAccepted)
	if cancelResp["status"] != "forwarded_to_agent" {
		t.Fatalf("expected forwarded_to_agent, got %v", cancelResp["status"])
	}

	state, found, err := h.store.GetSession(ctx, "sesscancel1")
	if err != nil || !found {
		t.Fatalf("session lookup failed: %v found=%v", err, found)
	}
	if state.Status != "cancelled" {
		t.Fatalf("expected status cancelled, got %q", state.Status)
	}

	msgResp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sesscancel1/messages",
		encryptedMessage("after-cancel", 1, nil), "owner1", "owner@example.com", fiber.StatusConflict,
		map[string]string{"X-Idempotency-Key": "cancel-idem-1"})
	if msgResp["error"] != "session_cancelled" {
		t.Fatalf("expected session_cancelled, got %v", msgResp["error"])
	}

	initResp := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/sesscancel1/handshake/client-init", map[string]any{
		"device_id":                   "devowner1",
		"client_ephemeral_public_key": testX25519Public("client-ephemeral:sesscancel1"),
		"client_session_nonce":        testNonce("client-nonce:sesscancel1"),
		"handshake_id":                "hs_cancel_1",
	}, "owner1", "owner@example.com", fiber.StatusConflict)
	if initResp["error"] != "session_cancelled" {
		t.Fatalf("expected session_cancelled on client-init, got %v", initResp["error"])
	}

	// Cancel is idempotent.
	mustDoJSON(t, app, "POST", "/gateway/v1/sessions/sesscancel1/cancel", map[string]any{}, "owner1", "owner@example.com", fiber.StatusAccepted)

	// Device confirms → record and events are deleted after the grace.
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-cancel"}
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, map[string]any{
		"type":         "session.cancelled",
		"session_id":   "sesscancel1",
		"handshake_id": "hs_cancel_1",
	}), conn)
	events := h.replayEvents(ctx, "sesscancel1", "")
	var last map[string]any
	if len(events) == 0 {
		t.Fatalf("expected the device's session.cancelled to be appended for the client stream")
	}
	if err := json.Unmarshal(events[len(events)-1].Data, &last); err != nil || last["type"] != "session.cancelled" {
		t.Fatalf("expected last event session.cancelled, got %v err=%v", last, err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		_, found, _ := h.store.GetSession(ctx, "sesscancel1")
		if !found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected cancelled session record to be deleted after grace")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if events := h.replayEvents(ctx, "sesscancel1", ""); len(events) != 0 {
		t.Fatalf("expected session events deleted, got %d", len(events))
	}
}

// A device-originated session.cancelled on an active session (idle_timeout)
// atomically terminalizes it, remains observable through SSE for the grace,
// and then follows the normal confirmed-cancel cleanup path.
func TestDeviceIdleCancelledTerminalizesActiveRecord(t *testing.T) {
	prevGrace := sessionCancelGrace
	sessionCancelGrace = 30 * time.Millisecond
	t.Cleanup(func() { sessionCancelGrace = prevGrace })

	h := newFollowupHandler(nil)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessidle1", "hs_idle_1", "owner1", "owner@example.com")
	ctx := context.Background()

	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-idle"}
	before := len(h.replayEvents(ctx, "sessidle1", ""))
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, map[string]any{
		"type":         "session.cancelled",
		"session_id":   "sessidle1",
		"handshake_id": "hs_idle_1",
		"reason":       "idle_timeout",
	}), conn)
	if got := len(h.replayEvents(ctx, "sessidle1", "")); got != before+1 {
		t.Fatalf("expected session.cancelled forwarded to the client stream, events=%d before=%d", got, before)
	}
	state, found, err := h.store.GetSession(ctx, "sessidle1")
	if err != nil || !found {
		t.Fatalf("expected terminal record during SSE grace, found=%v err=%v", found, err)
	}
	if state.Status != sessionStatusCancelled || state.CancelConfirmedAt == 0 || state.CancelEventID == "" {
		t.Fatalf("idle cancellation was not atomically terminalized: %+v", state)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		_, found, err = h.store.GetSession(ctx, "sessidle1")
		if err != nil {
			t.Fatal(err)
		}
		if !found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("idle-cancelled record was not deleted after SSE grace")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ── Review hardening: hint-independent attachment caps ───────────────────

// A large frame labeled `prompt` (or unlabeled) must be metered and rate
// limited exactly like one labeled `attachment`; only frames at or below
// ATTACHMENT_HINT_FREE_BYTES may rely on the hint.
func TestLargeFrameLimitedRegardlessOfHint(t *testing.T) {
	const hintFree = 2048
	h := newFollowupHandler(func(cfg *config.Config) {
		cfg.AttachmentHintFreeBytes = hintFree
		cfg.AttachmentFramesPerSecond = 1
		cfg.AttachmentDailyByteLimit = 1 << 30 // tightened once the frame size is known
	})
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessbig1", "hs_big_1", "owner1", "owner@example.com")
	ctx := context.Background()

	bigCiphertext := strings.Repeat("A", 4*hintFree)
	post := func(seq int, extra map[string]any, status int, idem string) map[string]any {
		return mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessbig1/messages",
			encryptedMessage("big-msg", seq, extra), "owner1", "owner@example.com", status,
			map[string]string{"X-Idempotency-Key": idem})
	}
	waitForFreshSecond := func() {
		now := time.Now()
		next := now.Truncate(time.Second).Add(time.Second)
		time.Sleep(next.Sub(now) + 5*time.Millisecond)
	}

	// Small frames (under the threshold) are never attachment-class: three in
	// a row in the same second pass a 1/s attachment limiter untouched. Their
	// bytes are still metered against the daily payload budget (hardening
	// round 2), but they are small.
	waitForFreshSecond()
	post(1, nil, fiber.StatusAccepted, "big-idem-1")
	post(2, map[string]any{"message_kind": "prompt"}, fiber.StatusAccepted, "big-idem-2")
	post(3, map[string]any{"message_kind": "control"}, fiber.StatusAccepted, "big-idem-3")
	smallBytes := h.usage.readCurrentAttachmentBytes(ctx, "owner1")
	if smallBytes <= 0 || smallBytes >= 3*hintFree {
		t.Fatalf("small prompt frames must meter their (small) payload bytes, got %d", smallBytes)
	}

	// Large frame labeled `attachment`: metered.
	waitForFreshSecond()
	post(4, map[string]any{"message_kind": "attachment", "ciphertext": bigCiphertext}, fiber.StatusAccepted, "big-idem-4")
	afterBig := h.usage.readCurrentAttachmentBytes(ctx, "owner1")
	attachmentBytes := afterBig - smallBytes
	if attachmentBytes <= hintFree {
		t.Fatalf("expected the large attachment frame to be metered, got %d", attachmentBytes)
	}

	// Same-size large frame labeled `prompt`: metered identically (hint
	// ignored for byte accounting) and subject to the same limiter.
	waitForFreshSecond()
	post(5, map[string]any{"message_kind": "prompt", "ciphertext": bigCiphertext}, fiber.StatusAccepted, "big-idem-5")
	// The two bodies differ only by the label text ("attachment" vs "prompt").
	labelDelta := int64(len(messageKindAttachment) - len(messageKindPrompt))
	promptBytes := h.usage.readCurrentAttachmentBytes(ctx, "owner1") - afterBig
	if promptBytes != attachmentBytes-labelDelta {
		t.Fatalf("large prompt frame must meter its observed bytes like an attachment: got %d want %d", promptBytes, attachmentBytes-labelDelta)
	}
	// Second large `prompt` frame in the same second is rate limited exactly
	// like an attachment would be.
	rateResp := post(6, map[string]any{"message_kind": "prompt", "ciphertext": bigCiphertext}, fiber.StatusTooManyRequests, "big-idem-6")
	if rateResp["error"] != "attachment_rate_limited" {
		t.Fatalf("expected attachment_rate_limited for large prompt frame, got %v", rateResp["error"])
	}
	// Unlabeled (default prompt) is treated the same.
	rateResp = post(6, map[string]any{"ciphertext": bigCiphertext}, fiber.StatusTooManyRequests, "big-idem-6b")
	if rateResp["error"] != "attachment_rate_limited" {
		t.Fatalf("expected attachment_rate_limited for unlabeled large frame, got %v", rateResp["error"])
	}

	// Byte cap: allow exactly one more large frame (plus a little slack for
	// one small frame), then a large `prompt` frame must hit
	// attachment_byte_limit_exceeded, without being billed.
	h.cfg.AttachmentDailyByteLimit = h.usage.readCurrentAttachmentBytes(ctx, "owner1") + attachmentBytes + 128
	waitForFreshSecond()
	post(6, map[string]any{"ciphertext": bigCiphertext}, fiber.StatusAccepted, "big-idem-7")
	messagesBefore := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday
	bytesBefore := h.usage.readCurrentAttachmentBytes(ctx, "owner1")
	waitForFreshSecond()
	capResp := post(7, map[string]any{"message_kind": "prompt", "ciphertext": bigCiphertext}, fiber.StatusRequestEntityTooLarge, "big-idem-8")
	if capResp["error"] != "attachment_byte_limit_exceeded" {
		t.Fatalf("expected attachment_byte_limit_exceeded for large prompt frame, got %v", capResp["error"])
	}
	if got := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday; got != messagesBefore {
		t.Fatalf("a frame rejected by the byte cap must not be billed: got %d want %d", got, messagesBefore)
	}
	if got := h.usage.readCurrentAttachmentBytes(ctx, "owner1"); got != bytesBefore {
		t.Fatalf("rejected frame must not meter bytes: got %d want %d", got, bytesBefore)
	}
	// The seq/idempotency reservations were rolled back: the same seq and
	// key succeed once the frame is small (and fits the remaining slack).
	post(7, map[string]any{"message_kind": "prompt"}, fiber.StatusAccepted, "big-idem-8")

	// Threshold 0 makes every non-empty frame attachment-class.
	h.cfg.AttachmentHintFreeBytes = 0
	h.cfg.AttachmentDailyByteLimit = 1 << 30
	waitForFreshSecond()
	post(8, nil, fiber.StatusAccepted, "big-idem-9")
	rateResp = post(9, nil, fiber.StatusTooManyRequests, "big-idem-10")
	if rateResp["error"] != "attachment_rate_limited" {
		t.Fatalf("expected attachment_rate_limited with hint-free threshold 0, got %v", rateResp["error"])
	}
}

func TestIsAttachmentClassFrame(t *testing.T) {
	cases := []struct {
		kind     string
		body     int64
		hintFree int64
		want     bool
	}{
		{messageKindAttachment, 1, 16384, true},
		{messageKindPrompt, 16384, 16384, false},
		{messageKindPrompt, 16385, 16384, true},
		{messageKindControl, 16385, 16384, true},
		{messageKindPrompt, 1, 0, true},
		{messageKindPrompt, 0, 0, false},
		{messageKindPrompt, 10, -5, true},
	}
	for _, tc := range cases {
		if got := isAttachmentClassFrame(tc.kind, tc.body, tc.hintFree); got != tc.want {
			t.Fatalf("isAttachmentClassFrame(%q,%d,%d)=%v want %v", tc.kind, tc.body, tc.hintFree, got, tc.want)
		}
	}
}

// ── Review hardening: cancel is terminal end to end ──────────────────────

// A cancel that arrives before the handshake completes must retire the
// record, reach the device, and make every later ACK path refuse.
func TestCancelBeforeHandshakeIsTerminal(t *testing.T) {
	prevGrace := sessionCancelGrace
	sessionCancelGrace = 30 * time.Millisecond
	t.Cleanup(func() { sessionCancelGrace = prevGrace })

	h := newFollowupHandler(nil)
	app := newGatewayTestApp(h)
	ctx := context.Background()

	ownerIdentityKey, ownerIdentityPriv := testEd25519Identity("owner:precancel")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(ownerIdentityKey), "owner1", "owner@example.com", fiber.StatusNoContent)

	var (
		mu        sync.Mutex
		forwarded []map[string]any
	)
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-precancel"}
	h.mu.Lock()
	h.agents["devowner1"] = conn
	h.mu.Unlock()
	h.agentWriteFn = func(_ *agentConn, payload map[string]any) error {
		mu.Lock()
		forwarded = append(forwarded, payload)
		mu.Unlock()
		return nil
	}
	frameTypes := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := make([]string, 0, len(forwarded))
		for _, f := range forwarded {
			out = append(out, f["type"].(string))
		}
		return out
	}
	countType := func(typ string) int {
		n := 0
		for _, ft := range frameTypes() {
			if ft == typ {
				n++
			}
		}
		return n
	}

	clientEphemeral := testX25519Public("client-ephemeral:precancel")
	clientNonce := testNonce("client-nonce:precancel")
	initResp := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/sessprecancel/handshake/client-init", map[string]any{
		"device_id":                   "devowner1",
		"client_ephemeral_public_key": clientEphemeral,
		"client_session_nonce":        clientNonce,
		"handshake_id":                "hs_precancel",
	}, "owner1", "owner@example.com", fiber.StatusAccepted)
	if initResp["status"] != "pending_agent_ack" {
		t.Fatalf("expected pending_agent_ack, got %v", initResp["status"])
	}

	// Cancel BEFORE any ACK: not a no-op any more.
	cancelResp := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/sessprecancel/cancel", map[string]any{}, "owner1", "owner@example.com", fiber.StatusAccepted)
	if cancelResp["status"] != "forwarded_to_agent" {
		t.Fatalf("pre-handshake cancel must be forwarded to the device, got %v", cancelResp)
	}
	if countType("session.cancel") != 1 {
		t.Fatalf("expected the device to receive session.cancel, frames=%v", frameTypes())
	}
	state, found, err := h.store.GetSession(ctx, "sessprecancel")
	if err != nil || !found {
		t.Fatalf("session lookup failed: %v found=%v", err, found)
	}
	if state.Status != sessionStatusCancelled {
		t.Fatalf("expected status cancelled after pre-handshake cancel, got %q", state.Status)
	}

	ackPayload := testSignedHandshakeAck(t, "sessprecancel", "hs_precancel", clientEphemeral, clientNonce, ownerIdentityPriv)
	ackPayload["device_id"] = "devowner1"
	ackPayload["handshake_id"] = "hs_precancel"

	// HTTP ACK is refused and the device is told again.
	ackResp := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/sessprecancel/handshake/agent-ack", ackPayload, "owner1", "owner@example.com", fiber.StatusConflict)
	if ackResp["error"] != "session_cancelled" {
		t.Fatalf("expected session_cancelled on HTTP ack, got %v", ackResp)
	}
	if countType("session.cancel") != 2 {
		t.Fatalf("expected a session.cancel resend on refused HTTP ack, frames=%v", frameTypes())
	}

	// WS ACK is refused: agent.error + session.cancel to the device, record untouched.
	wsAck := map[string]any{"type": "session.handshake.ack", "session_id": "sessprecancel"}
	for k, v := range ackPayload {
		wsAck[k] = v
	}
	eventsBefore := len(h.replayEvents(ctx, "sessprecancel", ""))
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, wsAck), conn)
	if countType("agent.error") != 1 || countType("session.cancel") != 3 {
		t.Fatalf("expected agent.error + session.cancel on refused WS ack, frames=%v", frameTypes())
	}
	if got := len(h.replayEvents(ctx, "sessprecancel", "")); got != eventsBefore {
		t.Fatalf("refused WS ack must not append a handshake.ack event, events=%d before=%d", got, eventsBefore)
	}
	state, _, _ = h.store.GetSession(ctx, "sessprecancel")
	if state.Status != sessionStatusCancelled || state.AgentEphemeralPublicKey != "" {
		t.Fatalf("WS ack must not revive a cancelled record: %+v", state)
	}

	// Handshake polling reports the terminal status; client-init and
	// messages are refused.
	hsResp := mustDoJSON(t, app, "GET", "/gateway/v1/sessions/sessprecancel/handshake/hs_precancel", nil, "owner1", "owner@example.com", fiber.StatusOK)
	if hsResp["status"] != sessionStatusCancelled {
		t.Fatalf("expected handshake status cancelled, got %v", hsResp["status"])
	}
	initAgain := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/sessprecancel/handshake/client-init", map[string]any{
		"device_id":                   "devowner1",
		"client_ephemeral_public_key": clientEphemeral,
		"client_session_nonce":        clientNonce,
		"handshake_id":                "hs_precancel",
	}, "owner1", "owner@example.com", fiber.StatusConflict)
	if initAgain["error"] != "session_cancelled" {
		t.Fatalf("expected session_cancelled on client-init, got %v", initAgain)
	}
	msgResp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sessprecancel/messages",
		encryptedMessage("after-cancel", 1, nil), "owner1", "owner@example.com", fiber.StatusConflict,
		map[string]string{"X-Idempotency-Key": "precancel-idem"})
	if msgResp["error"] != "session_cancelled" {
		t.Fatalf("expected session_cancelled on /messages, got %v", msgResp)
	}

	// Device confirms → record + events deleted after the grace.
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, map[string]any{
		"type":         "session.cancelled",
		"session_id":   "sessprecancel",
		"handshake_id": "hs_precancel",
		"reason":       "cancelled",
	}), conn)
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, found, _ := h.store.GetSession(ctx, "sessprecancel")
		if !found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected cancelled session record to be deleted after grace")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A cancel while the device is disconnected still retires the record, and
// a reconnect must not resurrect it through the pending-handshake flush.
func TestCancelWhileDeviceOfflineIsTerminal(t *testing.T) {
	prevGrace := sessionCancelGrace
	sessionCancelGrace = 30 * time.Millisecond
	t.Cleanup(func() { sessionCancelGrace = prevGrace })

	h := newFollowupHandler(nil)
	app := newGatewayTestApp(h)
	ctx := context.Background()

	ownerIdentityKey, _ := testEd25519Identity("owner:offcancel")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(ownerIdentityKey), "owner1", "owner@example.com", fiber.StatusNoContent)

	initResp := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/sessoffcancel/handshake/client-init", map[string]any{
		"device_id":                   "devowner1",
		"client_ephemeral_public_key": testX25519Public("client-ephemeral:offcancel"),
		"client_session_nonce":        testNonce("client-nonce:offcancel"),
		"handshake_id":                "hs_offcancel",
	}, "owner1", "owner@example.com", fiber.StatusAccepted)
	if initResp["status"] != "pending_agent_connection" {
		t.Fatalf("expected pending_agent_connection, got %v", initResp["status"])
	}

	cancelResp := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/sessoffcancel/cancel", map[string]any{}, "owner1", "owner@example.com", fiber.StatusAccepted)
	if cancelResp["status"] != "noop" || cancelResp["reason"] != "agent_not_connected" {
		t.Fatalf("expected noop/agent_not_connected, got %v", cancelResp)
	}
	state, found, err := h.store.GetSession(ctx, "sessoffcancel")
	if err != nil || !found {
		t.Fatalf("session lookup failed: %v found=%v", err, found)
	}
	if state.Status != sessionStatusCancelled {
		t.Fatalf("expected cancelled while offline, got %q", state.Status)
	}

	// Device connects: the flush must skip the cancelled record.
	h.mu.Lock()
	h.agents["devowner1"] = &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-offcancel"}
	h.mu.Unlock()
	var forwarded []map[string]any
	h.agentWriteFn = func(_ *agentConn, payload map[string]any) error {
		forwarded = append(forwarded, payload)
		return nil
	}
	h.flushPendingHandshakes(ctx, "devowner1")
	if len(forwarded) != 0 {
		t.Fatalf("cancelled session must not be re-handshaken on reconnect, got %v", forwarded)
	}
	if state, found, _ := h.store.GetSession(ctx, "sessoffcancel"); found && state.Status != sessionStatusCancelled {
		t.Fatalf("flush must not change a cancelled status, got %q", state.Status)
	}

	// No device can ever confirm this cancel, so the record is retired on
	// the grace timer.
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, found, _ := h.store.GetSession(ctx, "sessoffcancel")
		if !found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected offline-cancelled record to be deleted after grace")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// After an acknowledged session is cancelled, a late WS ACK replay (or a
// device-side retry) must not flip it back to agent_acknowledged.
func TestLateAckCannotReviveCancelledSession(t *testing.T) {
	h := newFollowupHandler(nil)
	app := newGatewayTestApp(h)
	ctx := context.Background()

	ownerIdentityKey, ownerIdentityPriv := testEd25519Identity("owner:lateack")
	mustDoJSON(t, app, "PUT", "/gateway/v1/devices/devowner1/identity-key", identityPayload(ownerIdentityKey), "owner1", "owner@example.com", fiber.StatusNoContent)
	conn := &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-lateack"}
	h.mu.Lock()
	h.agents["devowner1"] = conn
	h.mu.Unlock()
	var forwarded []map[string]any
	h.agentWriteFn = func(_ *agentConn, payload map[string]any) error {
		forwarded = append(forwarded, payload)
		return nil
	}

	clientEphemeral := testX25519Public("client-ephemeral:lateack")
	clientNonce := testNonce("client-nonce:lateack")
	mustDoJSON(t, app, "POST", "/gateway/v1/sessions/sesslateack/handshake/client-init", map[string]any{
		"device_id":                   "devowner1",
		"client_ephemeral_public_key": clientEphemeral,
		"client_session_nonce":        clientNonce,
		"handshake_id":                "hs_lateack",
	}, "owner1", "owner@example.com", fiber.StatusAccepted)
	ackPayload := testSignedHandshakeAck(t, "sesslateack", "hs_lateack", clientEphemeral, clientNonce, ownerIdentityPriv)
	ackPayload["device_id"] = "devowner1"
	ackPayload["handshake_id"] = "hs_lateack"
	wsAck := map[string]any{"type": "session.handshake.ack", "session_id": "sesslateack"}
	for k, v := range ackPayload {
		wsAck[k] = v
	}
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, wsAck), conn)
	if state, _, _ := h.store.GetSession(ctx, "sesslateack"); state.Status != "agent_acknowledged" {
		t.Fatalf("expected agent_acknowledged after WS ack, got %q", state.Status)
	}

	mustDoJSON(t, app, "POST", "/gateway/v1/sessions/sesslateack/cancel", map[string]any{}, "owner1", "owner@example.com", fiber.StatusAccepted)

	// Replayed WS ack and HTTP ack both fail closed.
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, wsAck), conn)
	ackResp := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/sesslateack/handshake/agent-ack", ackPayload, "owner1", "owner@example.com", fiber.StatusConflict)
	if ackResp["error"] != "session_cancelled" {
		t.Fatalf("expected session_cancelled on late HTTP ack, got %v", ackResp)
	}
	state, _, _ := h.store.GetSession(ctx, "sesslateack")
	if state.Status != sessionStatusCancelled {
		t.Fatalf("late ack must not revive a cancelled session, got %q", state.Status)
	}
	// Store-level invariant: even a direct mutation cannot leave `cancelled`.
	_, err := h.store.UpdateSession(ctx, "sesslateack", func(sess *sessionState) error {
		sess.Status = "agent_acknowledged"
		return nil
	})
	if !errors.Is(err, ErrSessionCancelled) {
		t.Fatalf("expected ErrSessionCancelled from the store, got %v", err)
	}
	// Encrypted device→client frames on the cancelled session are dropped.
	before := len(h.replayEvents(ctx, "sesslateack", ""))
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, map[string]any{
		"type": "session.result", "session_id": "sesslateack", "handshake_id": "hs_lateack",
		"encrypted": true, "ciphertext": "abc", "nonce": "def", "tag": "ghi", "seq": 1,
	}), conn)
	if got := len(h.replayEvents(ctx, "sesslateack", "")); got != before {
		t.Fatalf("session.result on a cancelled session must be dropped, events=%d before=%d", got, before)
	}
}

// ── Review hardening: atomic quota / billing ─────────────────────────────

// newQuotaHandler builds a handler with entitlement enforcement on and
// plaintext frames allowed (no seq ordering) so requests can race freely.
func newQuotaHandler(limit int64, mutate func(cfg *config.Config)) *Handler {
	return newFollowupHandler(func(cfg *config.Config) {
		cfg.RequireEncryptedFrames = false
		cfg.EnforceUsageEntitlements = true
		cfg.FreeDailyMessageLimit = limit
		if mutate != nil {
			mutate(cfg)
		}
	})
}

func rawPost(t *testing.T, app *fiber.App, path string, payload map[string]any, uid, email, idem string) (int, map[string]any) {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	req := httptest.NewRequest("POST", path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-UID", uid)
	req.Header.Set("X-Test-Email", email)
	req.Header.Set("X-Idempotency-Key", idem)
	resp, err := app.Test(req, fiber.TestConfig{Timeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("app test request failed: %v", err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// Concurrent over-limit attempts: exactly `limit` requests may be accepted
// and the counter must land exactly on the limit, no matter the interleaving.
func TestConcurrentMessagesCannotExceedDailyLimit(t *testing.T) {
	const limit = 5
	const attempts = 40
	h := newQuotaHandler(limit, nil)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessquota1", "hs_quota_1", "owner1", "owner@example.com")
	ctx := context.Background()

	// Slow relay widens the check→increment window that the old code left open.
	var relayed int64
	var relayMu sync.Mutex
	h.agentWriteFn = func(_ *agentConn, payload map[string]any) error {
		time.Sleep(15 * time.Millisecond)
		relayMu.Lock()
		relayed++
		relayMu.Unlock()
		return nil
	}

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		statuses = map[int]int{}
		errs     = map[string]int{}
	)
	start := make(chan struct{})
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			idem := "quota-idem-" + strings.Repeat("x", i%7) + "-" + time.Now().Format("150405.000000000") + "-" + strconv.Itoa(i)
			var status int
			var out map[string]any
			for {
				status, out = rawPost(t, app, "/gateway/v1/sessions/sessquota1/messages",
					map[string]any{"message_id": "q", "content": "hi"}, "owner1", "owner@example.com", idem)
				if status != fiber.StatusTooManyRequests || out["error"] != "conversation_busy" {
					break
				}
				time.Sleep(time.Millisecond)
			}
			mu.Lock()
			statuses[status]++
			if e, _ := out["error"].(string); e != "" {
				errs[e]++
			}
			mu.Unlock()
		}(i)
	}
	close(start)
	wg.Wait()

	if statuses[fiber.StatusAccepted] != limit {
		t.Fatalf("expected exactly %d accepted, got %v (errors=%v)", limit, statuses, errs)
	}
	if statuses[fiber.StatusPaymentRequired] != attempts-limit || errs["daily_message_limit_exceeded"] != attempts-limit {
		t.Fatalf("expected %d daily_message_limit_exceeded, got statuses=%v errors=%v", attempts-limit, statuses, errs)
	}
	if got := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday; got != limit {
		t.Fatalf("expected messagesToday=%d, got %d", limit, got)
	}
	relayMu.Lock()
	defer relayMu.Unlock()
	if relayed != limit {
		t.Fatalf("expected exactly %d relayed frames, got %d", limit, relayed)
	}
}

// Ambiguous delivery keeps the charge (every POST costs one message) and
// the idempotency reservation; attachment bytes stay metered too.
func TestDeliveryUnconfirmedIsCharged(t *testing.T) {
	h := newQuotaHandler(50, func(cfg *config.Config) {
		cfg.AttachmentHintFreeBytes = 64
		cfg.AttachmentDailyByteLimit = 1 << 20
	})
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessunconf1", "hs_unconf_1", "owner1", "owner@example.com")
	ctx := context.Background()

	// Ambiguous delivery: the device is owned by another node whose relay
	// subscriber swallows the frame and never ACKs, so the bus relay times
	// out (agent_relay_timeout) — the only path that yields delivery_unconfirmed.
	prevWait := relayAckWait
	relayAckWait = 50 * time.Millisecond
	t.Cleanup(func() { relayAckWait = prevWait })
	h.mu.Lock()
	delete(h.agents, "devowner1")
	h.mu.Unlock()
	if _, _, err := h.store.ClaimAgentOwnership(ctx, "devowner1", "owner1", "other-node", "other-conn", time.Minute); err != nil {
		t.Fatalf("claim ownership: %v", err)
	}
	if err := h.store.SetDeviceOnline(ctx, "devowner1", "other-node", "other-conn", time.Now().UTC(), time.Minute); err != nil {
		t.Fatalf("set device online: %v", err)
	}
	relayCh := make(chan AgentRelayMessage, 16)
	unsub, err := h.bus.SubscribeAgentRelay(ctx, "other-node", relayCh)
	if err != nil {
		t.Fatalf("subscribe relay: %v", err)
	}
	t.Cleanup(unsub)

	big := map[string]any{"message_id": "u1", "content": strings.Repeat("Z", 4096)}
	status, out := rawPost(t, app, "/gateway/v1/sessions/sessunconf1/messages", big, "owner1", "owner@example.com", "unconf-idem-1")
	if status != fiber.StatusAccepted || out["status"] != "delivery_unconfirmed" {
		t.Fatalf("expected 202 delivery_unconfirmed, got %d %v", status, out)
	}
	if got := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday; got != 1 {
		t.Fatalf("delivery_unconfirmed must cost one message, got messagesToday=%d", got)
	}
	if got := h.usage.readCurrentAttachmentBytes(ctx, "owner1"); got <= 4096 {
		t.Fatalf("delivery_unconfirmed must keep the attachment byte charge, got %d", got)
	}
	// Idempotency reservation is retained: a retry is a duplicate.
	status, out = rawPost(t, app, "/gateway/v1/sessions/sessunconf1/messages", big, "owner1", "owner@example.com", "unconf-idem-1")
	if status != fiber.StatusConflict || out["error"] != "duplicate_request" {
		t.Fatalf("expected duplicate_request on retry, got %d %v", status, out)
	}
	if got := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday; got != 1 {
		t.Fatalf("duplicate must not be charged again, got messagesToday=%d", got)
	}
}

// A relay that fails outright (device never saw the frame) refunds the
// reservation — message count, attachment bytes, seq and idempotency key.
func TestDefiniteRelayFailureRefundsUsage(t *testing.T) {
	h := newQuotaHandler(50, func(cfg *config.Config) {
		cfg.AttachmentHintFreeBytes = 64
		cfg.AttachmentDailyByteLimit = 1 << 20
	})
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sessrefund1", "hs_refund_1", "owner1", "owner@example.com")
	ctx := context.Background()

	// One successful frame first so the counters are non-zero.
	status, _ := rawPost(t, app, "/gateway/v1/sessions/sessrefund1/messages",
		map[string]any{"message_id": "r0", "content": strings.Repeat("Z", 1024)}, "owner1", "owner@example.com", "refund-idem-0")
	if status != fiber.StatusAccepted {
		t.Fatalf("expected 202 for the first frame, got %d", status)
	}
	msgsBefore := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday
	bytesBefore := h.usage.readCurrentAttachmentBytes(ctx, "owner1")
	if msgsBefore != 1 || bytesBefore <= 1024 {
		t.Fatalf("unexpected baseline: msgs=%d bytes=%d", msgsBefore, bytesBefore)
	}

	// Device disconnected → definite failure.
	h.mu.Lock()
	delete(h.agents, "devowner1")
	h.mu.Unlock()

	big := map[string]any{"message_id": "r1", "content": strings.Repeat("Z", 4096)}
	status, out := rawPost(t, app, "/gateway/v1/sessions/sessrefund1/messages", big, "owner1", "owner@example.com", "refund-idem-1")
	if status != fiber.StatusServiceUnavailable || out["error"] != "agent_unavailable" {
		t.Fatalf("expected 503 agent_unavailable, got %d %v", status, out)
	}
	if got := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday; got != msgsBefore {
		t.Fatalf("definite relay failure must refund the message: got %d want %d", got, msgsBefore)
	}
	if got := h.usage.readCurrentAttachmentBytes(ctx, "owner1"); got != bytesBefore {
		t.Fatalf("definite relay failure must refund attachment bytes: got %d want %d", got, bytesBefore)
	}

	// Idempotency key released: the retry is not a duplicate once the device is back.
	h.mu.Lock()
	h.agents["devowner1"] = &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "conn-refund"}
	h.mu.Unlock()
	status, out = rawPost(t, app, "/gateway/v1/sessions/sessrefund1/messages", big, "owner1", "owner@example.com", "refund-idem-1")
	if status != fiber.StatusAccepted {
		t.Fatalf("expected retry to succeed after refund, got %d %v", status, out)
	}
	if got := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday; got != msgsBefore+1 {
		t.Fatalf("expected messagesToday=%d after retry, got %d", msgsBefore+1, got)
	}
}

// The daily-limit refusal happens in the same atomic step as the charge, so
// a refused request leaves no residue (no charge, no seq advance, key freed).
func TestDailyLimitRefusalLeavesNoReservation(t *testing.T) {
	h := newQuotaHandler(1, func(cfg *config.Config) { cfg.RequireEncryptedFrames = true })
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "sesslimit1", "hs_limit_1", "owner1", "owner@example.com")
	ctx := context.Background()

	mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sesslimit1/messages",
		encryptedMessage("l1", 1, nil), "owner1", "owner@example.com", fiber.StatusAccepted,
		map[string]string{"X-Idempotency-Key": "limit-idem-1"})
	resp := mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sesslimit1/messages",
		encryptedMessage("l2", 2, nil), "owner1", "owner@example.com", fiber.StatusPaymentRequired,
		map[string]string{"X-Idempotency-Key": "limit-idem-2"})
	if resp["error"] != "daily_message_limit_exceeded" || resp["messages_today"] != float64(1) || resp["daily_limit"] != float64(1) {
		t.Fatalf("unexpected 402 body: %v", resp)
	}
	state, _, _ := h.store.GetSession(ctx, "sesslimit1")
	if state.SeqClientToAgent != 1 {
		t.Fatalf("refused request must roll back the seq reservation, got %d", state.SeqClientToAgent)
	}
	// Same key + seq again: still 402 (not duplicate_request / replay), so the
	// key was released.
	resp = mustDoJSONWithHeaders(t, app, "POST", "/gateway/v1/sessions/sesslimit1/messages",
		encryptedMessage("l2", 2, nil), "owner1", "owner@example.com", fiber.StatusPaymentRequired,
		map[string]string{"X-Idempotency-Key": "limit-idem-2"})
	if resp["error"] != "daily_message_limit_exceeded" {
		t.Fatalf("expected daily_message_limit_exceeded on retry, got %v", resp)
	}
	if got := h.usage.readCurrentMessageUsage(ctx, "owner1").MessagesToday; got != 1 {
		t.Fatalf("expected messagesToday=1, got %d", got)
	}
}
