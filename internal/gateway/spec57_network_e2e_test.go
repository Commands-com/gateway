package gateway

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	fastws "github.com/fasthttp/websocket"
	"github.com/gofiber/fiber/v3"

	"oss-commands-gateway/internal/config"
)

// These tests intentionally use real loopback HTTP, WebSocket, and SSE
// transports. Handler-level tests cover the individual fault branches; this
// file proves that their contracts compose at the public network boundary.

type spec57NetworkAgent struct {
	conn  *fastws.Conn
	token string
	tSeq  int
}

func connectSpec57NetworkAgent(t *testing.T, wsBase, deviceID, uid, email string) *spec57NetworkAgent {
	t.Helper()
	conn := mustDialWS(t, wsBase+"/gateway/v1/agent/connect?device_id="+deviceID, uid, email)
	_ = mustReadWSJSONByType(t, conn, 2*time.Second, "gateway.connected")
	transport := mustReadWSJSONByType(t, conn, 2*time.Second, "transport.init")
	token := strings.TrimSpace(asString(transport["transport_token"]))
	if token == "" {
		conn.Close()
		t.Fatal("transport.init did not carry a token")
	}
	return &spec57NetworkAgent{conn: conn, token: token}
}

func (a *spec57NetworkAgent) write(t *testing.T, payload map[string]any) {
	t.Helper()
	a.tSeq++
	payload["transport_token"] = a.token
	payload["t_seq"] = a.tSeq
	mustWriteWSJSON(t, a.conn, payload)
}

type spec57Handshake struct {
	sessionID       string
	handshakeID     string
	clientEphemeral string
	clientNonce     string
}

func establishSpec57NetworkSession(
	t *testing.T,
	client *http.Client,
	httpBase string,
	agent *spec57NetworkAgent,
	deviceID, sessionID, handshakeID, conversationID, uid, email string,
	ownerIdentityPriv []byte,
) spec57Handshake {
	t.Helper()
	clientEphemeral := testX25519Public("network-client:" + sessionID)
	clientNonce := testNonce("network-nonce:" + sessionID)
	mustHTTPJSON(t, client, fiber.MethodPost, httpBase+"/gateway/v1/sessions/"+sessionID+"/handshake/client-init", map[string]any{
		"device_id":                   deviceID,
		"client_ephemeral_public_key": clientEphemeral,
		"client_session_nonce":        clientNonce,
		"handshake_id":                handshakeID,
		"conversation_id":             conversationID,
	}, uid, email, fiber.StatusAccepted)

	request := mustReadWSJSONByType(t, agent.conn, 3*time.Second, "session.handshake.request")
	if request["session_id"] != sessionID || request["handshake_id"] != handshakeID || request["conversation_id"] != conversationID {
		t.Fatalf("unexpected handshake request: %v", request)
	}
	if request["requester_uid"] != uid || request["requester_email"] != email {
		t.Fatalf("requester identity was not preserved through relay: %v", request)
	}

	ack := testSignedHandshakeAck(t, sessionID, handshakeID, clientEphemeral, clientNonce, ownerIdentityPriv)
	ack["type"] = "session.handshake.ack"
	ack["session_id"] = sessionID
	ack["handshake_id"] = handshakeID
	agent.write(t, ack)

	deadline := time.Now().Add(3 * time.Second)
	for {
		status, body, err := requestNetworkJSON(client, fiber.MethodGet,
			httpBase+"/gateway/v1/sessions/"+sessionID+"/handshake/"+handshakeID,
			nil, uid, email, nil)
		if err == nil && status == fiber.StatusOK && body["status"] == "agent_acknowledged" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("handshake was not acknowledged: status=%d body=%v err=%v", status, body, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return spec57Handshake{sessionID: sessionID, handshakeID: handshakeID, clientEphemeral: clientEphemeral, clientNonce: clientNonce}
}

type spec57SSEStream struct {
	events chan map[string]any
	done   chan struct{}
	cancel context.CancelFunc
	body   io.ReadCloser
}

func openSpec57SSE(t *testing.T, httpBase, sessionID, uid, email string) *spec57SSEStream {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, fiber.MethodGet, httpBase+"/gateway/v1/sessions/"+sessionID+"/events", nil)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	req.Header.Set("X-Test-UID", uid)
	req.Header.Set("X-Test-Email", email)
	type result struct {
		resp *http.Response
		err  error
	}
	resultCh := make(chan result, 1)
	go func() {
		resp, err := (&http.Client{}).Do(req)
		resultCh <- result{resp: resp, err: err}
	}()

	var resp *http.Response
	select {
	case got := <-resultCh:
		if got.err != nil {
			cancel()
			t.Fatalf("open SSE: %v", got.err)
		}
		resp = got.resp
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("timed out opening SSE stream")
	}
	if resp.StatusCode != fiber.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		cancel()
		t.Fatalf("open SSE: status=%d body=%s", resp.StatusCode, string(raw))
	}

	stream := &spec57SSEStream{
		events: make(chan map[string]any, 64),
		done:   make(chan struct{}),
		cancel: cancel,
		body:   resp.Body,
	}
	go func() {
		defer close(stream.done)
		defer close(stream.events)
		scanner := bufio.NewScanner(resp.Body)
		var data []string
		for scanner.Scan() {
			line := scanner.Text()
			if line == "" {
				if len(data) > 0 {
					var frame map[string]any
					if json.Unmarshal([]byte(strings.Join(data, "\n")), &frame) == nil {
						stream.events <- frame
					}
					data = nil
				}
				continue
			}
			if strings.HasPrefix(line, "data:") {
				data = append(data, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
			}
		}
	}()
	return stream
}

func (s *spec57SSEStream) close() {
	if s == nil {
		return
	}
	s.cancel()
	_ = s.body.Close()
	select {
	case <-s.done:
	case <-time.After(time.Second):
	}
}

func waitSpec57SSEType(t *testing.T, stream *spec57SSEStream, frameType string, timeout time.Duration) map[string]any {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case frame, ok := <-stream.events:
			if !ok {
				t.Fatalf("SSE stream closed before %q", frameType)
			}
			if strings.TrimSpace(asString(frame["type"])) == frameType {
				return frame
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for SSE frame %q", frameType)
		}
	}
}

func assertNoSpec57SSEType(t *testing.T, stream *spec57SSEStream, frameType string, duration time.Duration) {
	t.Helper()
	timer := time.NewTimer(duration)
	defer timer.Stop()
	for {
		select {
		case frame, ok := <-stream.events:
			if !ok {
				t.Fatalf("SSE stream closed while checking for replayed %q", frameType)
			}
			if strings.TrimSpace(asString(frame["type"])) == frameType {
				t.Fatalf("replayed frame reached SSE: %v", frame)
			}
		case <-timer.C:
			return
		}
	}
}

func requestNetworkJSON(
	client *http.Client,
	method, url string,
	payload map[string]any,
	uid, email string,
	extraHeaders map[string]string,
) (int, map[string]any, error) {
	var raw []byte
	var err error
	if payload != nil {
		raw, err = json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
	}
	req, err := http.NewRequest(method, url, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Test-UID", uid)
	req.Header.Set("X-Test-Email", email)
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body, nil
}

func spec57NetworkConfig(node string) *config.Config {
	return &config.Config{
		StateBackend:                 config.StateBackendMemory,
		PublicBaseURL:                "http://localhost:8080",
		FrontendURL:                  "https://example.com",
		RequireEncryptedFrames:       true,
		IdempotencyTTLSeconds:        300,
		RetainedGuardTTLSeconds:      86400,
		TransportTokenSecret:         "spec57-network-transport-secret-" + node,
		TransportTokenTTL:            time.Hour,
		AttachmentHintFreeBytes:      512,
		AttachmentFramesPerSecond:    1,
		AttachmentDailyByteLimit:     1 << 20,
		SessionCancelGrace:           2 * time.Second,
		SSECatchupInterval:           50 * time.Millisecond,
		CancelConfirmCapExtraSeconds: 1,
	}
}

func TestSpec57RedisCrossNodeHTTPWebSocketSSEE2E(t *testing.T) {
	rdb := newTestRedisClient(t)
	storeA := NewRedisStateStore(rdb)
	storeB := NewRedisStateStore(rdb)
	busA := NewRedisMessageBus(rdb)
	busB := NewRedisMessageBus(rdb)
	t.Cleanup(busA.Close)
	t.Cleanup(busB.Close)

	cfgA := spec57NetworkConfig("shared")
	cfgB := spec57NetworkConfig("shared")
	hA := NewHandlerWithOptions(cfgA, HandlerOptions{Store: storeA, Bus: busA, RedisClient: rdb, NodeID: "spec57-node-a"})
	hB := NewHandlerWithOptions(cfgB, HandlerOptions{Store: storeB, Bus: busB, RedisClient: rdb, NodeID: "spec57-node-b"})
	t.Cleanup(hA.Close)
	t.Cleanup(hB.Close)
	httpA, wsA, cleanupA := startGatewayWSHarness(t, hA)
	defer cleanupA()
	httpB, _, cleanupB := startGatewayWSHarness(t, hB)
	defer cleanupB()
	client := &http.Client{Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()

	const (
		deviceID       = "spec57-cross-device"
		ownerUID       = "spec57-cross-owner"
		ownerEmail     = "spec57-cross@example.com"
		sessionID      = "spec57-cross-session"
		handshakeID    = "spec57-cross-handshake"
		conversationID = "conv_spec57_cross_node"
	)
	identityKey, identityPriv := testEd25519Identity("spec57-cross-node")
	mustHTTPJSON(t, client, fiber.MethodPut, httpB+"/gateway/v1/devices/"+deviceID+"/identity-key",
		identityPayload(identityKey), ownerUID, ownerEmail, fiber.StatusNoContent)

	// Allow both handlers' Redis relay subscriptions to reach their confirmed
	// state before the first cross-node handshake is published.
	time.Sleep(100 * time.Millisecond)
	agent := connectSpec57NetworkAgent(t, wsA, deviceID, ownerUID, ownerEmail)
	defer agent.conn.Close()
	hs := establishSpec57NetworkSession(t, client, httpB, agent, deviceID, sessionID, handshakeID,
		conversationID, ownerUID, ownerEmail, identityPriv)

	stream := openSpec57SSE(t, httpB, sessionID, ownerUID, ownerEmail)
	defer stream.close()
	ackEvent := waitSpec57SSEType(t, stream, "session.handshake.ack", 3*time.Second)
	if ackEvent["session_id"] != sessionID {
		t.Fatalf("SSE replay returned the wrong handshake event: %v", ackEvent)
	}

	control := map[string]any{
		"type": "session.control", "session_id": sessionID, "handshake_id": handshakeID,
		"message_id": "spec57-control-1", "direction": "agent_to_client",
		"encrypted": true, "ciphertext": "control-cipher", "nonce": "control-nonce", "tag": "control-tag", "seq": 1,
	}
	agent.write(t, control)
	gotControl := waitSpec57SSEType(t, stream, "session.control", 3*time.Second)
	if gotControl["message_id"] != "spec57-control-1" || gotControl["conversation_id"] != conversationID {
		t.Fatalf("cross-node SSE control frame was not preserved: %v", gotControl)
	}
	// Transport sequence advances, encrypted sequence does not: the hardened
	// gateway must drop the replay before durable append or Redis SSE fanout.
	replayed := map[string]any{}
	for k, v := range control {
		replayed[k] = v
	}
	delete(replayed, "transport_token")
	delete(replayed, "t_seq")
	agent.write(t, replayed)
	assertNoSpec57SSEType(t, stream, "session.control", 200*time.Millisecond)

	post := func(seq int, messageID, idem string, extra map[string]any, expected int) map[string]any {
		t.Helper()
		payload := encryptedMessage(messageID, seq, extra)
		return mustHTTPJSONWithHeaders(t, client, fiber.MethodPost,
			httpB+"/gateway/v1/sessions/"+sessionID+"/messages", payload,
			ownerUID, ownerEmail, expected, map[string]string{"X-Idempotency-Key": idem})
	}
	post(1, "spec57-client-control", "spec57-idem-control", map[string]any{"message_kind": "control"}, fiber.StatusAccepted)
	forwardedControl := mustReadWSJSONByType(t, agent.conn, 3*time.Second, "session.message")
	if forwardedControl["message_kind"] != "control" || forwardedControl["requester_uid"] != ownerUID {
		t.Fatalf("cross-node client frame was not preserved: %v", forwardedControl)
	}
	usage := mustHTTPJSON(t, client, fiber.MethodGet, httpB+"/gateway/v1/usage", nil, ownerUID, ownerEmail, fiber.StatusOK)
	if usage["messagesToday"] != float64(1) || usage["attachment_bytes_today"].(float64) <= 0 {
		t.Fatalf("control frame was not billed by count and observed bytes: %v", usage)
	}
	bytesAfterControl := int64(usage["attachment_bytes_today"].(float64))

	replayResp := post(1, "spec57-client-replay", "spec57-idem-replay", nil, fiber.StatusConflict)
	if replayResp["error"] != "replay_detected" {
		t.Fatalf("hardened replay rejection was not observable at HTTP: %v", replayResp)
	}
	usage = mustHTTPJSON(t, client, fiber.MethodGet, httpB+"/gateway/v1/usage", nil, ownerUID, ownerEmail, fiber.StatusOK)
	if usage["messagesToday"] != float64(1) || int64(usage["attachment_bytes_today"].(float64)) != bytesAfterControl {
		t.Fatalf("rejected replay changed usage: %v", usage)
	}

	waitForFreshSecond()
	largeCipher := strings.Repeat("x", 2048)
	post(2, "spec57-large-prompt", "spec57-idem-large", map[string]any{
		"message_kind": "prompt", "ciphertext": largeCipher,
	}, fiber.StatusAccepted)
	_ = mustReadWSJSONByType(t, agent.conn, 3*time.Second, "session.message")
	rateLimited := post(3, "spec57-large-mislabeled", "spec57-idem-large-2", map[string]any{
		"message_kind": "prompt", "ciphertext": largeCipher,
	}, fiber.StatusTooManyRequests)
	if rateLimited["error"] != "attachment_rate_limited" {
		t.Fatalf("large prompt label lowered the attachment limiter: %v", rateLimited)
	}
	usage = mustHTTPJSON(t, client, fiber.MethodGet, httpB+"/gateway/v1/usage", nil, ownerUID, ownerEmail, fiber.StatusOK)
	if usage["messagesToday"] != float64(2) {
		t.Fatalf("accepted large prompt did not cost exactly one message: %v", usage)
	}

	// Every frame, including a small prompt, consumes the observed-byte budget.
	cfgB.AttachmentDailyByteLimit = int64(usage["attachment_bytes_today"].(float64))
	waitForFreshSecond()
	byteLimited := post(3, "spec57-byte-budget", "spec57-idem-byte-budget", nil, fiber.StatusRequestEntityTooLarge)
	if byteLimited["error"] != "attachment_byte_limit_exceeded" {
		t.Fatalf("small prompt escaped the observed-byte budget: %v", byteLimited)
	}
	cfgB.AttachmentDailyByteLimit = 1 << 20

	cancelled := mustHTTPJSON(t, client, fiber.MethodPost, httpB+"/gateway/v1/sessions/"+sessionID+"/cancel",
		map[string]any{"reason": "new_conversation"}, ownerUID, ownerEmail, fiber.StatusAccepted)
	if cancelled["status"] != "forwarded_to_agent" {
		t.Fatalf("cancel was not confirmed across the Redis relay: %v", cancelled)
	}
	cancelFrame := mustReadWSJSONByType(t, agent.conn, 3*time.Second, "session.cancel")
	if cancelFrame["session_id"] != sessionID || cancelFrame["conversation_id"] != conversationID {
		t.Fatalf("device received the wrong cancel frame: %v", cancelFrame)
	}

	afterCancel := post(3, "spec57-after-cancel", "spec57-idem-after-cancel", nil, fiber.StatusConflict)
	if afterCancel["error"] != "session_cancelled" {
		t.Fatalf("cancelled session accepted another message: %v", afterCancel)
	}
	reinit := mustHTTPJSON(t, client, fiber.MethodPost, httpB+"/gateway/v1/sessions/"+sessionID+"/handshake/client-init", map[string]any{
		"device_id": deviceID, "handshake_id": handshakeID,
		"client_ephemeral_public_key": hs.clientEphemeral, "client_session_nonce": hs.clientNonce,
		"conversation_id": conversationID,
	}, ownerUID, ownerEmail, fiber.StatusConflict)
	if reinit["error"] != "session_cancelled" {
		t.Fatalf("cancelled session was revived by client-init: %v", reinit)
	}

	agent.write(t, map[string]any{
		"type": "session.cancelled", "session_id": sessionID, "handshake_id": handshakeID,
		"conversation_id": conversationID, "reason": "new_conversation",
	})
	terminal := waitSpec57SSEType(t, stream, "session.cancelled", 3*time.Second)
	if terminal["reason"] != "new_conversation" {
		t.Fatalf("terminal SSE event was not preserved: %v", terminal)
	}

	waitUntil(t, 4*time.Second, func() bool {
		_, found, _ := storeB.GetSession(context.Background(), sessionID)
		return !found
	}, "device-confirmed cancellation was not deleted after confirmation+grace")
	select {
	case <-stream.done:
	case <-time.After(2 * time.Second):
		t.Fatal("remote SSE stream was not closed after confirmed cancel cleanup")
	}
	status, _, err := requestNetworkJSON(client, fiber.MethodGet,
		httpA+"/gateway/v1/sessions/"+sessionID+"/handshake/"+handshakeID,
		nil, ownerUID, ownerEmail, nil)
	if err != nil || status != fiber.StatusNotFound {
		t.Fatalf("confirmed cancel record survived cleanup: status=%d err=%v", status, err)
	}
	_ = agent.conn.Close()
	waitUntil(t, 2*time.Second, func() bool {
		device, found, err := storeA.GetDevice(context.Background(), deviceID)
		return err == nil && found && !device.Connected
	}, "agent WebSocket ownership did not settle before Redis cleanup")
}

func TestSpec57UnconfirmedAndOfflineCancelNetworkE2E(t *testing.T) {
	cfg := spec57NetworkConfig("cancel-lifecycle")
	cfg.SessionCancelGrace = 600 * time.Millisecond
	cfg.SSECatchupInterval = 50 * time.Millisecond
	cfg.CancelConfirmCapExtraSeconds = 1
	h := NewHandler(cfg)
	defer h.Close()
	httpBase, wsBase, cleanup := startGatewayWSHarness(t, h)
	defer cleanup()
	client := &http.Client{Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()

	const deviceID = "spec57-cancel-device"
	const uid = "spec57-cancel-owner"
	const email = "spec57-cancel@example.com"
	identity, identityPriv := testEd25519Identity("spec57-cancel-lifecycle")
	mustHTTPJSON(t, client, fiber.MethodPut, httpBase+"/gateway/v1/devices/"+deviceID+"/identity-key",
		identityPayload(identity), uid, email, fiber.StatusNoContent)
	agent := connectSpec57NetworkAgent(t, wsBase, deviceID, uid, email)

	const unconfirmedSession = "spec57-unconfirmed-session"
	const unconfirmedHandshake = "spec57-unconfirmed-handshake"
	establishSpec57NetworkSession(t, client, httpBase, agent, deviceID,
		unconfirmedSession, unconfirmedHandshake, "conv_spec57_unconfirmed",
		uid, email, identityPriv)
	stream := openSpec57SSE(t, httpBase, unconfirmedSession, uid, email)
	defer stream.close()
	_ = waitSpec57SSEType(t, stream, "session.handshake.ack", 2*time.Second)

	cancel := mustHTTPJSON(t, client, fiber.MethodPost,
		httpBase+"/gateway/v1/sessions/"+unconfirmedSession+"/cancel",
		map[string]any{"reason": "blackholed_confirmation"}, uid, email, fiber.StatusAccepted)
	if cancel["status"] != "forwarded_to_agent" {
		t.Fatalf("connected cancel was not forwarded: %v", cancel)
	}
	_ = mustReadWSJSONByType(t, agent.conn, 2*time.Second, "session.cancel")

	// Before the hard cap a reconnecting SSE client is still admitted so a
	// late device confirmation could be replayed. Deliberately withhold it.
	secondStream := openSpec57SSE(t, httpBase, unconfirmedSession, uid, email)
	secondStream.close()
	select {
	case <-stream.done:
	case <-time.After(h.cancelConfirmCap() + 2*time.Second):
		t.Fatal("unconfirmed connected cancel did not evict SSE at the hard cap")
	}
	status, body, err := requestNetworkJSON(client, fiber.MethodGet,
		httpBase+"/gateway/v1/sessions/"+unconfirmedSession+"/events",
		nil, uid, email, nil)
	if err != nil || status != fiber.StatusConflict || body["error"] != "session_cancelled" {
		t.Fatalf("new SSE stream was not refused after hard cap: status=%d body=%v err=%v", status, body, err)
	}
	state, found, err := h.store.GetSession(context.Background(), unconfirmedSession)
	if err != nil || !found || state.Status != sessionStatusCancelled || state.CancelConfirmedAt != 0 {
		t.Fatalf("unconfirmed cancel record must remain terminal after SSE eviction: found=%v state=%+v err=%v", found, state, err)
	}

	// The normal conditional idle sweep is the eventual backstop. Inject the
	// future sweep time rather than sleeping 24 hours.
	h.sweepStaleSessions(time.Now().UTC().Add(sessionMaxIdleAge + time.Hour))
	if _, found, err := h.store.GetSession(context.Background(), unconfirmedSession); err != nil || found {
		t.Fatalf("conditional 24-hour cleanup did not reap unconfirmed cancel: found=%v err=%v", found, err)
	}

	const offlineSession = "spec57-offline-session"
	const offlineHandshake = "spec57-offline-handshake"
	establishSpec57NetworkSession(t, client, httpBase, agent, deviceID,
		offlineSession, offlineHandshake, "conv_spec57_offline",
		uid, email, identityPriv)
	_ = agent.conn.Close()
	waitUntil(t, 2*time.Second, func() bool {
		device, found, err := h.store.GetDevice(context.Background(), deviceID)
		return err == nil && found && !device.Connected
	}, "agent disconnect did not update device presence")
	offlineCancel := mustHTTPJSON(t, client, fiber.MethodPost,
		httpBase+"/gateway/v1/sessions/"+offlineSession+"/cancel",
		map[string]any{"reason": "offline"}, uid, email, fiber.StatusAccepted)
	if offlineCancel["status"] != "noop" || offlineCancel["reason"] != relayCodeAgentNotConnected {
		t.Fatalf("offline cancel did not classify definite non-delivery: %v", offlineCancel)
	}
	waitUntil(t, 2*time.Second, func() bool {
		_, found, _ := h.store.GetSession(context.Background(), offlineSession)
		return !found
	}, "definite offline cancel was not deleted after grace")
}

func TestSpec57GatewayRequesterSessionCeilingNetworkE2E(t *testing.T) {
	tests := []struct {
		name string
		new  func(t *testing.T, cfg *config.Config) (*Handler, StateStore)
	}{
		{name: "memory", new: func(t *testing.T, cfg *config.Config) (*Handler, StateStore) {
			store := NewInMemoryStateStore()
			return NewHandlerWithOptions(cfg, HandlerOptions{Store: store}), store
		}},
		{name: "redis", new: func(t *testing.T, cfg *config.Config) (*Handler, StateStore) {
			rdb := newTestRedisClient(t)
			store := NewRedisStateStore(rdb)
			return NewHandlerWithOptions(cfg, HandlerOptions{Store: store, RedisClient: rdb}), store
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := spec57NetworkConfig("ceiling-" + tc.name)
			cfg.SessionCancelGrace = 500 * time.Millisecond
			cfg.SSECatchupInterval = 50 * time.Millisecond
			h, store := tc.new(t, cfg)
			defer h.Close()
			httpBase, _, cleanup := startGatewayWSHarness(t, h)
			defer cleanup()
			client := &http.Client{Timeout: 5 * time.Second}
			defer client.CloseIdleConnections()
			const deviceID = "spec57-ceiling-device"
			const uid = "spec57-ceiling-owner"
			const email = "spec57-ceiling@example.com"
			identity, _ := testEd25519Identity("spec57-ceiling-" + tc.name)
			mustHTTPJSON(t, client, fiber.MethodPut, httpBase+"/gateway/v1/devices/"+deviceID+"/identity-key",
				identityPayload(identity), uid, email, fiber.StatusNoContent)

			create := func(index int) (int, map[string]any, error) {
				sessionID := fmt.Sprintf("spec57-ceiling-session-%d", index)
				return requestNetworkJSON(client, fiber.MethodPost,
					httpBase+"/gateway/v1/sessions/"+sessionID+"/handshake/client-init",
					map[string]any{
						"device_id": deviceID, "handshake_id": fmt.Sprintf("spec57-ceiling-handshake-%d", index),
						"conversation_id":             fmt.Sprintf("conv_spec57_ceiling_%d", index),
						"client_ephemeral_public_key": testX25519Public(fmt.Sprintf("ceiling-key-%s-%d", tc.name, index)),
						"client_session_nonce":        testNonce(fmt.Sprintf("ceiling-nonce-%s-%d", tc.name, index)),
					}, uid, email, nil)
			}
			for i := 0; i < maxActiveSessionsPerRequesterDevice-1; i++ {
				status, body, err := create(i)
				if err != nil || status != fiber.StatusAccepted {
					t.Fatalf("prefill %d: status=%d body=%v err=%v", i, status, body, err)
				}
			}

			type result struct {
				status int
				body   map[string]any
				err    error
			}
			results := make(chan result, 20)
			var wg sync.WaitGroup
			for i := 0; i < 20; i++ {
				wg.Add(1)
				go func(index int) {
					defer wg.Done()
					status, body, err := create(100 + index)
					results <- result{status: status, body: body, err: err}
				}(i)
			}
			wg.Wait()
			close(results)
			accepted := 0
			limited := 0
			for got := range results {
				switch {
				case got.err != nil:
					t.Fatalf("concurrent client-init failed: %v", got.err)
				case got.status == fiber.StatusAccepted:
					accepted++
				case got.status == fiber.StatusTooManyRequests && got.body["error"] == "too_many_active_sessions":
					limited++
				default:
					t.Fatalf("unexpected ceiling response: status=%d body=%v", got.status, got.body)
				}
			}
			if accepted != 1 || limited != 19 {
				t.Fatalf("concurrent ceiling admitted=%d limited=%d; want 1/19", accepted, limited)
			}
			sessions, err := store.ListSessionsByDevice(context.Background(), deviceID)
			if err != nil || len(sessions) != maxActiveSessionsPerRequesterDevice {
				t.Fatalf("retained session count=%d err=%v", len(sessions), err)
			}

			cancelled := mustHTTPJSON(t, client, fiber.MethodPost,
				httpBase+"/gateway/v1/sessions/spec57-ceiling-session-0/cancel", map[string]any{},
				uid, email, fiber.StatusAccepted)
			if cancelled["reason"] != relayCodeAgentNotConnected {
				t.Fatalf("offline cancel did not report definite non-delivery: %v", cancelled)
			}
			status, body, err := create(1000)
			if err != nil || status != fiber.StatusAccepted {
				t.Fatalf("cancel did not release active requester slot immediately: status=%d body=%v err=%v", status, body, err)
			}
			if _, found, err := store.GetSession(context.Background(), "spec57-ceiling-session-0"); err != nil || !found {
				t.Fatalf("active-slot release removed retained SSE record: found=%v err=%v", found, err)
			}
			waitUntil(t, 3*time.Second, func() bool {
				_, found, _ := store.GetSession(context.Background(), "spec57-ceiling-session-0")
				return !found
			}, "offline cancelled session was not deleted after grace")
			status, body, err = create(1001)
			if err != nil || status != fiber.StatusTooManyRequests || body["error"] != "too_many_active_sessions" {
				t.Fatalf("retained cleanup incorrectly released a second active slot: status=%d body=%v err=%v", status, body, err)
			}
		})
	}
}

func TestSpec57LegacyPlaintextPromptNetworkCompatibility(t *testing.T) {
	cfg := spec57NetworkConfig("legacy")
	cfg.RequireEncryptedFrames = false
	cfg.AttachmentFramesPerSecond = 0
	h := NewHandler(cfg)
	defer h.Close()
	httpBase, wsBase, cleanup := startGatewayWSHarness(t, h)
	defer cleanup()
	client := &http.Client{Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()

	const deviceID = "spec57-legacy-device"
	const uid = "spec57-legacy-owner"
	const email = "spec57-legacy@example.com"
	identity, identityPriv := testEd25519Identity("spec57-legacy")
	mustHTTPJSON(t, client, fiber.MethodPut, httpBase+"/gateway/v1/devices/"+deviceID+"/identity-key",
		identityPayload(identity), uid, email, fiber.StatusNoContent)
	agent := connectSpec57NetworkAgent(t, wsBase, deviceID, uid, email)
	defer agent.conn.Close()
	establishSpec57NetworkSession(t, client, httpBase, agent, deviceID,
		"spec57-legacy-session", "spec57-legacy-handshake", "conv_spec57_legacy",
		uid, email, identityPriv)

	resp := mustHTTPJSONWithHeaders(t, client, fiber.MethodPost,
		httpBase+"/gateway/v1/sessions/spec57-legacy-session/messages",
		map[string]any{"prompt": "legacy plaintext prompt"}, uid, email, fiber.StatusAccepted,
		map[string]string{"X-Idempotency-Key": "spec57-legacy-idem"})
	if strings.TrimSpace(asString(resp["message_id"])) == "" {
		t.Fatalf("legacy prompt did not receive a gateway message id: %v", resp)
	}
	forwarded := mustReadWSJSONByType(t, agent.conn, 3*time.Second, "session.message")
	if forwarded["prompt"] != "legacy plaintext prompt" || strings.TrimSpace(asString(forwarded["message_id"])) == "" {
		t.Fatalf("legacy prompt was not relayed intact: %v", forwarded)
	}
	if _, present := forwarded["message_kind"]; present {
		t.Fatalf("gateway rewrote the legacy no-kind wire shape: %v", forwarded)
	}
}
