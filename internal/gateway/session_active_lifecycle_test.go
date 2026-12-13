package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"oss-commands-gateway/internal/config"
)

func TestScopedClientInstanceSupersessionIsAtomic(t *testing.T) {
	runForEachStore(t, "ClientInstanceSupersession", func(t *testing.T, store StateStore) {
		admission, ok := store.(SessionSupersessionStore)
		if !ok {
			t.Fatal("store does not implement supersession admission")
		}
		ctx := context.Background()
		const deviceID, requesterID, instanceID = "supersession-device", "supersession-requester", "desktop_1234"
		makeCandidate := func(id string, at int64) *sessionState {
			return &sessionState{SessionID: id, DeviceID: deviceID, OwnerUID: "owner", RequesterUID: requesterID,
				ClientInstanceID: instanceID, Status: "pending_agent_ack", Version: 1, CreatedAt: at, UpdatedAt: at}
		}
		for i := 0; i < maxActiveSessionsPerRequesterDevice-1; i++ {
			created, _, err := admission.CreateSessionWithRequesterLimitAndSupersession(ctx, &sessionState{
				SessionID: fmt.Sprintf("supersession-pressure-%02d", i), DeviceID: deviceID, OwnerUID: "owner", RequesterUID: requesterID,
				ClientInstanceID: fmt.Sprintf("other-instance-%02d", i), Status: "pending_agent_ack", Version: 1,
				CreatedAt: int64(i + 1), UpdatedAt: int64(i + 1),
			}, maxActiveSessionsPerRequesterDevice, maxRetainedSessionsPerRequesterDevice)
			if err != nil || !created {
				t.Fatalf("seed pressure %d: created=%v err=%v", i, created, err)
			}
		}

		start := make(chan struct{})
		type result struct {
			id         string
			created    bool
			superseded []string
			err        error
		}
		results := make(chan result, 2)
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			id := fmt.Sprintf("supersession-session-%d", i)
			wg.Add(1)
			go func(index int) {
				defer wg.Done()
				<-start
				created, superseded, err := admission.CreateSessionWithRequesterLimitAndSupersession(
					ctx, makeCandidate(id, int64(index+1)), maxActiveSessionsPerRequesterDevice, maxRetainedSessionsPerRequesterDevice,
				)
				results <- result{id: id, created: created, superseded: superseded, err: err}
			}(i)
		}
		close(start)
		wg.Wait()
		close(results)
		supersededReturns := 0
		for got := range results {
			if got.err != nil || !got.created {
				t.Fatalf("concurrent admission %s: created=%v err=%v", got.id, got.created, got.err)
			}
			supersededReturns += len(got.superseded)
		}
		if supersededReturns != 1 {
			t.Fatalf("supersession return count=%d, want 1", supersededReturns)
		}
		sessions, err := store.ListSessionsByDevice(ctx, deviceID)
		if err != nil || len(sessions) != maxActiveSessionsPerRequesterDevice+1 {
			t.Fatalf("list sessions: len=%d err=%v", len(sessions), err)
		}
		live, terminal := 0, 0
		for _, sess := range sessions {
			if sessionConsumesRequesterSlot(sess) {
				live++
			} else if sess.Status == sessionStatusCancelled && sess.SupersededBySessionID != "" {
				terminal++
				if sess.ClientInstanceID != instanceID {
					t.Fatalf("pressure retired a differently identified client: %+v", sess)
				}
			}
			if strings.HasPrefix(sess.SessionID, "supersession-pressure-") && !sessionConsumesRequesterSlot(sess) {
				t.Fatalf("seeded different instance was retired: %+v", sess)
			}
		}
		if live != maxActiveSessionsPerRequesterDevice || terminal != 1 {
			t.Fatalf("post-race live=%d terminal-superseded=%d, want %d/1", live, terminal, maxActiveSessionsPerRequesterDevice)
		}
	})
}

func TestRedisSupersessionAdmissionLostReplyRecoversExactCommit(t *testing.T) {
	store := redisFactory(t).(*RedisStateStore)
	ctx := context.Background()
	const deviceID, requesterID, instanceID = "admission-reply-loss-device", "admission-reply-loss-requester", "desktop_reply_loss"
	seed := &sessionState{
		SessionID: "admission-reply-loss-old", DeviceID: deviceID, RequesterUID: requesterID,
		ClientInstanceID: instanceID, Status: "pending_agent_ack", Version: 1, CreatedAt: 1, UpdatedAt: 1,
	}
	if created, _, err := store.CreateSessionWithRequesterLimitAndSupersession(ctx, seed, 1, maxRetainedSessionsPerRequesterDevice); err != nil || !created {
		t.Fatalf("seed: created=%v err=%v", created, err)
	}

	hook := &injectedRedisReplyLoss{script: luaCreateSessionWithRequesterLimit}
	store.agentFenceRDB.AddHook(hook)
	created, superseded, err := store.CreateSessionWithRequesterLimitAndSupersession(ctx, &sessionState{
		SessionID: "admission-reply-loss-new", DeviceID: deviceID, RequesterUID: requesterID,
		ClientInstanceID: instanceID, Status: "pending_agent_ack", Version: 1, CreatedAt: 2, UpdatedAt: 2,
	}, 1, maxRetainedSessionsPerRequesterDevice)
	if err != nil || !created {
		t.Fatalf("lost-reply admission: created=%v superseded=%v err=%v", created, superseded, err)
	}
	if !hook.fired() {
		t.Fatal("lost-reply hook did not intercept admission script")
	}
	if len(superseded) != 1 || superseded[0] != seed.SessionID {
		t.Fatalf("lost-reply superseded=%v, want [%s]", superseded, seed.SessionID)
	}
	stored, found, getErr := store.GetSession(ctx, "admission-reply-loss-new")
	if getErr != nil || !found || stored.AdmissionAttemptID == "" || len(stored.SupersededSessionIDs) != 1 {
		t.Fatalf("committed candidate missing exact recovery state: found=%v state=%+v err=%v", found, stored, getErr)
	}
}

func TestScopedClientInstanceCoexistsBelowActiveCap(t *testing.T) {
	runForEachStore(t, "ClientInstanceCoexistsBelowCap", func(t *testing.T, store StateStore) {
		admission := store.(SessionSupersessionStore)
		ctx := context.Background()
		for i := 0; i < 2; i++ {
			created, superseded, err := admission.CreateSessionWithRequesterLimitAndSupersession(ctx, &sessionState{
				SessionID: fmt.Sprintf("coexisting-tab-%d", i), DeviceID: "coexisting-tabs-device", RequesterUID: "coexisting-tabs-requester",
				ClientInstanceID: "shared-web-installation", Status: "pending_agent_ack", Version: 1,
				CreatedAt: int64(i + 1), UpdatedAt: int64(i + 1),
			}, maxActiveSessionsPerRequesterDevice, maxRetainedSessionsPerRequesterDevice)
			if err != nil || !created || len(superseded) != 0 {
				t.Fatalf("tab %d: created=%v superseded=%v err=%v", i, created, superseded, err)
			}
		}
		for _, sess := range mustListSessionsByDevice(t, store, "coexisting-tabs-device") {
			if !sessionConsumesRequesterSlot(sess) || sess.SupersededBySessionID != "" {
				t.Fatalf("below-cap session was superseded: %+v", sess)
			}
		}
	})
}

func TestClientInitSafelyAdoptsLegacyClientInstanceIDOnce(t *testing.T) {
	store := NewInMemoryStateStore()
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	ctx := context.Background()
	const deviceID, sessionID, requesterID = "instance-adoption-device", "instance-adoption-session", "instance-adoption-owner"
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: requesterID, OwnerEmail: "owner@example.com"}); err != nil {
		t.Fatal(err)
	}
	clientPublic := testX25519Public("instance-adoption-client")
	clientNonce := testNonce("instance-adoption-client")
	if created, err := store.CreateSession(ctx, &sessionState{
		SessionID: sessionID, DeviceID: deviceID, OwnerUID: requesterID,
		HandshakeID: "instance-adoption-handshake", ConversationID: "conv_instance-adoption",
		ClientEphemeralPublicKey: clientPublic, ClientSessionNonce: clientNonce,
		Status: "pending_agent_connection", Version: 1, CreatedAt: time.Now().Unix(), UpdatedAt: time.Now().Unix(),
	}); err != nil || !created {
		t.Fatalf("seed legacy session: created=%v err=%v", created, err)
	}
	app := newGatewayTestApp(h)
	payload := map[string]any{
		"device_id": deviceID, "handshake_id": "instance-adoption-handshake", "conversation_id": "conv_instance-adoption",
		"client_ephemeral_public_key": clientPublic, "client_session_nonce": clientNonce,
		"client_instance_id": "desktop_adopted_once",
	}
	mustDoJSON(t, app, "POST", "/gateway/v1/sessions/"+sessionID+"/handshake/client-init", payload, requesterID, "owner@example.com", 202)
	adopted, found, err := store.GetSession(ctx, sessionID)
	if err != nil || !found || adopted.ClientInstanceID != "desktop_adopted_once" || adopted.RequesterUID != requesterID {
		t.Fatalf("legacy instance id not adopted: state=%+v found=%v err=%v", adopted, found, err)
	}

	for name, replacement := range map[string]any{"different": "desktop_other", "omitted": nil} {
		t.Run(name, func(t *testing.T) {
			conflicting := make(map[string]any, len(payload))
			for key, value := range payload {
				conflicting[key] = value
			}
			if replacement == nil {
				delete(conflicting, "client_instance_id")
			} else {
				conflicting["client_instance_id"] = replacement
			}
			resp := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/"+sessionID+"/handshake/client-init", conflicting, requesterID, "owner@example.com", 409)
			if resp["error"] != "handshake_id already exists with different payload" {
				t.Fatalf("unexpected conflict: %v", resp)
			}
		})
	}

	t.Run("active cap blocks adoption atomically", func(t *testing.T) {
		cappedStore := NewInMemoryStateStore()
		cappedHandler := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: cappedStore})
		t.Cleanup(cappedHandler.Close)
		const cappedDevice = "instance-adoption-capped-device"
		if err := cappedStore.SaveDevice(ctx, deviceRecord{DeviceID: cappedDevice, OwnerUID: requesterID, OwnerEmail: "owner@example.com"}); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < maxActiveSessionsPerRequesterDevice; i++ {
			if created, err := cappedStore.CreateSessionWithRequesterLimit(ctx, &sessionState{
				SessionID: fmt.Sprintf("instance-adoption-capped-live-%02d", i), DeviceID: cappedDevice, OwnerUID: requesterID, RequesterUID: requesterID,
				Status: "pending_agent_ack", Version: 1,
			}, maxActiveSessionsPerRequesterDevice); err != nil || !created {
				t.Fatalf("seed cap %d: created=%v err=%v", i, created, err)
			}
		}
		legacyID := "instance-adoption-capped-legacy"
		if created, err := cappedStore.CreateSession(ctx, &sessionState{
			SessionID: legacyID, DeviceID: cappedDevice, OwnerUID: requesterID,
			HandshakeID: "instance-adoption-capped-handshake", ConversationID: "conv_instance-adoption-capped",
			ClientEphemeralPublicKey: clientPublic, ClientSessionNonce: clientNonce,
			Status: "pending_agent_connection", Version: 1,
		}); err != nil || !created {
			t.Fatalf("seed capped legacy: created=%v err=%v", created, err)
		}
		resp := mustDoJSON(t, newGatewayTestApp(cappedHandler), "POST", "/gateway/v1/sessions/"+legacyID+"/handshake/client-init", map[string]any{
			"device_id": cappedDevice, "handshake_id": "instance-adoption-capped-handshake", "conversation_id": "conv_instance-adoption-capped",
			"client_ephemeral_public_key": clientPublic, "client_session_nonce": clientNonce, "client_instance_id": "desktop_capped_adoption",
		}, requesterID, "owner@example.com", 429)
		if resp["error"] != "too_many_active_sessions" {
			t.Fatalf("unexpected cap response: %v", resp)
		}
		unchanged, found, err := cappedStore.GetSession(ctx, legacyID)
		if err != nil || !found || unchanged.ClientInstanceID != "" || unchanged.RequesterUID != "" {
			t.Fatalf("failed adoption partially changed identity: state=%+v found=%v err=%v", unchanged, found, err)
		}
	})
}

func TestClientInstanceAdmissionMigratesOnlyOldestLegacyAtCap(t *testing.T) {
	runForEachStore(t, "LegacyClientInstanceMigration", func(t *testing.T, store StateStore) {
		admission := store.(SessionSupersessionStore)
		ctx := context.Background()
		const deviceID, requesterID = "legacy-migration-device", "legacy-migration-requester"
		for i := 0; i < maxActiveSessionsPerRequesterDevice; i++ {
			id := fmt.Sprintf("legacy-migration-%02d", i)
			created, _, err := admission.CreateSessionWithRequesterLimitAndSupersession(ctx, &sessionState{
				SessionID: id, DeviceID: deviceID, OwnerUID: "owner", RequesterUID: requesterID,
				Status: "pending_agent_ack", Version: 1, CreatedAt: int64(i + 1), UpdatedAt: int64(i + 1),
			}, maxActiveSessionsPerRequesterDevice, maxRetainedSessionsPerRequesterDevice)
			if err != nil || !created {
				t.Fatalf("seed %d: created=%v err=%v", i, created, err)
			}
		}
		created, superseded, err := admission.CreateSessionWithRequesterLimitAndSupersession(ctx, &sessionState{
			SessionID: "legacy-migration-new", DeviceID: deviceID, OwnerUID: "owner", RequesterUID: requesterID,
			ClientInstanceID: "desktop_migrated", Status: "pending_agent_ack", Version: 1, CreatedAt: 100, UpdatedAt: 100,
		}, maxActiveSessionsPerRequesterDevice, maxRetainedSessionsPerRequesterDevice)
		if err != nil || !created || len(superseded) != 1 || superseded[0] != "legacy-migration-00" {
			t.Fatalf("migration admission: created=%v superseded=%v err=%v", created, superseded, err)
		}
		oldest, found, err := store.GetSession(ctx, "legacy-migration-00")
		if err != nil || !found || oldest.Status != sessionStatusCancelled || oldest.SupersededBySessionID != "legacy-migration-new" {
			t.Fatalf("oldest legacy not terminal: state=%+v found=%v err=%v", oldest, found, err)
		}
		live := 0
		for _, sess := range mustListSessionsByDevice(t, store, deviceID) {
			if sessionConsumesRequesterSlot(sess) {
				live++
			}
		}
		if live != maxActiveSessionsPerRequesterDevice {
			t.Fatalf("live count after migration=%d", live)
		}
	})
}

func TestClientInstancePressurePrefersExactMatchOverOlderLegacy(t *testing.T) {
	runForEachStore(t, "ClientInstanceExactPrecedence", func(t *testing.T, store StateStore) {
		admission := store.(SessionSupersessionStore)
		ctx := context.Background()
		const deviceID, requesterID, instanceID = "exact-precedence-device", "exact-precedence-requester", "desktop_exact"
		for i := 0; i < maxActiveSessionsPerRequesterDevice-2; i++ {
			created, _, err := admission.CreateSessionWithRequesterLimitAndSupersession(ctx, &sessionState{
				SessionID: fmt.Sprintf("exact-precedence-other-%02d", i), DeviceID: deviceID, RequesterUID: requesterID,
				ClientInstanceID: fmt.Sprintf("other-%02d", i), Status: "pending_agent_ack", Version: 1, CreatedAt: int64(i + 10), UpdatedAt: int64(i + 10),
			}, maxActiveSessionsPerRequesterDevice, maxRetainedSessionsPerRequesterDevice)
			if err != nil || !created {
				t.Fatalf("seed other %d: created=%v err=%v", i, created, err)
			}
		}
		for _, seed := range []*sessionState{
			{SessionID: "exact-precedence-legacy", DeviceID: deviceID, RequesterUID: requesterID, Status: "pending_agent_ack", Version: 1, CreatedAt: 1, UpdatedAt: 1},
			{SessionID: "exact-precedence-match", DeviceID: deviceID, RequesterUID: requesterID, ClientInstanceID: instanceID, Status: "pending_agent_ack", Version: 1, CreatedAt: 100, UpdatedAt: 100},
		} {
			created, _, err := admission.CreateSessionWithRequesterLimitAndSupersession(ctx, seed, maxActiveSessionsPerRequesterDevice, maxRetainedSessionsPerRequesterDevice)
			if err != nil || !created {
				t.Fatalf("seed %s: created=%v err=%v", seed.SessionID, created, err)
			}
		}
		created, superseded, err := admission.CreateSessionWithRequesterLimitAndSupersession(ctx, &sessionState{
			SessionID: "exact-precedence-new", DeviceID: deviceID, RequesterUID: requesterID, ClientInstanceID: instanceID,
			Status: "pending_agent_ack", Version: 1, CreatedAt: 101, UpdatedAt: 101,
		}, maxActiveSessionsPerRequesterDevice, maxRetainedSessionsPerRequesterDevice)
		if err != nil || !created || len(superseded) != 1 || superseded[0] != "exact-precedence-match" {
			t.Fatalf("exact precedence: created=%v superseded=%v err=%v", created, superseded, err)
		}
		legacy, _, _ := store.GetSession(ctx, "exact-precedence-legacy")
		if !sessionConsumesRequesterSlot(legacy) {
			t.Fatalf("older legacy was retired before exact match: %+v", legacy)
		}
	})
}

func TestClientInitAtCapSupersedesOnlyScopedClientInstance(t *testing.T) {
	store := NewInMemoryStateStore()
	ctx := context.Background()
	const (
		deviceID     = "http-instance-pressure-device"
		requesterID  = "http-instance-pressure-owner"
		instanceID   = "desktop_http_pressure"
		oldExactID   = "http-instance-pressure-exact"
		newSessionID = "http-instance-pressure-new"
	)
	if err := store.SaveDevice(ctx, deviceRecord{
		DeviceID: deviceID, OwnerUID: requesterID, OwnerEmail: "owner@example.com",
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Unix()
	for i := 0; i < maxActiveSessionsPerRequesterDevice-1; i++ {
		created, err := store.CreateSessionWithRequesterLimit(ctx, &sessionState{
			SessionID: fmt.Sprintf("http-instance-pressure-other-%02d", i), DeviceID: deviceID,
			OwnerUID: requesterID, RequesterUID: requesterID,
			ClientInstanceID: fmt.Sprintf("different-http-instance-%02d", i),
			Status:           "pending_agent_ack", Version: 1, CreatedAt: now + int64(i), UpdatedAt: now + int64(i),
		}, maxActiveSessionsPerRequesterDevice)
		if err != nil || !created {
			t.Fatalf("seed differently identified session %d: created=%v err=%v", i, created, err)
		}
	}
	oldPublic := testX25519Public("http-instance-pressure-old")
	oldNonce := testNonce("http-instance-pressure-old")
	if created, err := store.CreateSessionWithRequesterLimit(ctx, &sessionState{
		SessionID: oldExactID, DeviceID: deviceID, OwnerUID: requesterID, RequesterUID: requesterID,
		HandshakeID: "http-instance-pressure-old-handshake", ConversationID: "conv_http-instance-pressure-old",
		ClientInstanceID: instanceID, ClientEphemeralPublicKey: oldPublic, ClientSessionNonce: oldNonce,
		Status: "pending_agent_ack", Version: 1, CreatedAt: now + 100, UpdatedAt: now + 100,
	}, maxActiveSessionsPerRequesterDevice); err != nil || !created {
		t.Fatalf("seed exact instance: created=%v err=%v", created, err)
	}

	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	newPayload := map[string]any{
		"device_id": deviceID, "handshake_id": "http-instance-pressure-new-handshake",
		"conversation_id":             "conv_http-instance-pressure-new",
		"client_ephemeral_public_key": testX25519Public("http-instance-pressure-new"),
		"client_session_nonce":        testNonce("http-instance-pressure-new"),
		"client_instance_id":          instanceID,
	}
	response := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/"+newSessionID+"/handshake/client-init",
		newPayload, requesterID, "owner@example.com", 202)
	if response["session_id"] != newSessionID {
		t.Fatalf("client-init did not admit expected session: %v", response)
	}

	retired, found, err := store.GetSession(ctx, oldExactID)
	if err != nil || !found || retired.Status != sessionStatusCancelled || retired.SupersededBySessionID != newSessionID {
		t.Fatalf("exact scoped instance was not terminalized: state=%+v found=%v err=%v", retired, found, err)
	}
	for i := 0; i < maxActiveSessionsPerRequesterDevice-1; i++ {
		id := fmt.Sprintf("http-instance-pressure-other-%02d", i)
		sess, found, err := store.GetSession(ctx, id)
		if err != nil || !found || !sessionConsumesRequesterSlot(sess) {
			t.Fatalf("differently identified session %s was displaced: state=%+v found=%v err=%v", id, sess, found, err)
		}
	}
	oldPayload := map[string]any{
		"device_id": deviceID, "handshake_id": "http-instance-pressure-old-handshake",
		"conversation_id":             "conv_http-instance-pressure-old",
		"client_ephemeral_public_key": oldPublic, "client_session_nonce": oldNonce,
		"client_instance_id": instanceID,
	}
	conflict := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/"+oldExactID+"/handshake/client-init",
		oldPayload, requesterID, "owner@example.com", 409)
	if conflict["error"] != "session_cancelled" {
		t.Fatalf("superseded HTTP session was not terminal: %v", conflict)
	}
}

func TestRequesterRetainedFairnessAndUnknownStatusFailClosed(t *testing.T) {
	runForEachStore(t, "RetainedFairness", func(t *testing.T, store StateStore) {
		admission := store.(SessionSupersessionStore)
		ctx := context.Background()
		const deviceID = "retained-fairness-device"
		for i := 0; i < maxRetainedSessionsPerRequesterDevice; i++ {
			created, _, err := admission.CreateSessionWithRequesterLimitAndSupersession(ctx, &sessionState{
				SessionID: fmt.Sprintf("retained-fairness-a-%03d", i), DeviceID: deviceID, RequesterUID: "requester-a",
				Status: sessionStatusCancelled, Version: 1, UpdatedAt: int64(i + 1), CancelledAt: int64(i + 1),
			}, maxActiveSessionsPerRequesterDevice, maxRetainedSessionsPerRequesterDevice)
			if err != nil || !created {
				t.Fatalf("retained seed %d: created=%v err=%v", i, created, err)
			}
		}
		created, _, err := admission.CreateSessionWithRequesterLimitAndSupersession(ctx, &sessionState{
			SessionID: "retained-fairness-a-over", DeviceID: deviceID, RequesterUID: "requester-a",
			Status: "pending_agent_ack", Version: 1,
		}, maxActiveSessionsPerRequesterDevice, maxRetainedSessionsPerRequesterDevice)
		if created || !errors.Is(err, ErrRequesterRetainedSessionLimitExceeded) {
			t.Fatalf("requester retained cap: created=%v err=%v", created, err)
		}
		created, _, err = admission.CreateSessionWithRequesterLimitAndSupersession(ctx, &sessionState{
			SessionID: "retained-fairness-b", DeviceID: deviceID, RequesterUID: "requester-b",
			Status: "future_live_status", Version: 1,
		}, 1, maxRetainedSessionsPerRequesterDevice)
		if err != nil || !created {
			t.Fatalf("other requester admission: created=%v err=%v", created, err)
		}
		created, _, err = admission.CreateSessionWithRequesterLimitAndSupersession(ctx, &sessionState{
			SessionID: "retained-fairness-b-over", DeviceID: deviceID, RequesterUID: "requester-b",
			Status: "pending_agent_ack", Version: 1,
		}, 1, maxRetainedSessionsPerRequesterDevice)
		if created || !errors.Is(err, ErrSessionLimitExceeded) {
			t.Fatalf("unknown status failed open: created=%v err=%v", created, err)
		}
	})
}

func TestNonActiveToActiveTransitionsEnforceCap(t *testing.T) {
	runForEachStore(t, "TransitionCap", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		for _, mode := range []string{"update", "save", "lifecycle"} {
			t.Run(mode, func(t *testing.T) {
				deviceID := "transition-cap-device-" + mode
				requesterID := "transition-cap-requester-" + mode
				if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
					t.Fatal(err)
				}
				for i := 0; i < maxActiveSessionsPerRequesterDevice; i++ {
					created, err := store.CreateSessionWithRequesterLimit(ctx, &sessionState{
						SessionID: fmt.Sprintf("transition-%s-live-%02d", mode, i), DeviceID: deviceID, RequesterUID: requesterID,
						Status: "pending_agent_ack", Version: 1,
					}, maxActiveSessionsPerRequesterDevice)
					if err != nil || !created {
						t.Fatalf("seed live %d: created=%v err=%v", i, created, err)
					}
				}
				terminalID := "transition-" + mode + "-terminal"
				if created, err := store.CreateSessionWithRequesterLimit(ctx, &sessionState{
					SessionID: terminalID, DeviceID: deviceID, OwnerUID: "owner", RequesterUID: requesterID,
					Status: "agent_error", Version: 1,
				}, maxActiveSessionsPerRequesterDevice); err != nil || !created {
					t.Fatalf("seed terminal: created=%v err=%v", created, err)
				}
				var err error
				switch mode {
				case "update":
					_, err = store.UpdateSession(ctx, terminalID, func(sess *sessionState) error { sess.Status = "pending_agent_ack"; return nil })
				case "save":
					var state *sessionState
					state, _, err = store.GetSession(ctx, terminalID)
					if err == nil {
						state.Status = "pending_agent_ack"
						err = store.SaveSession(ctx, state)
					}
				case "lifecycle":
					_, _, err = store.UpdateSessionAndAppendLifecycleEvent(ctx, terminalID, deviceID, "owner", "", []byte(`{"type":"session.handshake.ack"}`), maxEventBacklog,
						func(sess *sessionState) error { sess.Status = "pending_agent_ack"; return nil })
				}
				if !errors.Is(err, ErrSessionLimitExceeded) {
					t.Fatalf("%s transition err=%v, want active cap", mode, err)
				}
				state, _, _ := store.GetSession(ctx, terminalID)
				if state == nil || state.Status != "agent_error" {
					t.Fatalf("failed transition mutated record: %+v", state)
				}
			})
		}
	})
}

func TestHandshakeCapacityFailuresAreDefinitiveAndSessionScoped(t *testing.T) {
	for _, err := range []error{
		ErrSessionLimitExceeded,
		ErrRequesterRetainedSessionLimitExceeded,
		ErrDeviceRetainedSessionLimitExceeded,
		ErrStateCapacityExceeded,
	} {
		if !handshakeCommitDefinitiveSessionFailure(err) {
			t.Fatalf("capacity error would fence the shared device socket: %v", err)
		}
		if handshakeCommitSocketFatal(err) {
			t.Fatalf("capacity error classified socket-fatal: %v", err)
		}
	}
}

func TestDeviceCancelAtomicallyReleasesRequesterSlot(t *testing.T) {
	runForEachStore(t, "DeviceCancelReleasesSlot", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const deviceID, requesterID, sessionID = "device-cancel-slot-device", "device-cancel-slot-requester", "device-cancel-slot-old"
		if created, err := store.CreateSessionWithRequesterLimit(ctx, &sessionState{
			SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner", RequesterUID: requesterID,
			Status: "agent_acknowledged", Version: 1, CreatedAt: 10, UpdatedAt: 10,
		}, 1); err != nil || !created {
			t.Fatalf("seed active: created=%v err=%v", created, err)
		}
		payload := []byte(`{"type":"session.cancelled","session_id":"device-cancel-slot-old","reason":"idle_timeout"}`)
		event, terminal, err := store.AppendSessionCancelEvent(ctx, sessionID, deviceID, payload, maxEventBacklog, 20)
		if err != nil || event.ID == "" || terminal == nil {
			t.Fatalf("device cancel: event=%+v state=%+v err=%v", event, terminal, err)
		}
		if terminal.Status != sessionStatusCancelled || terminal.CancelledAt != 20 || terminal.CancelConfirmedAt != 20 || terminal.CancelEventID != event.ID {
			t.Fatalf("device cancel not atomic: %+v", terminal)
		}
		if redisStore, ok := store.(*RedisStateStore); ok {
			member, memberErr := redisStore.rdb.SIsMember(ctx, requesterSessionIndexKey(deviceID, requesterID), sessionID).Result()
			if memberErr != nil || !member {
				t.Fatalf("device cancel dropped retained requester membership: member=%v err=%v", member, memberErr)
			}
		}
		if created, err := store.CreateSessionWithRequesterLimit(ctx, &sessionState{
			SessionID: "device-cancel-slot-new", DeviceID: deviceID, OwnerUID: "owner", RequesterUID: requesterID,
			Status: "pending_agent_ack", Version: 1, CreatedAt: 21, UpdatedAt: 21,
		}, 1); err != nil || !created {
			t.Fatalf("released slot not reusable: created=%v err=%v", created, err)
		}
		retry, retriedState, err := store.AppendSessionCancelEvent(ctx, sessionID, deviceID, []byte(`{"changed":true}`), maxEventBacklog, 30)
		if err != nil || retry.ID != event.ID || retry.Data != nil || retriedState == nil || retriedState.Version != terminal.Version {
			t.Fatalf("cancel retry was not idempotent: event=%+v state=%+v err=%v", retry, retriedState, err)
		}
	})
}

func TestSupersessionAndDeviceCancelPreserveLifecycleTimestampOrder(t *testing.T) {
	runForEachStore(t, "LifecycleTimestampOrder", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		admission := store.(SessionSupersessionStore)
		const instanceID = "timestamp-order-instance"
		if created, _, err := admission.CreateSessionWithRequesterLimitAndSupersession(ctx, &sessionState{
			SessionID: "timestamp-order-old", DeviceID: "timestamp-order-device", RequesterUID: "timestamp-order-requester",
			ClientInstanceID: instanceID, Status: "future_live_status", Version: 1,
			CreatedAt: 10, UpdatedAt: 100, CancelledAt: 300, CancelConfirmedAt: 400,
		}, 1, maxRetainedSessionsPerRequesterDevice); err != nil || !created {
			t.Fatalf("seed supersession timestamp fixture: created=%v err=%v", created, err)
		}
		created, superseded, err := admission.CreateSessionWithRequesterLimitAndSupersession(ctx, &sessionState{
			SessionID: "timestamp-order-new", DeviceID: "timestamp-order-device", RequesterUID: "timestamp-order-requester",
			ClientInstanceID: instanceID, Status: "pending_agent_ack", Version: 1, CreatedAt: 200, UpdatedAt: 200,
		}, 1, maxRetainedSessionsPerRequesterDevice)
		if err != nil || !created || len(superseded) != 1 || superseded[0] != "timestamp-order-old" {
			t.Fatalf("supersession timestamp admission: created=%v superseded=%v err=%v", created, superseded, err)
		}
		retired, found, err := store.GetSession(ctx, "timestamp-order-old")
		if err != nil || !found || retired.Status != sessionStatusCancelled ||
			retired.CancelledAt < 300 || retired.CancelConfirmedAt < 400 || retired.UpdatedAt < retired.CancelConfirmedAt {
			t.Fatalf("supersession regressed lifecycle timestamps: state=%+v found=%v err=%v", retired, found, err)
		}
		if redisStore, ok := store.(*RedisStateStore); ok {
			member, memberErr := redisStore.rdb.SIsMember(ctx, requesterSessionIndexKey("timestamp-order-device", "timestamp-order-requester"), "timestamp-order-old").Result()
			if memberErr != nil || !member {
				t.Fatalf("supersession dropped retained requester membership: member=%v err=%v", member, memberErr)
			}
		}

		if created, err := store.CreateSessionWithRequesterLimit(ctx, &sessionState{
			SessionID: "timestamp-order-cancel", DeviceID: "timestamp-order-cancel-device", RequesterUID: "timestamp-order-cancel-requester",
			Status: "agent_acknowledged", Version: 1, CreatedAt: 10, UpdatedAt: 500,
			CancelledAt: 600, CancelConfirmedAt: 700,
		}, 1); err != nil || !created {
			t.Fatalf("seed cancel timestamp fixture: created=%v err=%v", created, err)
		}
		_, cancelled, err := store.AppendSessionCancelEvent(ctx, "timestamp-order-cancel", "timestamp-order-cancel-device",
			[]byte(`{"type":"session.cancelled","reason":"idle_timeout"}`), maxEventBacklog, 100)
		if err != nil || cancelled == nil || cancelled.Status != sessionStatusCancelled ||
			cancelled.CancelledAt < 600 || cancelled.CancelConfirmedAt < 700 || cancelled.UpdatedAt < cancelled.CancelConfirmedAt {
			t.Fatalf("device cancel regressed lifecycle timestamps: state=%+v err=%v", cancelled, err)
		}
	})
}

type capacityRejectedDeviceCancelStore struct{ StateStore }

func (s *capacityRejectedDeviceCancelStore) AppendSessionCancelEvent(context.Context, string, string, []byte, int, int64) (sessionEvent, *sessionState, error) {
	return sessionEvent{}, nil, ErrEventCapacityExceeded
}

func TestDeviceCancelDefinitiveAppendFailureStillReleasesSlot(t *testing.T) {
	shortenCancelRetries(t)
	base := NewInMemoryStateStore()
	store := &capacityRejectedDeviceCancelStore{StateStore: base}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	app := newGatewayTestApp(h)
	establishAcknowledgedSession(t, h, app, "device-cancel-capacity-old", "device-cancel-capacity-handshake", "owner1", "owner@example.com")
	ctx := context.Background()
	before := len(h.replayEvents(ctx, "device-cancel-capacity-old", ""))
	h.handleAgentFrame(ctx, "devowner1", agentFrameJSON(t, map[string]any{
		"type": "session.cancelled", "session_id": "device-cancel-capacity-old",
		"handshake_id": "device-cancel-capacity-handshake", "reason": "idle_timeout",
	}), &agentConn{deviceID: "devowner1", ownerUID: "owner1", connID: "capacity-cancel"})
	terminal, found, err := base.GetSession(ctx, "device-cancel-capacity-old")
	if err != nil || !found || terminal.Status != sessionStatusCancelled {
		t.Fatalf("fallback did not terminalize active record: state=%+v found=%v err=%v", terminal, found, err)
	}
	if got := len(h.replayEvents(ctx, "device-cancel-capacity-old", "")); got != before {
		t.Fatalf("definitively rejected append fabricated an event: got=%d before=%d", got, before)
	}
	if created, err := base.CreateSessionWithRequesterLimit(ctx, &sessionState{
		SessionID: "device-cancel-capacity-new", DeviceID: "devowner1", OwnerUID: "owner1", RequesterUID: "owner1",
		Status: "pending_agent_ack", Version: 1,
	}, 1); err != nil || !created {
		t.Fatalf("fallback did not release requester slot: created=%v err=%v", created, err)
	}
}

func mustListSessionsByDevice(t *testing.T, store StateStore, deviceID string) []*sessionState {
	t.Helper()
	sessions, err := store.ListSessionsByDevice(context.Background(), deviceID)
	if err != nil {
		t.Fatal(err)
	}
	return sessions
}

func TestRedisReconcileSessionIndexesRepairsBothDirections(t *testing.T) {
	store := redisFactory(t).(*RedisStateStore)
	ctx := context.Background()
	active := &sessionState{SessionID: "reconcile-active", DeviceID: "reconcile-device", RequesterUID: "reconcile-requester", Status: "future_live", Version: 1}
	terminal := &sessionState{SessionID: "reconcile-terminal", DeviceID: "reconcile-device", RequesterUID: "reconcile-requester", Status: "agent_error", Version: 1}
	for _, sess := range []*sessionState{active, terminal} {
		raw, _ := json.Marshal(sess)
		if err := store.rdb.Set(ctx, rKeySession+sess.SessionID, raw, 0).Err(); err != nil {
			t.Fatal(err)
		}
	}
	devIdx := rKeySessionDevIdx + active.DeviceID
	reqIdx := requesterSessionIndexKey(active.DeviceID, active.RequesterUID)
	wrongReq := requesterSessionIndexKey(active.DeviceID, "wrong-requester")
	if err := store.rdb.SAdd(ctx, devIdx, "orphan-id").Err(); err != nil {
		t.Fatal(err)
	}
	if err := store.rdb.SAdd(ctx, reqIdx, terminal.SessionID, "orphan-id").Err(); err != nil {
		t.Fatal(err)
	}
	if err := store.rdb.SAdd(ctx, wrongReq, active.SessionID).Err(); err != nil {
		t.Fatal(err)
	}
	if err := store.ReconcileSessionIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	devMembers, _ := store.rdb.SMembers(ctx, devIdx).Result()
	sort.Strings(devMembers)
	if fmt.Sprint(devMembers) != fmt.Sprint([]string{active.SessionID, terminal.SessionID}) {
		t.Fatalf("device index=%v", devMembers)
	}
	reqMembers, _ := store.rdb.SMembers(ctx, reqIdx).Result()
	sort.Strings(reqMembers)
	if fmt.Sprint(reqMembers) != fmt.Sprint([]string{active.SessionID, terminal.SessionID}) {
		t.Fatalf("requester index=%v", reqMembers)
	}
	if n, _ := store.rdb.SCard(ctx, wrongReq).Result(); n != 0 {
		t.Fatalf("wrong requester membership remains: %d", n)
	}
}

func TestRedisReconcilePrevalidatesBothIndexesBeforeRepair(t *testing.T) {
	store := redisFactory(t).(*RedisStateStore)
	ctx := context.Background()
	sess := &sessionState{
		SessionID: "reconcile-prevalidate", DeviceID: "reconcile-prevalidate-device", RequesterUID: "reconcile-prevalidate-requester",
		Status: "agent_acknowledged", Version: 1,
	}
	raw, _ := json.Marshal(sess)
	if err := store.rdb.Set(ctx, rKeySession+sess.SessionID, raw, 0).Err(); err != nil {
		t.Fatal(err)
	}
	requesterKey := requesterSessionIndexKey(sess.DeviceID, sess.RequesterUID)
	if err := store.rdb.Set(ctx, requesterKey, "wrong-type", 0).Err(); err != nil {
		t.Fatal(err)
	}
	if err := store.ReconcileSessionIndexes(ctx); !errors.Is(err, ErrStateCapacityExceeded) {
		t.Fatalf("corrupt requester index reconcile err=%v", err)
	}
	if exists, _ := store.rdb.Exists(ctx, rKeySessionDevIdx+sess.DeviceID).Result(); exists != 0 {
		t.Fatal("device membership was partially written before requester TYPE failure")
	}
}

func TestRedisDeviceScopedReconcileRestoresCanonicalMembershipBeforeRemovingWrongIndex(t *testing.T) {
	store := redisFactory(t).(*RedisStateStore)
	ctx := context.Background()
	sess := &sessionState{
		SessionID: "scoped-reconcile-wrong-only", DeviceID: "scoped-reconcile-device", RequesterUID: "right-requester",
		Status: "agent_acknowledged", Version: 1,
	}
	raw, _ := json.Marshal(sess)
	if err := store.rdb.Set(ctx, rKeySession+sess.SessionID, raw, 0).Err(); err != nil {
		t.Fatal(err)
	}
	wrongKey := requesterSessionIndexKey(sess.DeviceID, "wrong-requester")
	if err := store.rdb.SAdd(ctx, wrongKey, sess.SessionID).Err(); err != nil {
		t.Fatal(err)
	}
	if err := store.ReconcileSessionIndexesForDevice(ctx, sess.DeviceID); err != nil {
		t.Fatal(err)
	}
	if member, _ := store.rdb.SIsMember(ctx, rKeySessionDevIdx+sess.DeviceID, sess.SessionID).Result(); !member {
		t.Fatal("canonical retained membership was not restored")
	}
	if member, _ := store.rdb.SIsMember(ctx, requesterSessionIndexKey(sess.DeviceID, sess.RequesterUID), sess.SessionID).Result(); !member {
		t.Fatal("canonical requester-retained membership was not restored")
	}
	if member, _ := store.rdb.SIsMember(ctx, wrongKey, sess.SessionID).Result(); member {
		t.Fatal("wrong requester membership remains")
	}
}

func TestRedisOversizedOrphanIndexSelfHealsOnAdmission(t *testing.T) {
	store := redisFactory(t).(*RedisStateStore)
	ctx := context.Background()
	const deviceID = "oversized-orphan-device"
	indexKey := rKeySessionDevIdx + deviceID
	members := make([]any, 0, maxRetainedSessionsPerDevice+1)
	for i := 0; i <= maxRetainedSessionsPerDevice; i++ {
		members = append(members, fmt.Sprintf("orphan-%04d", i))
	}
	if err := store.rdb.SAdd(ctx, indexKey, members...).Err(); err != nil {
		t.Fatal(err)
	}
	// Reconciliation must never delete an orphan's event backlog merely
	// because its record/index membership is stale.
	if err := store.rdb.XAdd(ctx, &redis.XAddArgs{Stream: rKeyEvents + "orphan-0000", Values: map[string]any{"data": "keep"}}).Err(); err != nil {
		t.Fatal(err)
	}
	created, superseded, err := store.CreateSessionWithRequesterLimitAndSupersession(ctx, &sessionState{
		SessionID: "oversized-orphan-new", DeviceID: deviceID, RequesterUID: "requester",
		Status: "pending_agent_ack", Version: 1,
	}, maxActiveSessionsPerRequesterDevice, maxRetainedSessionsPerRequesterDevice)
	if err != nil || !created || len(superseded) != 0 {
		t.Fatalf("admission after orphan repair: created=%v superseded=%v err=%v", created, superseded, err)
	}
	if count, _ := store.rdb.SCard(ctx, indexKey).Result(); count != 1 {
		t.Fatalf("device index count=%d, want candidate only", count)
	}
	if count, _ := store.rdb.XLen(ctx, rKeyEvents+"orphan-0000").Result(); count != 1 {
		t.Fatalf("orphan event backlog was deleted: len=%d", count)
	}
}

func TestRedisAdmissionDoesNotDecodeUnrelatedDeviceSessions(t *testing.T) {
	store := redisFactory(t).(*RedisStateStore)
	ctx := context.Background()
	const (
		deviceID  = "requester-hot-path-device"
		requester = "requester-hot-path-owner"
	)
	if created, err := store.CreateSession(ctx, &sessionState{
		SessionID: "requester-hot-path-existing", DeviceID: deviceID, RequesterUID: requester,
		Status: "agent_acknowledged", Version: 1,
	}); err != nil || !created {
		t.Fatalf("seed target requester: created=%v err=%v", created, err)
	}
	// This member counts toward the device-retained ceiling but belongs to a
	// different requester. Normal admission must use SCARD for that ceiling and
	// must not GET/decode unrelated records.
	if err := store.rdb.Set(ctx, rKeySession+"requester-hot-path-unrelated", "not-json", 0).Err(); err != nil {
		t.Fatal(err)
	}
	if err := store.rdb.SAdd(ctx, rKeySessionDevIdx+deviceID, "requester-hot-path-unrelated").Err(); err != nil {
		t.Fatal(err)
	}
	created, superseded, err := store.CreateSessionWithRequesterLimitAndSupersession(ctx, &sessionState{
		SessionID: "requester-hot-path-new", DeviceID: deviceID, RequesterUID: requester,
		Status: "pending_agent_ack", Version: 1,
	}, maxActiveSessionsPerRequesterDevice, maxRetainedSessionsPerRequesterDevice)
	if err != nil || !created || len(superseded) != 0 {
		t.Fatalf("normal admission touched unrelated record: created=%v superseded=%v err=%v", created, superseded, err)
	}
}

func TestRedisOversizedRequesterOrphanIndexSelfHealsOnAdmission(t *testing.T) {
	store := redisFactory(t).(*RedisStateStore)
	ctx := context.Background()
	const (
		deviceID  = "oversized-requester-orphan-device"
		requester = "oversized-requester-orphan-owner"
	)
	indexKey := requesterSessionIndexKey(deviceID, requester)
	members := make([]any, 0, maxRetainedSessionsPerRequesterDevice+1)
	for i := 0; i <= maxRetainedSessionsPerRequesterDevice; i++ {
		members = append(members, fmt.Sprintf("requester-orphan-%03d", i))
	}
	if err := store.rdb.SAdd(ctx, indexKey, members...).Err(); err != nil {
		t.Fatal(err)
	}
	created, superseded, err := store.CreateSessionWithRequesterLimitAndSupersession(ctx, &sessionState{
		SessionID: "oversized-requester-orphan-new", DeviceID: deviceID, RequesterUID: requester,
		Status: "pending_agent_ack", Version: 1,
	}, maxActiveSessionsPerRequesterDevice, maxRetainedSessionsPerRequesterDevice)
	if err != nil || !created || len(superseded) != 0 {
		t.Fatalf("admission after requester orphan repair: created=%v superseded=%v err=%v", created, superseded, err)
	}
	if count, _ := store.rdb.SCard(ctx, indexKey).Result(); count != 1 {
		t.Fatalf("requester index count=%d, want candidate only", count)
	}
}

type blockingGlobalSessionIndexReconciler struct {
	StateStore
	entered  chan struct{}
	once     sync.Once
	attempts atomic.Int32
}

func (s *blockingGlobalSessionIndexReconciler) ReconcileSessionIndexes(ctx context.Context) error {
	s.attempts.Add(1)
	s.once.Do(func() { close(s.entered) })
	<-ctx.Done()
	return ctx.Err()
}

type failFirstSessionListingStore struct {
	StateStore
	calls atomic.Int32
}

func (s *failFirstSessionListingStore) ListSessions(ctx context.Context) ([]*sessionState, error) {
	if s.calls.Add(1) == 1 {
		return nil, errors.New("transient session listing failure")
	}
	return s.StateStore.ListSessions(ctx)
}

func TestPeriodicSweepRetriesMissedSupersessionRelay(t *testing.T) {
	base := NewInMemoryStateStore()
	now := time.Now().UTC()
	cancelledAt := now.Add(-time.Second).Unix()
	const (
		sessionID = "periodic-supersession-recovery"
		deviceID  = "periodic-supersession-device"
	)
	if created, err := base.CreateSession(context.Background(), &sessionState{
		SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner", RequesterUID: "requester",
		HandshakeID: "periodic-supersession-handshake", Status: sessionStatusCancelled,
		SupersededBySessionID: "replacement-session", Version: 2, CreatedAt: cancelledAt, UpdatedAt: cancelledAt, CancelledAt: cancelledAt,
	}); err != nil || !created {
		t.Fatalf("seed superseded session: created=%v err=%v", created, err)
	}

	store := &failFirstSessionListingStore{StateStore: base}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	h.mu.Lock()
	h.agents[deviceID] = &agentConn{deviceID: deviceID, ownerUID: "owner", connID: "periodic-supersession-conn"}
	h.mu.Unlock()
	frames := make(chan map[string]any, 1)
	h.agentWriteFn = func(_ *agentConn, frame map[string]any) error {
		frames <- frame
		return nil
	}

	// Model a transient failure in the immediate startup pass. A later periodic
	// sweep must retry the durable SupersededBy marker rather than leaving the
	// retained record and device runtime until their independent idle TTLs.
	h.sweepStaleSessions(now)
	select {
	case frame := <-frames:
		t.Fatalf("failed listing unexpectedly relayed frame: %v", frame)
	default:
	}
	h.sweepStaleSessions(now.Add(time.Minute))
	select {
	case frame := <-frames:
		if frame["type"] != "session.cancel" || frame["session_id"] != sessionID || frame["reason"] != "superseded" {
			t.Fatalf("unexpected recovered supersession frame: %v", frame)
		}
	case <-time.After(time.Second):
		t.Fatal("periodic sweep did not retry missed supersession relay")
	}
	// Receiving the frame precedes the worker's final dedupe cleanup by a few
	// instructions. Model the real periodic interval by waiting for that first
	// attempt to finish before invoking the next sweep.
	firstAttemptDone := time.Now().Add(time.Second)
	for {
		h.supersessionRecoveryMu.Lock()
		_, pending := h.supersessionRecoveryPending[sessionID]
		h.supersessionRecoveryMu.Unlock()
		if !pending {
			break
		}
		if time.Now().After(firstAttemptDone) {
			t.Fatal("first supersession recovery did not finish")
		}
		time.Sleep(time.Millisecond)
	}
	expectedDeadline := time.Unix(cancelledAt, 0).Add(h.cancelConfirmCap())
	h.cancelScheduleMu.Lock()
	firstDeadline := h.cancelScheduleBySession[sessionID]
	if firstDeadline == nil || !firstDeadline.deadline.Equal(expectedDeadline) {
		h.cancelScheduleMu.Unlock()
		t.Fatalf("supersession backstop deadline=%v, want original cancel deadline %v", firstDeadline, expectedDeadline)
	}
	h.cancelScheduleMu.Unlock()

	// A later periodic relay retry must not refresh that absolute hard cap.
	h.sweepStaleSessions(now.Add(time.Hour))
	select {
	case <-frames:
	case <-time.After(time.Second):
		t.Fatal("later periodic sweep did not retry unconfirmed supersession relay")
	}
	h.cancelScheduleMu.Lock()
	retriedDeadline := h.cancelScheduleBySession[sessionID]
	if retriedDeadline == nil || !retriedDeadline.deadline.Equal(expectedDeadline) {
		h.cancelScheduleMu.Unlock()
		t.Fatalf("periodic retry extended supersession backstop: got=%v want=%v", retriedDeadline, expectedDeadline)
	}
	h.cancelScheduleMu.Unlock()
}

func TestOfflineSupersessionRecoveryCannotExtendPersistedHardCap(t *testing.T) {
	base := NewInMemoryStateStore()
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: base})
	t.Cleanup(h.Close)

	const (
		sessionID = "offline-supersession-hard-cap"
		deviceID  = "offline-supersession-device"
	)
	// Leave a few seconds before the original absolute cap so the scheduler
	// entry remains observable. A recovery that incorrectly grants a fresh
	// cancelGrace window would produce a strictly later deadline.
	cancelledAt := time.Now().UTC().Add(-h.cancelConfirmCap() + 5*time.Second).Unix()
	expectedDeadline := time.Unix(cancelledAt, 0).Add(h.cancelConfirmCap())
	if created, err := base.CreateSession(context.Background(), &sessionState{
		SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner", RequesterUID: "requester",
		HandshakeID: "offline-supersession-handshake", Status: sessionStatusCancelled,
		SupersededBySessionID: "replacement-session", Version: 2,
		CreatedAt: cancelledAt, UpdatedAt: cancelledAt, CancelledAt: cancelledAt,
	}); err != nil || !created {
		t.Fatalf("seed superseded session: created=%v err=%v", created, err)
	}

	h.retireSupersededSessions([]string{sessionID})
	deadline := time.Now().Add(time.Second)
	for {
		h.cancelScheduleMu.Lock()
		scheduled := h.cancelScheduleBySession[sessionID]
		if scheduled != nil && scheduled.delete {
			actualDeadline := scheduled.deadline
			h.cancelScheduleMu.Unlock()
			if !actualDeadline.Equal(expectedDeadline) {
				t.Fatalf("offline recovery cleanup deadline=%v, want persisted hard cap %v", actualDeadline, expectedDeadline)
			}
			break
		}
		h.cancelScheduleMu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("offline supersession recovery did not schedule cleanup")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSupersessionRecoveryDeduplicatesBlockedRelay(t *testing.T) {
	base := NewInMemoryStateStore()
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: base})
	t.Cleanup(h.Close)

	const (
		sessionID = "deduplicated-supersession-recovery"
		deviceID  = "deduplicated-supersession-device"
	)
	now := time.Now().UTC().Unix()
	if created, err := base.CreateSession(context.Background(), &sessionState{
		SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner", RequesterUID: "requester",
		HandshakeID: "deduplicated-supersession-handshake", Status: sessionStatusCancelled,
		SupersededBySessionID: "replacement-session", Version: 2,
		CreatedAt: now, UpdatedAt: now, CancelledAt: now,
	}); err != nil || !created {
		t.Fatalf("seed superseded session: created=%v err=%v", created, err)
	}
	h.mu.Lock()
	h.agents[deviceID] = &agentConn{deviceID: deviceID, ownerUID: "owner", connID: "deduplicated-supersession-conn"}
	h.mu.Unlock()

	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	var writes atomic.Int32
	h.agentWriteFn = func(_ *agentConn, _ map[string]any) error {
		writes.Add(1)
		entered <- struct{}{}
		<-release
		return nil
	}

	h.retireSupersededSessions([]string{sessionID})
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first recovery did not reach blocked relay")
	}
	for range 20 {
		h.retireSupersededSessions([]string{sessionID})
	}
	time.Sleep(50 * time.Millisecond)
	if got := writes.Load(); got != 1 {
		t.Fatalf("duplicate recovery started %d blocked relays, want 1", got)
	}

	close(release)
	deadline := time.Now().Add(time.Second)
	for {
		h.supersessionRecoveryMu.Lock()
		_, pending := h.supersessionRecoveryPending[sessionID]
		h.supersessionRecoveryMu.Unlock()
		if !pending {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("completed recovery remained pending")
		}
		time.Sleep(time.Millisecond)
	}

	// Completion removes the dedupe key, so a later periodic pass can retry an
	// unconfirmed durable supersession.
	h.retireSupersededSessions([]string{sessionID})
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("completed recovery did not become eligible for retry")
	}
	if got := writes.Load(); got != 2 {
		t.Fatalf("post-completion retry writes=%d, want 2", got)
	}
}

func TestSaturatedSupersessionRecoveryQueueSchedulesEveryBackstopImmediately(t *testing.T) {
	base := NewInMemoryStateStore()
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: base})
	t.Cleanup(h.Close)

	blocked := make([]string, 0, maxSupersessionRecoveryWorkers)
	now := time.Now().UTC().Unix()
	for i := range maxSupersessionRecoveryWorkers {
		sessionID := fmt.Sprintf("saturated-supersession-blocker-%d", i)
		deviceID := fmt.Sprintf("saturated-supersession-device-%d", i)
		if created, err := base.CreateSession(context.Background(), &sessionState{
			SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner", RequesterUID: "requester",
			HandshakeID: fmt.Sprintf("saturated-supersession-handshake-%d", i), Status: sessionStatusCancelled,
			SupersededBySessionID: "replacement-session", Version: 2,
			CreatedAt: now, UpdatedAt: now, CancelledAt: now,
		}); err != nil || !created {
			t.Fatalf("seed blocker %d: created=%v err=%v", i, created, err)
		}
		h.mu.Lock()
		h.agents[deviceID] = &agentConn{deviceID: deviceID, ownerUID: "owner", connID: fmt.Sprintf("saturated-supersession-conn-%d", i)}
		h.mu.Unlock()
		blocked = append(blocked, sessionID)
	}

	entered := make(chan struct{}, maxSupersessionRecoveryWorkers)
	release := make(chan struct{})
	h.agentWriteFn = func(_ *agentConn, _ map[string]any) error {
		entered <- struct{}{}
		<-release
		return nil
	}
	h.retireSupersededSessions(blocked)
	for range maxSupersessionRecoveryWorkers {
		select {
		case <-entered:
		case <-time.After(time.Second):
			close(release)
			t.Fatal("supersession recovery workers did not all block")
		}
	}

	// Fill every queue slot while all workers are occupied, then add one more
	// ID that cannot be queued. Deadline registration must remain synchronous
	// and complete even for that dropped transport attempt.
	queued := make([]string, 0, maxSupersessionRecoveryQueue+1)
	for i := 0; i <= maxSupersessionRecoveryQueue; i++ {
		queued = append(queued, fmt.Sprintf("saturated-supersession-queued-%04d", i))
	}
	startedAt := time.Now()
	h.retireSupersededSessions(queued)
	latestAllowed := startedAt.Add(h.cancelConfirmCap() + time.Second)
	h.cancelScheduleMu.Lock()
	for _, sessionID := range append(blocked, queued...) {
		item := h.cancelScheduleBySession[sessionID]
		if item == nil {
			h.cancelScheduleMu.Unlock()
			close(release)
			t.Fatalf("missing immediate backstop for %s", sessionID)
		}
		if item.deadline.After(latestAllowed) {
			h.cancelScheduleMu.Unlock()
			close(release)
			t.Fatalf("backstop for %s exceeded admission hard cap: %v > %v", sessionID, item.deadline, latestAllowed)
		}
	}
	h.cancelScheduleMu.Unlock()
	close(release)
}

func TestSlowGlobalReconciliationDoesNotBlockHandshakeAdmission(t *testing.T) {
	base := NewInMemoryStateStore()
	if err := base.SaveDevice(context.Background(), deviceRecord{
		DeviceID: "reconcile-admission-device", OwnerUID: "reconcile-admission-owner", OwnerEmail: "owner@example.com",
	}); err != nil {
		t.Fatal(err)
	}
	wrapped := &blockingGlobalSessionIndexReconciler{StateStore: base, entered: make(chan struct{})}
	h := newFollowupHandlerWithOptions(func(cfg *config.Config) { cfg.StateBackend = config.StateBackendRedis }, HandlerOptions{Store: wrapped})
	t.Cleanup(h.Close)
	select {
	case <-wrapped.entered:
	case <-time.After(time.Second):
		t.Fatal("startup reconciliation did not begin")
	}
	app := newGatewayTestApp(h)
	resp := mustDoJSON(t, app, "POST", "/gateway/v1/sessions/reconcile-admission-session/handshake/client-init", map[string]any{
		"device_id":                   "reconcile-admission-device",
		"handshake_id":                "reconcile-admission-handshake",
		"conversation_id":             "conv_reconcile-admission",
		"client_ephemeral_public_key": testX25519Public("reconcile-admission-client"),
		"client_session_nonce":        testNonce("reconcile-admission-client"),
		"client_instance_id":          "desktop_reconcile_admission",
	}, "reconcile-admission-owner", "owner@example.com", 202)
	if resp["session_id"] != "reconcile-admission-session" {
		t.Fatalf("handshake was blocked by global maintenance: %v", resp)
	}
	if wrapped.attempts.Load() != 1 {
		t.Fatalf("startup reconciliation attempts=%d, want one best-effort attempt", wrapped.attempts.Load())
	}
}

func TestStoreClampsLifecycleTimestampsAcrossNodes(t *testing.T) {
	ctx := context.Background()
	runForEachStore(t, "CrossNodeTimestampClamp", func(t *testing.T, store StateStore) {
		if created, err := store.CreateSession(ctx, &sessionState{SessionID: "clock-clamp", DeviceID: "clock-clamp-device", RequesterUID: "r", Status: "pending_agent_ack", Version: 1, UpdatedAt: 1000}); err != nil || !created {
			t.Fatal(err)
		}
		updated, err := store.UpdateSession(ctx, "clock-clamp", func(sess *sessionState) error {
			sess.Status = sessionStatusCancelled
			sess.UpdatedAt = 900
			sess.CancelledAt = 900
			sess.CancelConfirmedAt = 800
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if updated.UpdatedAt < 1000 || updated.CancelledAt < 1000 || updated.CancelConfirmedAt < updated.CancelledAt {
			t.Fatalf("timestamps moved backward: %+v", updated)
		}
	})
}

func TestEveryTerminalSessionMutationReleasesRequesterSlot(t *testing.T) {
	runForEachStore(t, "TerminalMutationReleasesRequesterSlot", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		const (
			deviceID    = "active-slot-mutation-device"
			requesterID = "active-slot-mutation-requester"
		)
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
			t.Fatal(err)
		}
		newLive := func(id string) *sessionState {
			return &sessionState{
				SessionID: id, DeviceID: deviceID, OwnerUID: "owner", RequesterUID: requesterID,
				Status: "pending_agent_ack", Version: 1, UpdatedAt: 1,
			}
		}
		create := func(id string) {
			t.Helper()
			created, err := store.CreateSessionWithRequesterLimit(ctx, newLive(id), 1)
			if err != nil || !created {
				t.Fatalf("create %s: created=%v err=%v", id, created, err)
			}
		}
		assertBlocked := func(id string) {
			t.Helper()
			if created, err := store.CreateSessionWithRequesterLimit(ctx, newLive(id), 1); created || !errors.Is(err, ErrSessionLimitExceeded) {
				t.Fatalf("live requester slot did not block %s: created=%v err=%v", id, created, err)
			}
		}

		create("active-slot-update")
		assertBlocked("active-slot-update-blocked")
		if _, err := store.UpdateSession(ctx, "active-slot-update", func(sess *sessionState) error {
			sess.Status = sessionStatusCancelled
			sess.UpdatedAt++
			return nil
		}); err != nil {
			t.Fatalf("UpdateSession terminal transition: %v", err)
		}

		create("active-slot-save")
		saved, found, err := store.GetSession(ctx, "active-slot-save")
		if err != nil || !found {
			t.Fatalf("load SaveSession fixture: found=%v err=%v", found, err)
		}
		saved.Status = "agent_error"
		saved.UpdatedAt++
		if err := store.SaveSession(ctx, saved); err != nil {
			t.Fatalf("SaveSession terminal transition: %v", err)
		}

		create("active-slot-lifecycle")
		if _, _, err := store.UpdateSessionAndAppendLifecycleEvent(
			ctx,
			"active-slot-lifecycle",
			deviceID,
			"owner",
			"",
			[]byte(`{"type":"session.handshake.ack","status":"error"}`),
			maxEventBacklog,
			func(sess *sessionState) error {
				sess.Status = "agent_error"
				sess.UpdatedAt++
				return nil
			},
		); err != nil {
			t.Fatalf("atomic lifecycle terminal transition: %v", err)
		}

		terminal := newLive("active-slot-handshake-failed")
		terminal.Status = "handshake_failed"
		if created, err := store.CreateSessionWithRequesterLimit(ctx, terminal, 1); err != nil || !created {
			t.Fatalf("terminal candidate consumed requester capacity: created=%v err=%v", created, err)
		}
		if redisStore, ok := store.(*RedisStateStore); ok {
			retainedIndex := requesterSessionIndexKey(deviceID, requesterID)
			for _, id := range []string{"active-slot-update", "active-slot-save", "active-slot-lifecycle", "active-slot-handshake-failed"} {
				member, memberErr := redisStore.rdb.SIsMember(ctx, retainedIndex, id).Result()
				if memberErr != nil || !member {
					t.Fatalf("terminal mutation dropped retained requester membership for %s: member=%v err=%v", id, member, memberErr)
				}
			}
		}
		create("active-slot-final")
		assertBlocked("active-slot-final-blocked")
		if _, found, err := store.GetSession(ctx, "active-slot-update"); err != nil || !found {
			t.Fatalf("terminal record was deleted while releasing slot: found=%v err=%v", found, err)
		}
	})
}

func TestRedisRequesterAdmissionRepairsLegacyTerminalIndexEntries(t *testing.T) {
	store, ok := redisFactory(t).(*RedisStateStore)
	if !ok {
		t.Fatal("redis factory returned unexpected store type")
	}
	ctx := context.Background()
	const (
		deviceID    = "legacy-requester-index-device"
		requesterID = "legacy-requester-index-owner"
	)
	makeSession := func(id, requester, status string) *sessionState {
		return &sessionState{
			SessionID: id, DeviceID: deviceID, OwnerUID: "owner", RequesterUID: requester,
			Status: status, Version: 1, UpdatedAt: 1,
		}
	}
	for _, sess := range []*sessionState{
		makeSession("legacy-index-live", requesterID, "agent_acknowledged"),
		makeSession("legacy-index-cancelled", requesterID, sessionStatusCancelled),
		makeSession("legacy-index-error", requesterID, "agent_error"),
		makeSession("legacy-index-other-requester", "somebody-else", "pending_agent_ack"),
	} {
		if created, err := store.CreateSession(ctx, sess); err != nil || !created {
			t.Fatalf("seed %s: created=%v err=%v", sess.SessionID, created, err)
		}
	}
	indexKey := requesterSessionIndexKey(deviceID, requesterID)
	if err := store.rdb.SAdd(ctx, indexKey,
		"legacy-index-cancelled",
		"legacy-index-error",
		"legacy-index-other-requester",
		"legacy-index-missing",
	).Err(); err != nil {
		t.Fatal(err)
	}

	candidate := makeSession("legacy-index-new", requesterID, "pending_agent_connection")
	created, err := store.CreateSessionWithRequesterLimit(ctx, candidate, 2)
	if err != nil || !created {
		t.Fatalf("legacy terminal index entries blocked admission: created=%v err=%v", created, err)
	}
	members, err := store.rdb.SMembers(ctx, indexKey).Result()
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(members)
	want := []string{"legacy-index-cancelled", "legacy-index-error", "legacy-index-live", "legacy-index-new"}
	if fmt.Sprint(members) != fmt.Sprint(want) {
		t.Fatalf("requester index was not repaired: got=%v want=%v", members, want)
	}
	for _, id := range []string{"legacy-index-cancelled", "legacy-index-error"} {
		if _, found, err := store.GetSession(ctx, id); err != nil || !found {
			t.Fatalf("admission repair deleted retained record %s: found=%v err=%v", id, found, err)
		}
	}
}

func TestRedisRequesterAdmissionRejectsCorruptIndexDeterministically(t *testing.T) {
	store, ok := redisFactory(t).(*RedisStateStore)
	if !ok {
		t.Fatal("redis factory returned unexpected store type")
	}
	ctx := context.Background()
	const (
		deviceID    = "corrupt-requester-index-device"
		requesterID = "corrupt-requester-index-owner"
	)
	indexKey := requesterSessionIndexKey(deviceID, requesterID)
	if err := store.rdb.Set(ctx, indexKey, "not-a-set", 0).Err(); err != nil {
		t.Fatal(err)
	}
	created, err := store.CreateSessionWithRequesterLimit(ctx, &sessionState{
		SessionID: "corrupt-requester-index-new", DeviceID: deviceID,
		OwnerUID: "owner", RequesterUID: requesterID,
		Status: "pending_agent_ack", Version: 1,
	}, 1)
	if created || !errors.Is(err, ErrStateCapacityExceeded) {
		t.Fatalf("corrupt requester index did not fail deterministically: created=%v err=%v", created, err)
	}
	if _, found, getErr := store.GetSession(ctx, "corrupt-requester-index-new"); getErr != nil || found {
		t.Fatalf("failed admission persisted candidate: found=%v err=%v", found, getErr)
	}
}

func TestRedisSaveSessionPropagatesCorruptPreRead(t *testing.T) {
	store, ok := redisFactory(t).(*RedisStateStore)
	if !ok {
		t.Fatal("redis factory returned unexpected store type")
	}
	ctx := context.Background()
	const sessionID = "corrupt-save-preread-session"
	if err := store.rdb.Set(ctx, rKeySession+sessionID, "not-json", 0).Err(); err != nil {
		t.Fatal(err)
	}
	err := store.SaveSession(ctx, &sessionState{
		SessionID: sessionID, DeviceID: "device", RequesterUID: "requester",
		Status: "pending_agent_ack", Version: 1,
	})
	if err == nil || errors.Is(err, ErrSessionVersionConflict) || !strings.Contains(err.Error(), "decode session before save") {
		t.Fatalf("corrupt pre-read was misclassified: %v", err)
	}
	raw, getErr := store.rdb.Get(ctx, rKeySession+sessionID).Result()
	if getErr != nil || raw != "not-json" {
		t.Fatalf("failed save changed corrupt source record: raw=%q err=%v", raw, getErr)
	}
}

func TestRedisDeleteSessionRejectsStaleRequesterScopeWithoutIndexOrphan(t *testing.T) {
	store := redisFactory(t).(*RedisStateStore)
	ctx := context.Background()
	const (
		sessionID    = "delete-scope-race-session"
		deviceID     = "delete-scope-race-device"
		oldRequester = "delete-scope-race-old"
		newRequester = "delete-scope-race-new"
	)
	if created, err := store.CreateSessionWithRequesterLimit(ctx, &sessionState{
		SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner", RequesterUID: oldRequester,
		Status: "pending_agent_ack", Version: 1, CreatedAt: 1, UpdatedAt: 1,
	}, maxActiveSessionsPerRequesterDevice); err != nil || !created {
		t.Fatalf("seed session: created=%v err=%v", created, err)
	}
	staleRaw, err := store.rdb.Get(ctx, rKeySession+sessionID).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateSession(ctx, sessionID, func(sess *sessionState) error {
		sess.RequesterUID = newRequester
		sess.UpdatedAt++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	oldRequesterKey := requesterSessionIndexKey(deviceID, oldRequester)
	newRequesterKey := requesterSessionIndexKey(deviceID, newRequester)
	result, err := luaDeleteSession.Run(ctx, store.rdb, []string{
		rKeySession + sessionID, rKeyEvents + sessionID, oldRequesterKey,
		rKeyEventBytesSession + sessionID, rKeyEventBytesMeta + sessionID, rKeyEventBytesGlobal,
		rKeyLifecycleAttempts + sessionID, rKeyLifecycleAttemptAt + sessionID,
	}, rKeySessionDevIdx, sessionID, string(staleRaw)).Int64()
	if err != nil || result != -1 {
		t.Fatalf("stale delete snapshot was not rejected: result=%d err=%v", result, err)
	}
	if _, found, err := store.GetSession(ctx, sessionID); err != nil || !found {
		t.Fatalf("stale delete removed canonical record: found=%v err=%v", found, err)
	}
	if member, err := store.rdb.SIsMember(ctx, newRequesterKey, sessionID).Result(); err != nil || !member {
		t.Fatalf("stale delete orphaned current requester membership: member=%v err=%v", member, err)
	}

	if err := store.DeleteSession(ctx, sessionID); err != nil {
		t.Fatalf("fresh-snapshot delete: %v", err)
	}
	if _, found, err := store.GetSession(ctx, sessionID); err != nil || found {
		t.Fatalf("fresh delete did not remove canonical record: found=%v err=%v", found, err)
	}
	for _, indexKey := range []string{oldRequesterKey, newRequesterKey, rKeySessionDevIdx + deviceID} {
		if member, err := store.rdb.SIsMember(ctx, indexKey, sessionID).Result(); err != nil || member {
			t.Fatalf("delete left index membership in %s: member=%v err=%v", indexKey, member, err)
		}
	}
}

func TestRedisDeleteSessionPrevalidatesCountersBeforeAnyMutation(t *testing.T) {
	store := redisFactory(t).(*RedisStateStore)
	ctx := context.Background()
	const (
		sessionID = "delete-prevalidate-session"
		deviceID  = "delete-prevalidate-device"
		requester = "delete-prevalidate-requester"
	)
	if created, err := store.CreateSessionWithRequesterLimit(ctx, &sessionState{
		SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner", RequesterUID: requester,
		Status: "pending_agent_ack", Version: 1, CreatedAt: 1, UpdatedAt: 1,
	}, maxActiveSessionsPerRequesterDevice); err != nil || !created {
		t.Fatalf("seed session: created=%v err=%v", created, err)
	}
	if err := store.rdb.XAdd(ctx, &redis.XAddArgs{Stream: rKeyEvents + sessionID, Values: map[string]any{"data": "kept"}}).Err(); err != nil {
		t.Fatal(err)
	}
	if err := store.rdb.Set(ctx, rKeyEventBytesSession+sessionID, "not-a-number", 0).Err(); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteSession(ctx, sessionID); !errors.Is(err, ErrStateCapacityExceeded) {
		t.Fatalf("corrupt delete counter error=%v, want ErrStateCapacityExceeded", err)
	}
	if _, found, err := store.GetSession(ctx, sessionID); err != nil || !found {
		t.Fatalf("failed delete removed canonical record: found=%v err=%v", found, err)
	}
	if length, err := store.rdb.XLen(ctx, rKeyEvents+sessionID).Result(); err != nil || length != 1 {
		t.Fatalf("failed delete removed event stream: len=%d err=%v", length, err)
	}
	for _, indexKey := range []string{requesterSessionIndexKey(deviceID, requester), rKeySessionDevIdx + deviceID} {
		if member, err := store.rdb.SIsMember(ctx, indexKey, sessionID).Result(); err != nil || !member {
			t.Fatalf("failed delete changed index %s: member=%v err=%v", indexKey, member, err)
		}
	}
}

func TestRedisDeleteSessionMapsCorruptIndexToCapacityError(t *testing.T) {
	store := redisFactory(t).(*RedisStateStore)
	ctx := context.Background()
	const (
		sessionID = "delete-corrupt-index-session"
		deviceID  = "delete-corrupt-index-device"
		requester = "delete-corrupt-index-requester"
	)
	if created, err := store.CreateSessionWithRequesterLimit(ctx, &sessionState{
		SessionID: sessionID, DeviceID: deviceID, OwnerUID: "owner", RequesterUID: requester,
		Status: "pending_agent_ack", Version: 1, CreatedAt: 1, UpdatedAt: 1,
	}, maxActiveSessionsPerRequesterDevice); err != nil || !created {
		t.Fatalf("seed session: created=%v err=%v", created, err)
	}
	requesterIndex := requesterSessionIndexKey(deviceID, requester)
	if err := store.rdb.Del(ctx, requesterIndex).Err(); err != nil {
		t.Fatal(err)
	}
	if err := store.rdb.Set(ctx, requesterIndex, "wrong-type", 0).Err(); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteSession(ctx, sessionID); !errors.Is(err, ErrStateCapacityExceeded) {
		t.Fatalf("corrupt delete index error=%v, want ErrStateCapacityExceeded", err)
	}
	if _, found, err := store.GetSession(ctx, sessionID); err != nil || !found {
		t.Fatalf("failed delete removed canonical record: found=%v err=%v", found, err)
	}
}

func TestSweepPreservesStaleLiveSessionsWhileDeviceConnected(t *testing.T) {
	runForEachStore(t, "SweepConnectedDevice", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		now := time.Now().UTC()
		const deviceID = "startup-session-sweep-device"
		if err := store.SaveDevice(ctx, deviceRecord{
			DeviceID: deviceID, OwnerUID: "owner", Connected: true,
			ConnectedNodeID: "node", ConnectedConnID: "conn",
			PresenceExpiresAt: now.Add(time.Hour).Unix(),
		}); err != nil {
			t.Fatal(err)
		}
		staleIDs := []string{"startup-stale-connection", "startup-stale-ack", "startup-stale-live", "startup-stale-future-live"}
		statuses := []string{"pending_agent_connection", "pending_agent_ack", "agent_acknowledged", "future_live_status"}
		for i, id := range staleIDs {
			created, err := store.CreateSessionWithRequesterLimit(ctx, &sessionState{
				SessionID: id, DeviceID: deviceID, OwnerUID: "owner", RequesterUID: "requester",
				Status: statuses[i], Version: 1, UpdatedAt: now.Add(-sessionMaxIdleAge - time.Hour).Unix(),
			}, maxActiveSessionsPerRequesterDevice)
			if err != nil || !created {
				t.Fatalf("seed %s: created=%v err=%v", id, created, err)
			}
		}
		if created, err := store.CreateSessionWithRequesterLimit(ctx, &sessionState{
			SessionID: "startup-fresh-live", DeviceID: deviceID, OwnerUID: "owner", RequesterUID: "other-requester",
			Status: "agent_acknowledged", Version: 1, UpdatedAt: now.Unix(),
		}, maxActiveSessionsPerRequesterDevice); err != nil || !created {
			t.Fatalf("seed fresh session: created=%v err=%v", created, err)
		}
		if created, err := store.CreateSessionWithRequesterLimit(ctx, &sessionState{
			SessionID: "startup-stale-terminal", DeviceID: deviceID, OwnerUID: "owner", RequesterUID: "terminal-requester",
			Status: "agent_error", Version: 1, UpdatedAt: now.Add(-sessionMaxIdleAge - time.Hour).Unix(),
		}, maxActiveSessionsPerRequesterDevice); err != nil || !created {
			t.Fatalf("seed terminal session: created=%v err=%v", created, err)
		}
		for _, invalid := range []*sessionState{
			{SessionID: "startup-zero-timestamp", DeviceID: deviceID, OwnerUID: "owner", RequesterUID: "zero-requester", Status: "agent_acknowledged", Version: 1},
			{SessionID: "startup-future-timestamp", DeviceID: deviceID, OwnerUID: "owner", RequesterUID: "future-requester", Status: "agent_acknowledged", Version: 1, UpdatedAt: now.Add(time.Hour).Unix()},
		} {
			if created, err := store.CreateSessionWithRequesterLimit(ctx, invalid, maxActiveSessionsPerRequesterDevice); err != nil || !created {
				t.Fatalf("seed invalid timestamp %s: created=%v err=%v", invalid.SessionID, created, err)
			}
		}

		h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store})
		t.Cleanup(h.Close)
		h.sweepStaleSessions(now)
		for _, id := range staleIDs {
			if _, found, err := store.GetSession(ctx, id); err != nil || !found {
				t.Fatalf("sweep removed stale live session for connected device %s: found=%v err=%v", id, found, err)
			}
		}
		if _, found, err := store.GetSession(ctx, "startup-stale-terminal"); err != nil || found {
			t.Fatalf("sweep retained stale terminal session for connected device: found=%v err=%v", found, err)
		}
		if _, found, err := store.GetSession(ctx, "startup-fresh-live"); err != nil || !found {
			t.Fatalf("sweep removed fresh live session: found=%v err=%v", found, err)
		}
		for _, id := range []string{"startup-zero-timestamp", "startup-future-timestamp"} {
			if _, found, err := store.GetSession(ctx, id); err != nil || !found {
				t.Fatalf("sweep trusted invalid timestamp for %s: found=%v err=%v", id, found, err)
			}
		}
	})
}
