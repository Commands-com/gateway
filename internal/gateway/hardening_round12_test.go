package gateway

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

type rejectConnectionFinalizeStore struct {
	StateStore
}

type controllableAgentOwnershipFenceLease struct {
	lost  chan struct{}
	token string

	mu           sync.Mutex
	lossErr      error
	checkErr     error
	releaseHeld  bool
	releaseErr   error
	releaseOnce  sync.Once
	releasedHeld bool
	releasedErr  error
	loseOnce     sync.Once
}

func newControllableAgentOwnershipFenceLease() *controllableAgentOwnershipFenceLease {
	return &controllableAgentOwnershipFenceLease{
		lost:        make(chan struct{}),
		token:       "controlled-fence-token",
		releaseHeld: true,
	}
}

func (l *controllableAgentOwnershipFenceLease) Lost() <-chan struct{} {
	return l.lost
}

func (l *controllableAgentOwnershipFenceLease) Err() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lossErr
}

func (l *controllableAgentOwnershipFenceLease) Token() string {
	return l.token
}

func (l *controllableAgentOwnershipFenceLease) Check(context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	select {
	case <-l.lost:
		if l.lossErr != nil {
			return l.lossErr
		}
		return ErrAgentOwnershipFenceLost
	default:
		return l.checkErr
	}
}

func (l *controllableAgentOwnershipFenceLease) Release() (bool, error) {
	l.releaseOnce.Do(func() {
		l.mu.Lock()
		l.releasedHeld = l.releaseHeld
		l.releasedErr = l.releaseErr
		l.mu.Unlock()
	})
	l.mu.Lock()
	held, err := l.releasedHeld, l.releasedErr
	l.mu.Unlock()
	return held, err
}

func (l *controllableAgentOwnershipFenceLease) lose(err error) {
	l.loseOnce.Do(func() {
		l.mu.Lock()
		if err == nil {
			err = ErrAgentOwnershipFenceLost
		}
		l.lossErr = err
		l.releaseHeld = false
		l.mu.Unlock()
		close(l.lost)
	})
}

func (l *controllableAgentOwnershipFenceLease) setReleaseResult(held bool, err error) {
	l.mu.Lock()
	l.releaseHeld = held
	l.releaseErr = err
	l.mu.Unlock()
}

type controllableAgentOwnershipFenceStore struct {
	StateStore
	lease *controllableAgentOwnershipFenceLease

	updateEntered chan struct{}
	allowUpdate   chan struct{}
	updateOnce    sync.Once
}

func (s *controllableAgentOwnershipFenceStore) AcquireAgentOwnershipFence(
	context.Context,
	string,
	string,
	string,
	string,
) (AgentOwnershipFenceLease, bool, error) {
	return s.lease, true, nil
}

func (s *controllableAgentOwnershipFenceStore) UpdateSessionFenced(
	ctx context.Context,
	sessionID, deviceID, expectedOwnerUID, nodeID, connID, fenceToken string,
	mutate SessionMutator,
) (*sessionState, error) {
	if s.updateEntered != nil {
		s.updateOnce.Do(func() { close(s.updateEntered) })
	}
	if s.allowUpdate != nil {
		select {
		case <-s.allowUpdate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return s.StateStore.UpdateSessionFenced(
		ctx,
		sessionID,
		deviceID,
		expectedOwnerUID,
		nodeID,
		connID,
		fenceToken,
		mutate,
	)
}

func (s *controllableAgentOwnershipFenceStore) UpdateSessionAndAppendLifecycleEventFenced(
	ctx context.Context,
	sessionID, deviceID string,
	payload []byte,
	maxBacklog int,
	expectedOwnerUID, expectedIdentityKey, nodeID, connID, fenceToken string,
	mutate SessionMutator,
) (*sessionState, sessionEvent, error) {
	if s.updateEntered != nil {
		s.updateOnce.Do(func() { close(s.updateEntered) })
	}
	if s.allowUpdate != nil {
		select {
		case <-s.allowUpdate:
		case <-ctx.Done():
			return nil, sessionEvent{}, ctx.Err()
		}
	}
	return s.StateStore.UpdateSessionAndAppendLifecycleEventFenced(
		ctx,
		sessionID,
		deviceID,
		payload,
		maxBacklog,
		expectedOwnerUID,
		expectedIdentityKey,
		nodeID,
		connID,
		fenceToken,
		mutate,
	)
}

func (s *rejectConnectionFinalizeStore) FinalizeAgentConnection(
	context.Context,
	string,
	string,
	string,
	string,
	time.Time,
	time.Duration,
	time.Duration,
) error {
	return ErrAgentOwnershipLost
}

// A fence holder whose lease was lost or expired mid-write is still inside its
// critical section and will go on to publish presence. Ownership has already
// moved on by then, so that write must not resurrect the superseded
// connection: the device would stay durably "online" pointing at a socket that
// is gone, and every relay for it would answer agent_not_connected until the
// dead socket was noticed.
func TestSupersededGenerationCannotPublishPresence(t *testing.T) {
	runForEachStore(t, "SupersededPresence", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: "fenced-device", OwnerUID: "owner"}); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC().Truncate(time.Second)

		// Generation A owns the device and publishes presence normally.
		if _, _, err := store.ClaimAgentOwnership(ctx, "fenced-device", "owner", "node-a", "conn-a", time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := store.SetDeviceOnline(ctx, "fenced-device", "node-a", "conn-a", now, time.Minute); err != nil {
			t.Fatal(err)
		}

		// Generation B takes over (the reconnect case).
		if _, _, err := store.ClaimAgentOwnership(ctx, "fenced-device", "owner", "node-b", "conn-b", time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := store.SetDeviceOnline(ctx, "fenced-device", "node-b", "conn-b", now.Add(10*time.Second), time.Minute); err != nil {
			t.Fatal(err)
		}

		// A resumes after losing its lease and completes its presence write.
		if err := store.SetDeviceOnline(ctx, "fenced-device", "node-a", "conn-a", now.Add(20*time.Second), time.Minute); !errors.Is(err, ErrAgentOwnershipLost) {
			t.Fatalf("superseded presence: want ErrAgentOwnershipLost, got %v", err)
		}

		got, found, err := store.GetDevice(ctx, "fenced-device")
		if err != nil || !found {
			t.Fatalf("GetDevice: found=%v err=%v", found, err)
		}
		if got.ConnectedNodeID != "node-b" || got.ConnectedConnID != "conn-b" {
			t.Fatalf("a superseded generation overwrote presence: %+v", got)
		}
		if got.LastSeenAt != now.Add(10*time.Second).Unix() {
			t.Fatalf("a superseded generation refreshed liveness: %+v", got)
		}
	})
}

func TestPresenceWriteRequiresExistingExactOwner(t *testing.T) {
	runForEachStore(t, "PresenceRequiresOwner", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		if err := store.SaveDevice(ctx, deviceRecord{DeviceID: "owner-required-device", OwnerUID: "owner"}); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC().Truncate(time.Second)

		if err := store.SetDeviceOnline(ctx, "owner-required-device", "node-a", "conn-a", now, time.Minute); !errors.Is(err, ErrAgentOwnershipLost) {
			t.Fatalf("presence without owner: want ErrAgentOwnershipLost, got %v", err)
		}
		if _, _, err := store.ClaimAgentOwnership(ctx, "owner-required-device", "owner", "node-a", "conn-a", time.Minute); err != nil {
			t.Fatal(err)
		}
		if err := store.ReleaseAgentOwnership(ctx, "owner-required-device", "node-a", "conn-a"); err != nil {
			t.Fatal(err)
		}
		if err := store.SetDeviceOnline(ctx, "owner-required-device", "node-a", "conn-a", now, time.Minute); !errors.Is(err, ErrAgentOwnershipLost) {
			t.Fatalf("presence after owner release: want ErrAgentOwnershipLost, got %v", err)
		}
		got, ok, err := store.GetDevice(ctx, "owner-required-device")
		if err != nil || !ok {
			t.Fatalf("GetDevice: ok=%v err=%v", ok, err)
		}
		if got.Connected {
			t.Fatalf("missing owner published presence: %+v", got)
		}
	})
}

func TestRedisPresenceRejectsExpiredOwner(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := NewRedisStateStore(rdb)
	ctx := context.Background()
	const deviceID = "expired-owner-device"
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "node-a", "conn-a", 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		if exists, err := rdb.Exists(ctx, rKeyAgentOwner+deviceID).Result(); err != nil {
			t.Fatal(err)
		} else if exists == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ownership lease did not expire")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := store.SetDeviceOnline(ctx, deviceID, "node-a", "conn-a", time.Now().UTC(), time.Minute); !errors.Is(err, ErrAgentOwnershipLost) {
		t.Fatalf("presence after lease expiry: want ErrAgentOwnershipLost, got %v", err)
	}
	got, found, err := store.GetDevice(ctx, deviceID)
	if err != nil || !found || got.Connected {
		t.Fatalf("expired owner published presence: device=%+v found=%v err=%v", got, found, err)
	}
}

// Force ownership to move after the Redis transaction has read and WATCHed
// both keys but before EXEC. This deterministically exercises the exact race;
// a pre-check plus a device-only WATCH commits the stale presence here.
func TestRedisPresenceOwnerChangeAbortsAtomicWrite(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := NewRedisStateStore(rdb)
	ctx := context.Background()
	const deviceID = "atomic-presence-device"
	if err := store.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "node-a", "conn-a", time.Minute); err != nil {
		t.Fatal(err)
	}

	mutationEntered := make(chan struct{})
	allowCommit := make(chan struct{})
	writeDone := make(chan error, 1)
	var enterOnce sync.Once
	go func() {
		writeDone <- store.updateDeviceFieldOwnedBy(ctx, deviceID, "node-a:conn-a", func(dev *deviceRecord) bool {
			enterOnce.Do(func() {
				close(mutationEntered)
				<-allowCommit
			})
			dev.Connected = true
			dev.ConnectedNodeID = "node-a"
			dev.ConnectedConnID = "conn-a"
			return true
		})
	}()
	select {
	case <-mutationEntered:
	case <-time.After(time.Second):
		t.Fatal("presence transaction did not reach the forced race window")
	}
	if _, _, err := store.ClaimAgentOwnership(ctx, deviceID, "owner", "node-b", "conn-b", time.Minute); err != nil {
		t.Fatal(err)
	}
	close(allowCommit)
	select {
	case err := <-writeDone:
		if !errors.Is(err, ErrAgentOwnershipLost) {
			t.Fatalf("stale transaction: want ErrAgentOwnershipLost, got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("stale presence transaction did not settle")
	}
	if err := store.SetDeviceOnline(ctx, deviceID, "node-b", "conn-b", time.Now().UTC(), time.Minute); err != nil {
		t.Fatal(err)
	}
	got, found, err := store.GetDevice(ctx, deviceID)
	if err != nil || !found || got.ConnectedNodeID != "node-b" || got.ConnectedConnID != "conn-b" {
		t.Fatalf("replacement presence mismatch: device=%+v found=%v err=%v", got, found, err)
	}
}

// Connect setup must wait behind a live generation, but never forever and
// never uncancellably: the socket's read loop has not started yet, so nothing
// else can free this goroutine.
func TestConnectSetupLockIsBoundedAndCancellable(t *testing.T) {
	h := &Handler{done: make(chan struct{})}
	release, err := h.acquireAgentConnectLock(context.Background(), "busy-device")
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := h.acquireAgentConnectLock(ctx, "busy-device"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("contended acquire: want DeadlineExceeded, got %v", err)
	}
	if waited := time.Since(start); waited > time.Second {
		t.Fatalf("contended acquire waited %s; the budget was not honoured", waited)
	}

	// Shutdown must also free a waiter that is still parked.
	done := make(chan error, 1)
	go func() {
		_, waitErr := h.acquireAgentConnectLock(context.Background(), "busy-device")
		done <- waitErr
	}()
	time.Sleep(20 * time.Millisecond)
	close(h.done)
	select {
	case waitErr := <-done:
		if waitErr == nil {
			t.Fatal("waiter acquired the lock during shutdown")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter was not released by shutdown")
	}

	release()
	// The lock is reusable once released (refcount bookkeeping intact).
	h2 := &Handler{done: make(chan struct{})}
	again, err := h2.acquireAgentConnectLock(context.Background(), "busy-device")
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	again()
}

func TestAgentSetupAdmissionBoundsOwnerAndDevice(t *testing.T) {
	h := &Handler{}
	var releases []func()
	for i := 0; i < maxAgentSetupsPerDevice; i++ {
		release, ok := h.tryAcquireAgentSetupSlot("owner-a", "busy-device")
		if !ok {
			t.Fatalf("same-device setup %d rejected before bound", i)
		}
		releases = append(releases, release)
	}
	if release, ok := h.tryAcquireAgentSetupSlot("owner-a", "busy-device"); ok {
		release()
		t.Fatal("same-device setup waiter exceeded its bound")
	}

	for i := maxAgentSetupsPerDevice; i < maxAgentSetupsPerOwner; i++ {
		release, ok := h.tryAcquireAgentSetupSlot("owner-a", fmt.Sprintf("owner-device-%d", i))
		if !ok {
			t.Fatalf("owner setup %d rejected before bound", i)
		}
		releases = append(releases, release)
	}
	if release, ok := h.tryAcquireAgentSetupSlot("owner-a", "owner-overflow"); ok {
		release()
		t.Fatal("owner setup waiter exceeded its bound")
	}

	otherRelease, ok := h.tryAcquireAgentSetupSlot("owner-b", "other-owner-device")
	if !ok {
		t.Fatal("one owner's setup cap affected another owner")
	}
	otherRelease()

	// Release one of the two busy-device slots. Both the owner and device
	// counters must become available immediately, and release is idempotent.
	releases[0]()
	releases[0]()
	replacementRelease, ok := h.tryAcquireAgentSetupSlot("owner-a", "busy-device")
	if !ok {
		t.Fatal("released setup slot was not reusable")
	}
	replacementRelease()
	for _, release := range releases[1:] {
		release()
	}
	h.agentConnectMu.Lock()
	defer h.agentConnectMu.Unlock()
	if len(h.agentSetupByOwner) != 0 || len(h.agentSetupByDevice) != 0 {
		t.Fatalf("setup admission leaked counters: owners=%v devices=%v", h.agentSetupByOwner, h.agentSetupByDevice)
	}
}

// Every setup phase shares ONE deadline. A per-phase budget would let a
// contended device hold the handler for a multiple of the intended bound.
func TestConnectSetupPhasesShareOneDeadline(t *testing.T) {
	if agentConnectSetupBudget <= agentOwnershipFenceMaxHold {
		t.Fatalf("setup budget %s must exceed the worst legitimate fence hold %s",
			agentConnectSetupBudget, agentOwnershipFenceMaxHold)
	}

	connCtx, connCancel := context.WithCancel(context.Background())
	defer connCancel()
	setupCtx, setupCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer setupCancel()

	// Both the claim and the presence step derive from the shared deadline, so
	// the second phase inherits what the first already spent.
	phase1, cancel1 := mergeCancel(connCtx, setupCtx)
	<-phase1.Done()
	cancel1()

	phase2, cancel2 := mergeCancel(connCtx, setupCtx)
	defer cancel2()
	select {
	case <-phase2.Done():
	case <-time.After(time.Second):
		t.Fatal("a later setup phase got a fresh budget instead of the shared deadline")
	}

	// The connection's own lifetime still cancels the phase independently.
	freshSetup, freshCancel := context.WithTimeout(context.Background(), time.Minute)
	defer freshCancel()
	phase3, cancel3 := mergeCancel(connCtx, freshSetup)
	defer cancel3()
	connCancel()
	select {
	case <-phase3.Done():
	case <-time.After(time.Second):
		t.Fatal("closing the connection did not cancel its setup phase")
	}
}

func TestPresenceAndSetupBudgetsCoverMaintenanceStep(t *testing.T) {
	// Every progressing operation renews liveness when the debounce interval is
	// due before beginning its protected work. The TTL therefore covers that
	// interval plus one maximum operation; it must not be multiplied by the
	// admitted send queue depth.
	minimumPresence := presenceRenewInterval + agentOwnershipFenceMaxHold + presenceStoreTimeout
	if presenceTTL <= minimumPresence {
		t.Fatalf("presence TTL %s must exceed renewal interval + max fence hold + store margin %s", presenceTTL, minimumPresence)
	}
	minimumSetup := agentOwnershipFenceMaxHold + agentConnectPostFenceSetupMax
	if agentConnectSetupBudget <= minimumSetup {
		t.Fatalf("connect setup budget %s must exceed live-holder wait + bounded post-fence setup %s", agentConnectSetupBudget, minimumSetup)
	}
}

// A contended or timed-out presence fence is not evidence that this
// generation lost the device. Classifying it as ownership_lost closed the
// healthy reconnecting socket with a policy violation and made the client
// discard its sessions.
func TestPresenceFenceFailureClassification(t *testing.T) {
	cases := []struct {
		name  string
		err   error
		owner bool
		want  string
	}{
		{"store timeout while contended", context.DeadlineExceeded, false, "presence_unavailable"},
		{"store error", errors.New("redis unavailable"), false, "presence_unavailable"},
		{"error even if ownership reported true", context.Canceled, true, "presence_unavailable"},
		{"definite negative ownership answer", nil, false, "ownership_lost"},
		{"owner confirmed", nil, true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := presenceFenceFailureReason(tc.err, tc.owner); got != tc.want {
				t.Fatalf("presenceFenceFailureReason(%v, %v) = %q, want %q", tc.err, tc.owner, got, tc.want)
			}
		})
	}
}

func TestRejectedConnectionFinalizeNeverReadiesConnection(t *testing.T) {
	base := NewInMemoryStateStore()
	const deviceID = "rejected-presence-device"
	if err := base.SaveDevice(context.Background(), deviceRecord{DeviceID: deviceID, OwnerUID: "owner"}); err != nil {
		t.Fatal(err)
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{
		Store:  &rejectConnectionFinalizeStore{StateStore: base},
		NodeID: "rejected-presence-node",
	})
	_, wsBase, cleanup := startGatewayWSHarness(t, h)
	defer cleanup()

	conn := mustDialWS(t, wsBase+"/gateway/v1/agent/connect?device_id="+deviceID, "owner", "owner@example.test")
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := conn.ReadMessage(); err != nil {
		t.Fatalf("setup transport was not delivered before finalization: %v", err)
	}
	if _, _, err := conn.ReadMessage(); err == nil {
		t.Fatal("ownership-refused finalization left setup socket open")
	}
	h.mu.RLock()
	installed := h.agents[deviceID]
	h.mu.RUnlock()
	if installed != nil {
		t.Fatalf("ownership-refused finalization remained installed: %+v", installed)
	}
	waitUntil(t, 2*time.Second, func() bool {
		_, _, owned, err := base.GetAgentOwner(context.Background(), deviceID)
		return err == nil && !owned
	}, "ownership-refused finalization must release its durable owner")
	device, found, err := base.GetDevice(context.Background(), deviceID)
	if err != nil || !found || device.Connected {
		t.Fatalf("ownership-refused finalization published presence: device=%+v found=%v err=%v", device, found, err)
	}
}

func TestOwnershipFenceLossCancelsBlockedOutboundAndRemovesConnection(t *testing.T) {
	ctx := context.Background()
	base := NewInMemoryStateStore()
	const (
		deviceID  = "lost-fence-blocked-device"
		sessionID = "lost-fence-blocked-session"
		ownerUID  = "lost-fence-owner"
		nodeID    = "lost-fence-node"
		connID    = "lost-fence-old-conn"
	)
	if err := base.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := base.ClaimAgentOwnership(ctx, deviceID, ownerUID, nodeID, connID, time.Minute); err != nil {
		t.Fatal(err)
	}
	if created, err := base.CreateSession(ctx, &sessionState{
		SessionID: sessionID,
		DeviceID:  deviceID,
		OwnerUID:  ownerUID,
		Status:    "agent_acknowledged",
		Version:   1,
	}); err != nil || !created {
		t.Fatalf("create session: created=%v err=%v", created, err)
	}

	lease := newControllableAgentOwnershipFenceLease()
	store := &controllableAgentOwnershipFenceStore{StateStore: base, lease: lease}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: nodeID})
	t.Cleanup(h.Close)
	connCtx, cancelConn := context.WithCancel(context.Background())
	conn := &agentConn{
		deviceID:            deviceID,
		ownerUID:            ownerUID,
		connID:              connID,
		ctx:                 connCtx,
		cancel:              cancelConn,
		enforceOwnership:    true,
		lastLivenessRenewAt: time.Now().UTC(),
	}
	conn.ready.Store(true)
	h.mu.Lock()
	h.agents[deviceID] = conn
	h.agentConnCountByOwner[ownerUID] = 1
	h.mu.Unlock()

	writeEntered := make(chan struct{})
	h.agentWriteFn = func(got *agentConn, _ map[string]any) error {
		if got != conn {
			return errors.New("wrong connection written")
		}
		close(writeEntered)
		<-connCtx.Done()
		return connCtx.Err()
	}
	sendDone := make(chan error, 1)
	go func() {
		sendDone <- h.sendToAgentForSession(ctx, sessionID, map[string]any{"type": "session.message"})
	}()
	select {
	case <-writeEntered:
	case <-time.After(time.Second):
		t.Fatal("outbound write did not enter its fenced critical section")
	}

	lease.lose(ErrAgentOwnershipFenceLost)
	select {
	case <-connCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("lease loss did not cancel the holder connection")
	}
	select {
	case sendErr := <-sendDone:
		if sendErr == nil || isDefiniteRelayFailure(sendErr) || relayFailureCode(sendErr) != relayCodeAgentUnavailable {
			t.Fatalf("post-attempt lease loss must be ambiguous agent_unavailable, got %v", sendErr)
		}
	case <-time.After(time.Second):
		t.Fatal("blocked outbound send did not settle after lease loss")
	}

	h.mu.RLock()
	installed := h.agents[deviceID]
	h.mu.RUnlock()
	if installed != nil {
		t.Fatalf("lease-lost connection remained installed: %+v", installed)
	}
}

func TestSuccessfulOutboundWriteWithInvalidFenceReleaseIsAmbiguous(t *testing.T) {
	ctx := context.Background()
	base := NewInMemoryStateStore()
	const (
		deviceID  = "invalid-release-device"
		sessionID = "invalid-release-session"
		ownerUID  = "invalid-release-owner"
		nodeID    = "invalid-release-node"
		oldConnID = "invalid-release-old"
		newConnID = "invalid-release-new"
	)
	if err := base.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := base.ClaimAgentOwnership(ctx, deviceID, ownerUID, nodeID, oldConnID, time.Minute); err != nil {
		t.Fatal(err)
	}
	if created, err := base.CreateSession(ctx, &sessionState{
		SessionID: sessionID,
		DeviceID:  deviceID,
		OwnerUID:  ownerUID,
		Status:    "agent_acknowledged",
		Version:   1,
	}); err != nil || !created {
		t.Fatalf("create session: created=%v err=%v", created, err)
	}

	lease := newControllableAgentOwnershipFenceLease()
	lease.setReleaseResult(false, nil)
	store := &controllableAgentOwnershipFenceStore{StateStore: base, lease: lease}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: nodeID})
	t.Cleanup(h.Close)
	oldCtx, cancelOld := context.WithCancel(context.Background())
	oldConn := &agentConn{
		deviceID:            deviceID,
		ownerUID:            ownerUID,
		connID:              oldConnID,
		ctx:                 oldCtx,
		cancel:              cancelOld,
		enforceOwnership:    true,
		lastLivenessRenewAt: time.Now().UTC(),
	}
	oldConn.ready.Store(true)
	replacement := &agentConn{deviceID: deviceID, ownerUID: ownerUID, connID: newConnID}
	replacement.ready.Store(true)
	h.mu.Lock()
	h.agents[deviceID] = oldConn
	h.agentConnCountByOwner[ownerUID] = 1
	h.mu.Unlock()

	writes := 0
	h.agentWriteFn = func(got *agentConn, _ map[string]any) error {
		if got != oldConn {
			return errors.New("wrong connection written")
		}
		writes++
		if _, _, err := base.ClaimAgentOwnership(ctx, deviceID, ownerUID, nodeID, newConnID, time.Minute); err != nil {
			return err
		}
		h.mu.Lock()
		h.agents[deviceID] = replacement
		h.mu.Unlock()
		return nil
	}

	sendErr := h.sendToAgentForSession(ctx, sessionID, map[string]any{"type": "session.message"})
	if sendErr == nil || isDefiniteRelayFailure(sendErr) || relayFailureCode(sendErr) != relayCodeAgentUnavailable {
		t.Fatalf("successful write with invalid release must be ambiguous agent_unavailable, got %v", sendErr)
	}
	if writes != 1 {
		t.Fatalf("write attempts=%d, want 1", writes)
	}
	select {
	case <-oldCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("invalid release did not retire the stale connection")
	}
	h.mu.RLock()
	installed := h.agents[deviceID]
	h.mu.RUnlock()
	if installed != replacement {
		t.Fatalf("stale release disturbed replacement connection: got=%p want=%p", installed, replacement)
	}
	ownerNode, ownerConn, owned, err := base.GetAgentOwner(ctx, deviceID)
	if err != nil || !owned || ownerNode != nodeID || ownerConn != newConnID {
		t.Fatalf("stale release disturbed replacement owner: node=%q conn=%q owned=%v err=%v", ownerNode, ownerConn, owned, err)
	}
}

func TestStaleHandshakeAckCannotMutateAfterOwnerReplacement(t *testing.T) {
	ctx := context.Background()
	base := NewInMemoryStateStore()
	const (
		deviceID    = "stale-ack-device"
		sessionID   = "stale-ack-session"
		handshakeID = "stale-ack-handshake"
		ownerUID    = "stale-ack-owner"
		nodeID      = "stale-ack-node"
		oldConnID   = "stale-ack-old"
		newConnID   = "stale-ack-new"
	)
	if err := base.SaveDevice(ctx, deviceRecord{DeviceID: deviceID, OwnerUID: ownerUID}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := base.ClaimAgentOwnership(ctx, deviceID, ownerUID, nodeID, oldConnID, time.Minute); err != nil {
		t.Fatal(err)
	}
	if created, err := base.CreateSession(ctx, &sessionState{
		SessionID:   sessionID,
		DeviceID:    deviceID,
		OwnerUID:    ownerUID,
		HandshakeID: handshakeID,
		Status:      "pending_agent_ack",
		Version:     1,
	}); err != nil || !created {
		t.Fatalf("create session: created=%v err=%v", created, err)
	}

	updateEntered := make(chan struct{})
	allowUpdate := make(chan struct{})
	store := &controllableAgentOwnershipFenceStore{
		StateStore:    base,
		lease:         newControllableAgentOwnershipFenceLease(),
		updateEntered: updateEntered,
		allowUpdate:   allowUpdate,
	}
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{Store: store, NodeID: nodeID})
	t.Cleanup(h.Close)
	oldCtx, cancelOld := context.WithCancel(context.Background())
	oldConn := &agentConn{
		deviceID:            deviceID,
		ownerUID:            ownerUID,
		connID:              oldConnID,
		ctx:                 oldCtx,
		cancel:              cancelOld,
		enforceOwnership:    true,
		lastLivenessRenewAt: time.Now().UTC(),
	}
	oldConn.ready.Store(true)
	h.mu.Lock()
	h.agents[deviceID] = oldConn
	h.agentConnCountByOwner[ownerUID] = 1
	h.mu.Unlock()

	ackFrame := agentFrameJSON(t, map[string]any{
		"type":         "session.handshake.ack",
		"session_id":   sessionID,
		"handshake_id": handshakeID,
		"status":       "error",
		"error":        "stale generation must not persist this error",
	})
	ackDone := make(chan struct{})
	go func() {
		h.handleAgentFrame(ctx, deviceID, ackFrame, oldConn)
		close(ackDone)
	}()
	select {
	case <-updateEntered:
	case <-time.After(time.Second):
		t.Fatal("handshake ACK did not reach the fenced update")
	}
	if _, _, err := base.ClaimAgentOwnership(ctx, deviceID, ownerUID, nodeID, newConnID, time.Minute); err != nil {
		t.Fatal(err)
	}
	close(allowUpdate)
	select {
	case <-ackDone:
	case <-time.After(time.Second):
		t.Fatal("stale handshake ACK did not settle")
	}

	state, found, err := base.GetSession(ctx, sessionID)
	if err != nil || !found {
		t.Fatalf("get session: found=%v err=%v", found, err)
	}
	if state.Status != "pending_agent_ack" || state.LastError != "" || state.Version != 1 {
		t.Fatalf("stale handshake ACK mutated the session: %+v", state)
	}
	if events, err := base.ListSessionEvents(ctx, sessionID); err != nil || len(events) != 0 {
		t.Fatalf("stale handshake ACK appended an event: events=%d err=%v", len(events), err)
	}
	select {
	case <-oldCtx.Done():
	case <-time.After(time.Second):
		t.Fatal("owner-fenced handshake update did not retire the stale connection")
	}
	h.mu.RLock()
	installed := h.agents[deviceID]
	h.mu.RUnlock()
	if installed == oldConn {
		t.Fatal("stale handshake connection remained installed")
	}
	ownerNode, ownerConn, owned, err := base.GetAgentOwner(ctx, deviceID)
	if err != nil || !owned || ownerNode != nodeID || ownerConn != newConnID {
		t.Fatalf("stale ACK cleanup disturbed replacement owner: node=%q conn=%q owned=%v err=%v", ownerNode, ownerConn, owned, err)
	}
}
