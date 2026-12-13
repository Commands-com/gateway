package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// subscribeConfirmTimeout is the maximum time to wait for Redis to confirm a
// pub/sub subscription. This prevents blocking indefinitely when Redis is
// degraded or unreachable and contexts lack their own deadline.
const subscribeConfirmTimeout = 5 * time.Second

// Redis pub/sub channel prefixes (using ~ separator consistent with store keys).
const (
	rBusSessEvent     = "bus~sess~"          // bus~sess~{sessionID}
	rBusTunnelReq     = "bus~treq~"          // bus~treq~{routeID}
	rBusTunnelResp    = "bus~tresp~"         // bus~tresp~{requestID}
	rBusDeviceEvt     = "bus~devevt"         // broadcast channel (no key suffix)
	rBusAgentRelay    = "bus~agentrelay~"    // bus~agentrelay~{nodeID}
	rBusAgentRelayAck = "bus~agentrelayack~" // bus~agentrelayack~{relayID}
	rBusAgentEvict    = "bus~agentevict"     // broadcast channel for agent eviction
)

// RedisMessageBus implements MessageBus using Redis PUBLISH/SUBSCRIBE for
// cross-node message delivery.
type RedisMessageBus struct {
	rdb          *redis.Client
	publishRDB   *redis.Client
	subscribeRDB *redis.Client

	mu         sync.Mutex
	closed     bool
	closedCh   chan struct{}
	closeOnce  sync.Once
	subWG      sync.WaitGroup
	activeSubs map[*redisBusSubscription]struct{}
	// Track active subscriptions so we can report subscriber count
	// for tunnel requests (PUBLISH returns receiver count).
	tunnelReqSubs map[string]int // routeID → local subscriber count
}

type redisBusSubscription struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	sub    *redis.PubSub
	closed bool
}

type contextClosingConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *contextClosingConn) Close() error {
	var err error
	c.once.Do(func() {
		close(c.done)
		err = c.Conn.Close()
	})
	return err
}

func newSubscriptionRedisClient(base *redis.Client) *redis.Client {
	if base == nil {
		return nil
	}
	opts := *base.Options()
	if opts.MaxRetries == 0 {
		opts.MaxRetries = -1
	}
	opts.ContextTimeoutEnabled = true
	baseDialer := opts.Dialer
	if baseDialer == nil {
		dialer := &net.Dialer{Timeout: opts.DialTimeout}
		baseDialer = dialer.DialContext
	}
	opts.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := baseDialer(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		wrapped := &contextClosingConn{Conn: conn, done: make(chan struct{})}
		go func() {
			select {
			case <-ctx.Done():
				_ = wrapped.Close()
			case <-wrapped.done:
			}
		}()
		return wrapped, nil
	}
	return redis.NewClient(&opts)
}

func (s *redisBusSubscription) bind(sub *redis.PubSub) {
	if s == nil {
		if sub != nil {
			_ = sub.Close()
		}
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		if sub != nil {
			_ = sub.Close()
		}
		return
	}
	s.sub = sub
	s.mu.Unlock()
}

func (s *redisBusSubscription) close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.cancel()
	sub := s.sub
	s.sub = nil
	s.mu.Unlock()
	if sub != nil {
		_ = sub.Close()
	}
}

// beginSubscription admits Redis confirmation setup and the eventual delivery
// callback as one lifecycle unit. Close cancels ctx and waits for finish.
func (b *RedisMessageBus) beginSubscription(parent context.Context) (ctx context.Context, handle *redisBusSubscription, finish func(), admitted bool) {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	handle = &redisBusSubscription{cancel: cancel}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		cancel()
		return nil, nil, nil, false
	}
	b.subWG.Add(1)
	b.activeSubs[handle] = struct{}{}
	b.mu.Unlock()

	var once sync.Once
	finish = func() {
		once.Do(func() {
			handle.close()
			b.mu.Lock()
			delete(b.activeSubs, handle)
			b.mu.Unlock()
			b.subWG.Done()
		})
	}
	return ctx, handle, finish, true
}

// NewRedisMessageBus creates a MessageBus backed by Redis pub/sub.
func NewRedisMessageBus(rdb *redis.Client) *RedisMessageBus {
	return &RedisMessageBus{
		rdb:           rdb,
		publishRDB:    newNonRetryingRedisClient(rdb),
		subscribeRDB:  newSubscriptionRedisClient(rdb),
		closedCh:      make(chan struct{}),
		activeSubs:    make(map[*redisBusSubscription]struct{}),
		tunnelReqSubs: make(map[string]int),
	}
}

// waitForSubscription waits for Redis to confirm a pub/sub subscription,
// enforcing a bounded timeout so degraded Redis cannot block callers
// indefinitely when the parent context has no deadline.
func waitForSubscription(ctx context.Context, sub *redis.PubSub) error {
	confirmCtx, cancel := context.WithTimeout(ctx, subscribeConfirmTimeout)
	defer cancel()
	_, err := sub.Receive(confirmCtx)
	return err
}

// PublishSessionEvent publishes a session event to the Redis pub/sub channel.
func (b *RedisMessageBus) PublishSessionEvent(ctx context.Context, sessionID string, event sessionEvent) error {
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	return b.rdb.Publish(ctx, rBusSessEvent+sessionID, data).Err()
}

// SubscribeSessionEvents subscribes to session events for a specific session
// via Redis pub/sub. Events are delivered to the provided channel.
func (b *RedisMessageBus) SubscribeSessionEvents(ctx context.Context, sessionID string, ch chan<- sessionEvent) (func(), error) {
	subCtx, subHandle, finish, admitted := b.beginSubscription(ctx)
	if !admitted {
		return nil, fmt.Errorf("bus: closed")
	}
	channel := rBusSessEvent + sessionID
	sub := b.subscribeRDB.Subscribe(subCtx, channel)
	subHandle.bind(sub)

	// Wait for subscription confirmation before returning so that callers
	// can rely on the subscription being active immediately after this call.
	if err := waitForSubscription(subCtx, sub); err != nil {
		_ = sub.Close()
		finish()
		return nil, fmt.Errorf("bus: session subscribe confirmation failed: %w", err)
	}

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			finish()
		})
	}

	go func() {
		defer unsub()
		msgCh := sub.Channel(redis.WithChannelSize(agentRelayQueueDepth))
		for {
			select {
			case <-subCtx.Done():
				return
			case <-b.closedCh:
				return
			case msg, ok := <-msgCh:
				if !ok {
					return
				}
				var event sessionEvent
				if err := json.Unmarshal([]byte(msg.Payload), &event); err != nil {
					slog.Warn("bus: unmarshal session event failed", "channel", channel, "err", err)
					continue
				}
				select {
				case ch <- event:
				case <-subCtx.Done():
					return
				case <-b.closedCh:
					return
				}
			}
		}
	}()

	return unsub, nil
}

// PublishTunnelRequest publishes a tunnel request. Returns
// ErrMessageBusNoSubscribers if Redis PUBLISH reports zero receivers.
func (b *RedisMessageBus) PublishTunnelRequest(ctx context.Context, routeID string, req TunnelRequestMessage) error {
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	result, err := b.publishRDB.Publish(ctx, rBusTunnelReq+routeID, data).Result()
	if err != nil {
		// PUBLISH may have reached subscribers even when its integer reply was
		// lost. The non-retrying client prevents a duplicate publish; callers
		// keep waiting for the original request's response.
		return fmt.Errorf("%w: redis tunnel publish outcome unknown: %v", ErrMessageBusPartialDelivery, err)
	}
	if result == 0 {
		return ErrMessageBusNoSubscribers
	}
	return nil
}

// SubscribeTunnelRequests subscribes to tunnel requests for a specific route.
func (b *RedisMessageBus) SubscribeTunnelRequests(ctx context.Context, routeID string, ch chan<- TunnelRequestMessage) (func(), error) {
	subCtx, subHandle, finish, admitted := b.beginSubscription(ctx)
	if !admitted {
		return nil, fmt.Errorf("bus: closed")
	}
	channel := rBusTunnelReq + routeID
	sub := b.subscribeRDB.Subscribe(subCtx, channel)
	subHandle.bind(sub)

	// Wait for subscription confirmation before returning so that ingress
	// traffic sent immediately after route activation is not lost.
	if err := waitForSubscription(subCtx, sub); err != nil {
		_ = sub.Close()
		finish()
		return nil, fmt.Errorf("bus: tunnel request subscribe confirmation failed: %w", err)
	}

	b.mu.Lock()
	b.tunnelReqSubs[routeID]++
	b.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			subHandle.close()
			b.mu.Lock()
			b.tunnelReqSubs[routeID]--
			if b.tunnelReqSubs[routeID] <= 0 {
				delete(b.tunnelReqSubs, routeID)
			}
			b.mu.Unlock()
			finish()
		})
	}

	go func() {
		defer unsub()
		msgCh := sub.Channel()
		for {
			select {
			case <-subCtx.Done():
				return
			case <-b.closedCh:
				return
			case msg, ok := <-msgCh:
				if !ok {
					return
				}
				var req TunnelRequestMessage
				if err := json.Unmarshal([]byte(msg.Payload), &req); err != nil {
					slog.Warn("bus: unmarshal tunnel request failed", "channel", channel, "err", err)
					continue
				}
				select {
				case ch <- req:
				case <-subCtx.Done():
					return
				case <-b.closedCh:
					return
				}
			}
		}
	}()

	return unsub, nil
}

// PublishTunnelResponse publishes a tunnel response.
func (b *RedisMessageBus) PublishTunnelResponse(ctx context.Context, requestID string, resp TunnelResponseMessage) error {
	data, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	return b.rdb.Publish(ctx, rBusTunnelResp+requestID, data).Err()
}

// SubscribeTunnelResponses subscribes to tunnel responses for a specific request ID.
// Responses use non-blocking delivery — if the channel is full the message is dropped.
func (b *RedisMessageBus) SubscribeTunnelResponses(ctx context.Context, requestID string, ch chan<- TunnelResponseMessage) (func(), error) {
	subCtx, subHandle, finish, admitted := b.beginSubscription(ctx)
	if !admitted {
		return nil, fmt.Errorf("bus: closed")
	}
	channel := rBusTunnelResp + requestID
	sub := b.subscribeRDB.Subscribe(subCtx, channel)
	subHandle.bind(sub)

	// Wait for subscription confirmation before returning.
	if err := waitForSubscription(subCtx, sub); err != nil {
		_ = sub.Close()
		finish()
		return nil, fmt.Errorf("bus: tunnel response subscribe confirmation failed: %w", err)
	}

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			finish()
		})
	}

	go func() {
		defer unsub()
		msgCh := sub.Channel()
		for {
			select {
			case <-subCtx.Done():
				return
			case <-b.closedCh:
				return
			case msg, ok := <-msgCh:
				if !ok {
					return
				}
				var resp TunnelResponseMessage
				if err := json.Unmarshal([]byte(msg.Payload), &resp); err != nil {
					slog.Warn("bus: unmarshal tunnel response failed", "channel", channel, "err", err)
					continue
				}
				// Non-blocking send, matching in-memory behavior.
				select {
				case ch <- resp:
				default:
				}
			}
		}
	}()

	return unsub, nil
}

// PublishDeviceEvent broadcasts a device state change notification.
func (b *RedisMessageBus) PublishDeviceEvent(ctx context.Context) error {
	return b.rdb.Publish(ctx, rBusDeviceEvt, "1").Err()
}

// SubscribeDeviceEvents subscribes to device state change broadcasts.
func (b *RedisMessageBus) SubscribeDeviceEvents(ctx context.Context, ch chan<- struct{}) (func(), error) {
	subCtx, subHandle, finish, admitted := b.beginSubscription(ctx)
	if !admitted {
		return nil, fmt.Errorf("bus: closed")
	}
	sub := b.subscribeRDB.Subscribe(subCtx, rBusDeviceEvt)
	subHandle.bind(sub)

	// Wait for subscription confirmation before returning.
	if err := waitForSubscription(subCtx, sub); err != nil {
		_ = sub.Close()
		finish()
		return nil, fmt.Errorf("bus: device event subscribe confirmation failed: %w", err)
	}

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			finish()
		})
	}

	go func() {
		defer unsub()
		msgCh := sub.Channel()
		for {
			select {
			case <-subCtx.Done():
				return
			case <-b.closedCh:
				return
			case _, ok := <-msgCh:
				if !ok {
					return
				}
				// Non-blocking broadcast, matching in-memory behavior.
				select {
				case ch <- struct{}{}:
				default:
				}
			}
		}
	}()

	return unsub, nil
}

// PublishAgentRelay publishes an agent relay message to the owning node's
// dedicated channel so only the lease-holding node receives the traffic.
func (b *RedisMessageBus) PublishAgentRelay(ctx context.Context, targetNodeID string, msg AgentRelayMessage) error {
	if len(msg.Payload) > maxAgentRelayPayloadBytes {
		return ErrMessageBusBackpressure
	}
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if len(data) > maxAgentRelayBusEnvelopeBytes {
		return ErrMessageBusBackpressure
	}
	result, err := b.publishRDB.Publish(ctx, rBusAgentRelay+targetNodeID, data).Result()
	if err != nil {
		// PUBLISH may already have delivered before its integer reply was lost.
		// The dedicated non-retrying client guarantees this process issues the
		// command once; receiver-side RelayID dedup is the second line of defense.
		return fmt.Errorf("%w: redis agent relay publish outcome unknown: %v", ErrMessageBusPartialDelivery, err)
	}
	if result == 0 {
		return ErrMessageBusNoSubscribers
	}
	return nil
}

// SubscribeAgentRelay subscribes to agent relay messages destined for this
// node using a direct channel subscription (bus~agentrelay~{nodeID}).
func (b *RedisMessageBus) SubscribeAgentRelay(ctx context.Context, nodeID string, ch chan<- AgentRelayMessage) (func(), error) {
	subCtx, subHandle, finish, admitted := b.beginSubscription(ctx)
	if !admitted {
		return nil, fmt.Errorf("bus: closed")
	}
	// Subscribe to this node's dedicated relay channel instead of a wildcard
	// pattern so only frames routed to this node are received.
	sub := b.subscribeRDB.Subscribe(subCtx, rBusAgentRelay+nodeID)
	subHandle.bind(sub)

	if err := waitForSubscription(subCtx, sub); err != nil {
		_ = sub.Close()
		finish()
		return nil, fmt.Errorf("bus: agent relay subscribe confirmation failed: %w", err)
	}

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			finish()
		})
	}

	go func() {
		defer unsub()
		// Each queued entry may contain a near-max encrypted frame. Keep the
		// go-redis internal buffer as small as the bounded gateway queue.
		msgCh := sub.Channel(redis.WithChannelSize(agentRelayQueueDepth))
		for {
			select {
			case <-subCtx.Done():
				return
			case <-b.closedCh:
				return
			case msg, ok := <-msgCh:
				if !ok {
					return
				}
				if len(msg.Payload) > maxAgentRelayBusEnvelopeBytes {
					slog.Warn("bus: oversized agent relay dropped", "channel", msg.Channel, "bytes", len(msg.Payload))
					continue
				}
				var relayMsg AgentRelayMessage
				if err := json.Unmarshal([]byte(msg.Payload), &relayMsg); err != nil {
					slog.Warn("bus: unmarshal agent relay failed", "channel", msg.Channel, "err", err)
					continue
				}
				if len(relayMsg.Payload) > maxAgentRelayPayloadBytes {
					slog.Warn("bus: oversized decoded agent relay dropped", "channel", msg.Channel, "bytes", len(relayMsg.Payload))
					continue
				}
				select {
				case ch <- relayMsg:
				case <-subCtx.Done():
					return
				case <-b.closedCh:
					return
				}
			}
		}
	}()

	return unsub, nil
}

// PublishAgentRelayAck publishes a relay delivery ACK/NACK keyed by relayID.
func (b *RedisMessageBus) PublishAgentRelayAck(ctx context.Context, relayID string, ack AgentRelayAckMessage) error {
	data, err := json.Marshal(ack)
	if err != nil {
		return err
	}
	return b.rdb.Publish(ctx, rBusAgentRelayAck+relayID, data).Err()
}

// SubscribeAgentRelayAck subscribes to relay ACK messages for a specific
// relay ID. The subscription is ephemeral and used to wait for delivery
// confirmation from the receiving node.
func (b *RedisMessageBus) SubscribeAgentRelayAck(ctx context.Context, relayID string, ch chan<- AgentRelayAckMessage) (func(), error) {
	subCtx, subHandle, finish, admitted := b.beginSubscription(ctx)
	if !admitted {
		return nil, fmt.Errorf("bus: closed")
	}
	channel := rBusAgentRelayAck + relayID
	sub := b.subscribeRDB.Subscribe(subCtx, channel)
	subHandle.bind(sub)

	if err := waitForSubscription(subCtx, sub); err != nil {
		_ = sub.Close()
		finish()
		return nil, fmt.Errorf("bus: agent relay ack subscribe confirmation failed: %w", err)
	}

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			finish()
		})
	}

	go func() {
		defer unsub()
		msgCh := sub.Channel()
		for {
			select {
			case <-subCtx.Done():
				return
			case <-b.closedCh:
				return
			case msg, ok := <-msgCh:
				if !ok {
					return
				}
				var ackMsg AgentRelayAckMessage
				if err := json.Unmarshal([]byte(msg.Payload), &ackMsg); err != nil {
					slog.Warn("bus: unmarshal agent relay ack failed", "channel", channel, "err", err)
					continue
				}
				// Non-blocking send, matching tunnel response behavior.
				select {
				case ch <- ackMsg:
				default:
				}
			}
		}
	}()

	return unsub, nil
}

// PublishAgentEvict broadcasts an agent eviction message so other nodes
// close their stale connection for the device.
func (b *RedisMessageBus) PublishAgentEvict(ctx context.Context, msg AgentEvictMessage) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return b.rdb.Publish(ctx, rBusAgentEvict, data).Err()
}

// SubscribeAgentEvict subscribes to the agent eviction broadcast channel.
func (b *RedisMessageBus) SubscribeAgentEvict(ctx context.Context, ch chan<- AgentEvictMessage) (func(), error) {
	subCtx, subHandle, finish, admitted := b.beginSubscription(ctx)
	if !admitted {
		return nil, fmt.Errorf("bus: closed")
	}
	sub := b.subscribeRDB.Subscribe(subCtx, rBusAgentEvict)
	subHandle.bind(sub)

	if err := waitForSubscription(subCtx, sub); err != nil {
		_ = sub.Close()
		finish()
		return nil, fmt.Errorf("bus: agent evict subscribe confirmation failed: %w", err)
	}

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			finish()
		})
	}

	go func() {
		defer unsub()
		msgCh := sub.Channel()
		for {
			select {
			case <-subCtx.Done():
				return
			case <-b.closedCh:
				return
			case msg, ok := <-msgCh:
				if !ok {
					return
				}
				var evictMsg AgentEvictMessage
				if err := json.Unmarshal([]byte(msg.Payload), &evictMsg); err != nil {
					slog.Warn("bus: unmarshal agent evict failed", "err", err)
					continue
				}
				select {
				case ch <- evictMsg:
				default:
				}
			}
		}
	}()

	return unsub, nil
}

// Close stops all active subscriptions. Safe to call multiple times.
func (b *RedisMessageBus) Close() {
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closed = true
		close(b.closedCh)
		active := make([]*redisBusSubscription, 0, len(b.activeSubs))
		for sub := range b.activeSubs {
			active = append(active, sub)
		}
		b.mu.Unlock()
		if b.subscribeRDB != nil {
			_ = b.subscribeRDB.Close()
		}
		for _, sub := range active {
			sub.close()
		}
		b.subWG.Wait()
		if b.publishRDB != nil {
			_ = b.publishRDB.Close()
		}
	})
}
