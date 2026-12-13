package gateway

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// AgentRelayMessage carries a session frame destined for an agent connected
// on a different node. It is published to a device-keyed bus channel and
// consumed by the node that owns the agent WebSocket.
type AgentRelayMessage struct {
	DeviceID  string `json:"device_id"`
	SessionID string `json:"session_id"`
	Payload   []byte `json:"payload"`  // JSON-encoded session frame
	RelayID   string `json:"relay_id"` // unique ID for ACK correlation
}

// AgentRelayAckMessage is sent back from the receiving node to confirm
// (or deny) delivery of a relayed session frame.
type AgentRelayAckMessage struct {
	RelayID string `json:"relay_id"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	// NotAttempted is set on a NACK when the receiving node never tried to
	// write the frame to the agent connection (not connected, no longer the
	// owner, undecodable payload). The sender treats such a NACK as a
	// definite non-delivery; any other failure is ambiguous. Older nodes
	// omit it, which the sender reads as "unknown" (ambiguous).
	NotAttempted bool `json:"not_attempted,omitempty"`
}

// AgentEvictMessage tells a node to close its local agent connection for the
// given device because another node has taken ownership. The ConnID field
// allows the receiving node to verify it should only evict the matching
// connection (prevents races where the eviction arrives after a re-connect
// on the same node).
type AgentEvictMessage struct {
	DeviceID    string `json:"device_id"`
	EvictConnID string `json:"evict_conn_id"` // connID to evict (empty = evict any)
	NewNodeID   string `json:"new_node_id"`   // node that took ownership
	NewConnID   string `json:"new_conn_id"`   // new connection ID
}

type TunnelRequestMessage struct {
	RequestID       string
	RouteID         string
	ActivationToken string
	Method          string
	Scheme          string
	Host            string
	ExternalURL     string
	RawTarget       string
	RawTargetBase64 string
	Path            string
	Query           string
	Headers         [][]string
	BodyBase64      string
	DeadlineMS      int
	ReceivedAt      time.Time
}

type TunnelResponseMessage struct {
	RequestID  string
	RouteID    string
	Status     int
	Headers    [][]string
	BodyBase64 string
}

type MessageBus interface {
	PublishSessionEvent(ctx context.Context, sessionID string, event sessionEvent) error
	SubscribeSessionEvents(ctx context.Context, sessionID string, ch chan<- sessionEvent) (unsubscribe func(), err error)

	PublishTunnelRequest(ctx context.Context, routeID string, req TunnelRequestMessage) error
	SubscribeTunnelRequests(ctx context.Context, routeID string, ch chan<- TunnelRequestMessage) (unsubscribe func(), err error)

	PublishTunnelResponse(ctx context.Context, requestID string, resp TunnelResponseMessage) error
	SubscribeTunnelResponses(ctx context.Context, requestID string, ch chan<- TunnelResponseMessage) (unsubscribe func(), err error)

	// PublishDeviceEvent broadcasts a device state change (connect/disconnect)
	// so all nodes can wake their device SSE streams.
	PublishDeviceEvent(ctx context.Context) error
	SubscribeDeviceEvents(ctx context.Context, ch chan<- struct{}) (unsubscribe func(), err error)

	// PublishAgentRelay sends a session frame to the owning node for a device.
	// The targetNodeID routes the message to the specific node's channel so
	// only the lease-holding node receives the relay traffic.
	PublishAgentRelay(ctx context.Context, targetNodeID string, msg AgentRelayMessage) error
	// SubscribeAgentRelay subscribes to agent relay messages destined for this
	// node. The nodeID parameter determines the subscription channel.
	SubscribeAgentRelay(ctx context.Context, nodeID string, ch chan<- AgentRelayMessage) (unsubscribe func(), err error)

	// PublishAgentRelayAck sends a delivery acknowledgement back to the
	// node that published the relay message. The relayID correlates the
	// ACK with the original relay request.
	PublishAgentRelayAck(ctx context.Context, relayID string, ack AgentRelayAckMessage) error
	// SubscribeAgentRelayAck subscribes to relay ACK messages for a
	// specific relay ID. Used by the publishing node to wait for delivery
	// confirmation before reporting success to the caller.
	SubscribeAgentRelayAck(ctx context.Context, relayID string, ch chan<- AgentRelayAckMessage) (unsubscribe func(), err error)

	// PublishAgentEvict tells other nodes to close their local agent
	// connection for a device because this node is taking ownership.
	PublishAgentEvict(ctx context.Context, msg AgentEvictMessage) error
	// SubscribeAgentEvict subscribes to agent eviction messages. Each node
	// checks whether it holds the connection being evicted.
	SubscribeAgentEvict(ctx context.Context, ch chan<- AgentEvictMessage) (unsubscribe func(), err error)
}

var (
	ErrMessageBusNoSubscribers = errors.New("message_bus_no_subscribers")
	ErrMessageBusBackpressure  = errors.New("message_bus_backpressure")
	// ErrMessageBusPartialDelivery is returned when a publish reached at
	// least one subscriber before the context expired (review hardening
	// round 3). Unlike ErrMessageBusBackpressure it does NOT prove
	// non-delivery: the frame may already be on its way to the device, so
	// relay callers must classify it as ambiguous.
	ErrMessageBusPartialDelivery = errors.New("message_bus_partial_delivery")
)

type InMemoryMessageBus struct {
	mu sync.RWMutex

	sessionSubs   map[string]map[chan<- sessionEvent]struct{}
	tunnelReq     map[string]map[chan<- TunnelRequestMessage]struct{}
	tunnelResp    map[string]map[chan<- TunnelResponseMessage]struct{}
	deviceSubs    map[chan<- struct{}]struct{}
	agentRelay    map[string]map[chan<- AgentRelayMessage]struct{}    // keyed by nodeID
	agentRelayAck map[string]map[chan<- AgentRelayAckMessage]struct{} // keyed by relayID
	agentEvict    map[chan<- AgentEvictMessage]struct{}
}

func NewInMemoryMessageBus() *InMemoryMessageBus {
	return &InMemoryMessageBus{
		sessionSubs:   make(map[string]map[chan<- sessionEvent]struct{}),
		tunnelReq:     make(map[string]map[chan<- TunnelRequestMessage]struct{}),
		tunnelResp:    make(map[string]map[chan<- TunnelResponseMessage]struct{}),
		deviceSubs:    make(map[chan<- struct{}]struct{}),
		agentRelay:    make(map[string]map[chan<- AgentRelayMessage]struct{}),
		agentRelayAck: make(map[string]map[chan<- AgentRelayAckMessage]struct{}),
		agentEvict:    make(map[chan<- AgentEvictMessage]struct{}),
	}
}

func (b *InMemoryMessageBus) PublishSessionEvent(ctx context.Context, sessionID string, event sessionEvent) error {
	subs := b.snapshotSessionSubs(sessionID)
	if ctx == nil {
		ctx = context.Background()
	}
	for _, ch := range subs {
		select {
		case ch <- event:
		case <-ctx.Done():
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("%w: %v", ErrMessageBusBackpressure, err)
			}
			return ErrMessageBusBackpressure
		}
	}
	return nil
}

func (b *InMemoryMessageBus) SubscribeSessionEvents(ctx context.Context, sessionID string, ch chan<- sessionEvent) (func(), error) {
	return b.subscribeSession(ctx, sessionID, ch), nil
}

func (b *InMemoryMessageBus) PublishTunnelRequest(ctx context.Context, routeID string, req TunnelRequestMessage) error {
	subs := b.snapshotTunnelReqSubs(routeID)
	if len(subs) == 0 {
		return ErrMessageBusNoSubscribers
	}
	if ctx == nil {
		ctx = context.Background()
	}
	delivered := 0
	for _, ch := range subs {
		select {
		case ch <- req:
			delivered++
		case <-ctx.Done():
			if delivered > 0 {
				return fmt.Errorf("%w: %d of %d subscribers reached: %v", ErrMessageBusPartialDelivery, delivered, len(subs), ctx.Err())
			}
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("%w: %v", ErrMessageBusBackpressure, err)
			}
			return ErrMessageBusBackpressure
		}
	}
	return nil
}

func (b *InMemoryMessageBus) SubscribeTunnelRequests(ctx context.Context, routeID string, ch chan<- TunnelRequestMessage) (func(), error) {
	return b.subscribeTunnelReq(ctx, routeID, ch), nil
}

func (b *InMemoryMessageBus) PublishTunnelResponse(_ context.Context, requestID string, resp TunnelResponseMessage) error {
	subs := b.snapshotTunnelRespSubs(requestID)
	for _, ch := range subs {
		select {
		case ch <- resp:
		default:
		}
	}
	return nil
}

func (b *InMemoryMessageBus) SubscribeTunnelResponses(ctx context.Context, requestID string, ch chan<- TunnelResponseMessage) (func(), error) {
	return b.subscribeTunnelResp(ctx, requestID, ch), nil
}

func (b *InMemoryMessageBus) PublishDeviceEvent(_ context.Context) error {
	b.mu.RLock()
	subs := make([]chan<- struct{}, 0, len(b.deviceSubs))
	for ch := range b.deviceSubs {
		subs = append(subs, ch)
	}
	b.mu.RUnlock()
	for _, ch := range subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	return nil
}

func (b *InMemoryMessageBus) SubscribeDeviceEvents(ctx context.Context, ch chan<- struct{}) (func(), error) {
	b.mu.Lock()
	b.deviceSubs[ch] = struct{}{}
	b.mu.Unlock()
	unsub := b.makeUnsubscribe(ctx, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		delete(b.deviceSubs, ch)
	})
	return unsub, nil
}

func (b *InMemoryMessageBus) subscribeSession(ctx context.Context, sessionID string, ch chan<- sessionEvent) func() {
	b.mu.Lock()
	if _, ok := b.sessionSubs[sessionID]; !ok {
		b.sessionSubs[sessionID] = make(map[chan<- sessionEvent]struct{})
	}
	b.sessionSubs[sessionID][ch] = struct{}{}
	b.mu.Unlock()
	return b.makeUnsubscribe(ctx, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if subs, ok := b.sessionSubs[sessionID]; ok {
			delete(subs, ch)
			if len(subs) == 0 {
				delete(b.sessionSubs, sessionID)
			}
		}
	})
}

func (b *InMemoryMessageBus) subscribeTunnelReq(ctx context.Context, routeID string, ch chan<- TunnelRequestMessage) func() {
	b.mu.Lock()
	if _, ok := b.tunnelReq[routeID]; !ok {
		b.tunnelReq[routeID] = make(map[chan<- TunnelRequestMessage]struct{})
	}
	b.tunnelReq[routeID][ch] = struct{}{}
	b.mu.Unlock()
	return b.makeUnsubscribe(ctx, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if subs, ok := b.tunnelReq[routeID]; ok {
			delete(subs, ch)
			if len(subs) == 0 {
				delete(b.tunnelReq, routeID)
			}
		}
	})
}

func (b *InMemoryMessageBus) subscribeTunnelResp(ctx context.Context, requestID string, ch chan<- TunnelResponseMessage) func() {
	b.mu.Lock()
	if _, ok := b.tunnelResp[requestID]; !ok {
		b.tunnelResp[requestID] = make(map[chan<- TunnelResponseMessage]struct{})
	}
	b.tunnelResp[requestID][ch] = struct{}{}
	b.mu.Unlock()
	return b.makeUnsubscribe(ctx, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if subs, ok := b.tunnelResp[requestID]; ok {
			delete(subs, ch)
			if len(subs) == 0 {
				delete(b.tunnelResp, requestID)
			}
		}
	})
}

func (b *InMemoryMessageBus) makeUnsubscribe(ctx context.Context, unsubscribe func()) func() {
	var once sync.Once
	// context.Background/TODO have a nil Done channel. Starting a goroutine
	// that receives from it leaks that goroutine forever; several handler-level
	// subscriptions intentionally use Background and are released explicitly
	// during shutdown instead.
	if ctx != nil && ctx.Done() != nil {
		done := ctx.Done()
		go func() {
			<-done
			once.Do(unsubscribe)
		}()
	}
	return func() {
		once.Do(unsubscribe)
	}
}

func (b *InMemoryMessageBus) snapshotSessionSubs(sessionID string) []chan<- sessionEvent {
	b.mu.RLock()
	defer b.mu.RUnlock()
	subs := b.sessionSubs[sessionID]
	out := make([]chan<- sessionEvent, 0, len(subs))
	for ch := range subs {
		out = append(out, ch)
	}
	return out
}

func (b *InMemoryMessageBus) snapshotTunnelReqSubs(routeID string) []chan<- TunnelRequestMessage {
	b.mu.RLock()
	defer b.mu.RUnlock()
	subs := b.tunnelReq[routeID]
	out := make([]chan<- TunnelRequestMessage, 0, len(subs))
	for ch := range subs {
		out = append(out, ch)
	}
	return out
}

func (b *InMemoryMessageBus) snapshotTunnelRespSubs(requestID string) []chan<- TunnelResponseMessage {
	b.mu.RLock()
	defer b.mu.RUnlock()
	subs := b.tunnelResp[requestID]
	out := make([]chan<- TunnelResponseMessage, 0, len(subs))
	for ch := range subs {
		out = append(out, ch)
	}
	return out
}

func (b *InMemoryMessageBus) PublishAgentRelay(ctx context.Context, targetNodeID string, msg AgentRelayMessage) error {
	if len(msg.Payload) > maxAgentRelayPayloadBytes {
		return ErrMessageBusBackpressure
	}
	b.mu.RLock()
	subs := b.agentRelay[targetNodeID]
	targets := make([]chan<- AgentRelayMessage, 0, len(subs))
	for ch := range subs {
		targets = append(targets, ch)
	}
	b.mu.RUnlock()
	if len(targets) == 0 {
		return ErrMessageBusNoSubscribers
	}
	if ctx == nil {
		ctx = context.Background()
	}
	delivered := 0
	for _, ch := range targets {
		select {
		case ch <- msg:
			delivered++
		case <-ctx.Done():
			if delivered > 0 {
				// Some subscriber already has the frame: the sender can
				// no longer prove the device never saw it.
				return fmt.Errorf("%w: %d of %d subscribers reached: %v", ErrMessageBusPartialDelivery, delivered, len(targets), ctx.Err())
			}
			return ErrMessageBusBackpressure
		}
	}
	return nil
}

func (b *InMemoryMessageBus) SubscribeAgentRelay(ctx context.Context, nodeID string, ch chan<- AgentRelayMessage) (func(), error) {
	// In the in-memory bus, nodeID is used as the subscription key since
	// all devices are local. For Redis, the subscription channel would
	// be keyed per-device.
	b.mu.Lock()
	if _, ok := b.agentRelay[nodeID]; !ok {
		b.agentRelay[nodeID] = make(map[chan<- AgentRelayMessage]struct{})
	}
	b.agentRelay[nodeID][ch] = struct{}{}
	b.mu.Unlock()
	return b.makeUnsubscribe(ctx, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if subs, ok := b.agentRelay[nodeID]; ok {
			delete(subs, ch)
			if len(subs) == 0 {
				delete(b.agentRelay, nodeID)
			}
		}
	}), nil
}

func (b *InMemoryMessageBus) PublishAgentRelayAck(_ context.Context, relayID string, ack AgentRelayAckMessage) error {
	b.mu.RLock()
	subs := b.agentRelayAck[relayID]
	targets := make([]chan<- AgentRelayAckMessage, 0, len(subs))
	for ch := range subs {
		targets = append(targets, ch)
	}
	b.mu.RUnlock()
	for _, ch := range targets {
		select {
		case ch <- ack:
		default:
		}
	}
	return nil
}

func (b *InMemoryMessageBus) SubscribeAgentRelayAck(ctx context.Context, relayID string, ch chan<- AgentRelayAckMessage) (func(), error) {
	b.mu.Lock()
	if _, ok := b.agentRelayAck[relayID]; !ok {
		b.agentRelayAck[relayID] = make(map[chan<- AgentRelayAckMessage]struct{})
	}
	b.agentRelayAck[relayID][ch] = struct{}{}
	b.mu.Unlock()
	return b.makeUnsubscribe(ctx, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if subs, ok := b.agentRelayAck[relayID]; ok {
			delete(subs, ch)
			if len(subs) == 0 {
				delete(b.agentRelayAck, relayID)
			}
		}
	}), nil
}

func (b *InMemoryMessageBus) PublishAgentEvict(_ context.Context, msg AgentEvictMessage) error {
	b.mu.RLock()
	subs := make([]chan<- AgentEvictMessage, 0, len(b.agentEvict))
	for ch := range b.agentEvict {
		subs = append(subs, ch)
	}
	b.mu.RUnlock()
	for _, ch := range subs {
		select {
		case ch <- msg:
		default:
		}
	}
	return nil
}

func (b *InMemoryMessageBus) SubscribeAgentEvict(ctx context.Context, ch chan<- AgentEvictMessage) (func(), error) {
	b.mu.Lock()
	b.agentEvict[ch] = struct{}{}
	b.mu.Unlock()
	return b.makeUnsubscribe(ctx, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		delete(b.agentEvict, ch)
	}), nil
}
