package gateway

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

const (
	maxDeviceStreamsPerUID = 8
	maxDeviceStreamsGlobal = 512
)

// reserveDeviceStream is called after beginSSEWork. Its context is the
// handler's lifecycle context, independent of any one HTTP connection.
func (h *Handler) reserveDeviceStream(lifecycleCtx context.Context, uid string) func() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.deviceStreamsByUID[uid] >= maxDeviceStreamsPerUID || h.deviceStreamCount >= maxDeviceStreamsGlobal {
		return nil
	}
	h.deviceStreamsByUID[uid]++
	h.deviceStreamCount++
	if h.deviceStreamCount == 1 {
		h.deviceBusCtx, h.deviceBusCancel = context.WithCancel(lifecycleCtx)
		// The worker reads the latest context. Rapid disconnects and
		// reconnects need at most one queued wakeup, even during setup.
		select {
		case h.deviceBusWake <- struct{}{}:
		default:
		}
	}
	return sync.OnceFunc(func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.deviceStreamsByUID[uid]--
		if h.deviceStreamsByUID[uid] == 0 {
			delete(h.deviceStreamsByUID, uid)
		}
		h.deviceStreamCount--
		if h.deviceStreamCount == 0 {
			h.deviceBusCancel()
			h.deviceBusCtx, h.deviceBusCancel = nil, nil
		}
	})
}

// runDeviceEventSubscriber serializes subscription setup, delivery and teardown.
// The shared bus carries wakeups only. Every stream re-reads its own visible
// devices and grants, including during a bus outage via its heartbeat.
func (h *Handler) runDeviceEventSubscriber(lifecycleCtx context.Context) {
	for {
		select {
		case <-lifecycleCtx.Done():
			return
		case <-h.deviceBusWake:
		}
		h.mu.RLock()
		ctx := h.deviceBusCtx
		h.mu.RUnlock()
		for ctx != nil && ctx.Err() == nil {
			h.forwardDeviceEvents(ctx)
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
		}
	}
}

func (h *Handler) forwardDeviceEvents(ctx context.Context) {
	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	events := make(chan struct{}, 1)
	unsubscribe, err := h.bus.SubscribeDeviceEvents(subCtx, events)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("device-events: bus subscription failed, retrying", "err", err)
		}
		return
	}
	defer unsubscribe()
	// Refresh after confirmation to cover changes since the initial snapshot.
	h.wakeDeviceStreams()
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-events:
			if !ok {
				return
			}
			h.wakeDeviceStreams()
		}
	}
}

// Never re-publish bus wakeups. Only local producers publish.
func (h *Handler) wakeDeviceStreams() {
	h.mu.Lock()
	ch := h.deviceStateNotify
	h.deviceStateNotify = make(chan struct{})
	h.mu.Unlock()
	close(ch)
}
