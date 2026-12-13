package gateway

import (
	"errors"
	"sync"
)

var (
	errSeqReplay   = errors.New("replay_detected")
	errSeqGap      = errors.New("unexpected_seq")
	errSeqConflict = errors.New("seq_payload_conflict")
)

// sessionRelayGate is an admitted, in-flight client-to-agent relay. Admission
// is non-blocking: no waiter retains a body, idempotency reservation, or
// usage charge behind a slow local write or remote ACK.
type sessionRelayGate struct {
	deviceID string
	ownerUID string
	bytes    int64
}

// tryAcquireSessionRelayGate reserves one per-session slot plus bounded
// device/owner/global count and byte budgets. Callers invoke it before any
// idempotency or usage reservation; overlap is answered synchronously.
func (h *Handler) tryAcquireSessionRelayGate(sessionID, deviceID, ownerUID string, payloadBytes int64) (func(), bool) {
	if h == nil || sessionID == "" || deviceID == "" || ownerUID == "" || payloadBytes < 0 {
		return nil, false
	}
	h.mu.Lock()
	if _, busy := h.relayGates[sessionID]; busy ||
		h.relayCountByDevice[deviceID] >= maxRelayInflightPerDevice ||
		h.relayCountByOwner[ownerUID] >= maxRelayInflightPerOwner ||
		len(h.relayGates) >= maxRelayInflightGlobal ||
		h.relayBytesByDevice[deviceID]+payloadBytes > maxRelayBytesPerDevice ||
		h.relayBytesByOwner[ownerUID]+payloadBytes > maxRelayBytesPerOwner ||
		h.relayBytesTotal+payloadBytes > maxRelayBytesGlobal {
		h.mu.Unlock()
		return nil, false
	}
	gate := &sessionRelayGate{deviceID: deviceID, ownerUID: ownerUID, bytes: payloadBytes}
	h.relayGates[sessionID] = gate
	h.relayCountByDevice[deviceID]++
	h.relayCountByOwner[ownerUID]++
	h.relayBytesByDevice[deviceID] += payloadBytes
	h.relayBytesByOwner[ownerUID] += payloadBytes
	h.relayBytesTotal += payloadBytes
	h.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			h.mu.Lock()
			if h.relayGates[sessionID] == gate {
				delete(h.relayGates, sessionID)
				decrementRelayCount(h.relayCountByDevice, deviceID)
				decrementRelayCount(h.relayCountByOwner, ownerUID)
				decrementRelayBytes(h.relayBytesByDevice, deviceID, payloadBytes)
				decrementRelayBytes(h.relayBytesByOwner, ownerUID, payloadBytes)
				h.relayBytesTotal -= payloadBytes
				if h.relayBytesTotal < 0 {
					h.relayBytesTotal = 0
				}
			}
			h.mu.Unlock()
		})
	}, true
}

func decrementRelayCount(values map[string]int, key string) {
	if values[key] <= 1 {
		delete(values, key)
	} else {
		values[key]--
	}
}

func decrementRelayBytes(values map[string]int64, key string, n int64) {
	if values[key] <= n {
		delete(values, key)
	} else {
		values[key] -= n
	}
}
