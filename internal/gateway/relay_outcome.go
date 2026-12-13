package gateway

import (
	"errors"
	"fmt"
)

// relayFailure classifies why sendToAgentForSession could not confirm
// delivery of a frame to the device (Spec 57 review hardening round 2).
//
// Definite means the gateway can PROVE the device never saw the frame
// because no write or publish was ever attempted: the session record is
// gone, no agent connection is known, the bus owner lookup failed, the ACK
// subscription could not be set up, the bus reported zero subscribers, or
// the receiving node NACKed before attempting its own write.
//
// Everything else — a WebSocket write error, a bus publish error (including
// a partial in-memory fan-out, ErrMessageBusPartialDelivery), an ACK
// timeout, a remote write_failed NACK — is ambiguous: the frame may have
// reached the device. Only a Definite failure rolls back the seq and refunds
// usage; an ambiguous one keeps them and answers 202 `delivery_unconfirmed`,
// so a client retry cannot deliver the frame twice and every accepted POST
// still costs one message. Even on a Definite failure the idempotency key is
// released only when every refund is confirmed (review hardening round 3):
// a failed or skipped (ambiguous-reservation) refund keeps the guard so a
// retry answers 409 `duplicate_request` rather than charging again.
type relayFailure struct {
	Code     string // stable machine-readable code, e.g. agent_not_connected
	Definite bool   // true only when no write/publish was attempted
	Cause    error
}

func (e *relayFailure) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("%s: %v", e.Code, e.Cause)
	}
	return e.Code
}

func (e *relayFailure) Unwrap() error { return e.Cause }

// relayDefinite builds a failure that proves non-delivery.
func relayDefinite(code string, cause error) error {
	return &relayFailure{Code: code, Definite: true, Cause: cause}
}

// relayAmbiguous builds a failure after a write/publish was attempted.
func relayAmbiguous(code string, cause error) error {
	return &relayFailure{Code: code, Definite: false, Cause: cause}
}

// isDefiniteRelayFailure reports whether err proves the device never saw
// the frame. Unknown error types are treated as ambiguous (conservative:
// keep the charge and the reservation).
func isDefiniteRelayFailure(err error) bool {
	var rf *relayFailure
	if errors.As(err, &rf) {
		return rf.Definite
	}
	return false
}

// relayFailureCode extracts the stable code from a relay error ("" when the
// error is not a relayFailure).
func relayFailureCode(err error) string {
	var rf *relayFailure
	if errors.As(err, &rf) {
		return rf.Code
	}
	return ""
}

// Relay failure codes shared by the local and cross-node paths.
const (
	relayCodeSessionNotFound    = "session_not_found"
	relayCodeSessionNotReady    = "session_not_ready"
	relayCodeAgentNotConnected  = "agent_not_connected"
	relayCodeAgentUnavailable   = "agent_unavailable" // local WebSocket write failed (ambiguous)
	relayCodeOwnerUnknown       = "agent_owner_unknown"
	relayCodeMarshalFailed      = "marshal_failed"
	relayCodeAckSubscribeFailed = "agent_relay_ack_subscribe_failed"
	relayCodeRelayNoSubscribers = "agent_relay_no_subscribers"
	relayCodeRelayPublishFailed = "agent_relay_failed"
	relayCodeRelayNack          = "agent_relay_nack"
	relayCodeRelayTimeout       = "agent_relay_timeout"
	relayNackNoLongerOwner      = "no_longer_owner"
	relayNackInvalidPayload     = "invalid_payload"
	relayNackWriteFailed        = "write_failed"
	relayNackBackpressure       = "relay_backpressure"
	relayNackAgentNotConnected  = relayCodeAgentNotConnected
)

// relayNackIsDefinite reports whether a NACK reason from the receiving node
// proves it never attempted a write. Unknown reasons are ambiguous.
func relayNackIsDefinite(ack AgentRelayAckMessage) bool {
	if ack.NotAttempted {
		return true
	}
	switch ack.Error {
	case relayNackAgentNotConnected, relayNackNoLongerOwner, relayNackInvalidPayload, relayNackBackpressure:
		return true
	}
	return false
}
