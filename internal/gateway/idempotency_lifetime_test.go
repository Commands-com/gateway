package gateway

import (
	"context"
	"testing"
	"time"

	"oss-commands-gateway/internal/config"
)

type idempotencyTTLCaptureStore struct {
	StateStore
	ttl time.Duration
}

func (s *idempotencyTTLCaptureStore) ReserveIdempotencyAttempt(
	_ context.Context,
	_, attempt string,
	ttl time.Duration,
) (bool, string, error) {
	s.ttl = ttl
	return true, attempt, nil
}

func TestActiveIdempotencyArtifactsHonorRelayLifetimeMinimum(t *testing.T) {
	minimum := time.Duration(config.MinimumIdempotencyTTLSeconds) * time.Second
	store := &idempotencyTTLCaptureStore{StateStore: NewInMemoryStateStore()}
	h := &Handler{
		cfg:          &config.Config{IdempotencyTTLSeconds: 1, RetainedGuardTTLSeconds: 1},
		store:        store,
		attemptNonce: func() string { return "attempt" },
	}

	reserved, attempt, err := h.reserveIdempotencyAttempt(context.Background(), "session", "requester", "key")
	if err != nil || !reserved || attempt != "attempt" {
		t.Fatalf("reserve: reserved=%v attempt=%q err=%v", reserved, attempt, err)
	}
	if store.ttl != minimum {
		t.Fatalf("idempotency guard TTL = %s, want %s", store.ttl, minimum)
	}
	if got := h.retainedGuardTTL(); got != minimum {
		t.Fatalf("retained guard TTL = %s, want %s", got, minimum)
	}

	usage := &usageService{cfg: &config.Config{IdempotencyTTLSeconds: 1}}
	if got := usage.reservationTokenTTLSeconds(); got != int64(config.MinimumIdempotencyTTLSeconds) {
		t.Fatalf("usage token TTL = %d, want %d", got, config.MinimumIdempotencyTTLSeconds)
	}
}
