package gateway

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"oss-commands-gateway/internal/config"
)

type blockFirstFenceCleanupUntilContext struct {
	script  *redis.Script
	entered chan struct{}
	release <-chan struct{}
	once    sync.Once
}

func (*blockFirstFenceCleanupUntilContext) DialHook(next redis.DialHook) redis.DialHook {
	return next
}

func (*blockFirstFenceCleanupUntilContext) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func (h *blockFirstFenceCleanupUntilContext) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		args := cmd.Args()
		if len(args) >= 2 {
			scriptID := fmt.Sprint(args[1])
			if scriptID == h.script.Hash() {
				blocked := false
				h.once.Do(func() {
					blocked = true
					close(h.entered)
				})
				if blocked {
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-h.release:
						return next(ctx, cmd)
					}
				}
			}
		}
		return next(ctx, cmd)
	}
}

func TestRedisFenceWaitCancellationDoesNotRunDetachedCleanupInline(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	store.agentFenceRetryDelay = 5 * time.Millisecond
	const deviceID = "fence-wait-manual-cancel"
	holder, err := store.acquireRedisAgentFence(context.Background(), deviceID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = holder.Release() }()

	releaseCleanup := make(chan struct{})
	defer close(releaseCleanup)
	store.agentFenceRDB.AddHook(&blockFirstFenceCleanupUntilContext{
		script:  luaCancelAgentFenceAcquire,
		entered: make(chan struct{}),
		release: releaseCleanup,
	})
	callerCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, acquireErr := store.acquireRedisAgentFence(callerCtx, deviceID)
		done <- acquireErr
	}()

	registryKey := rKeyAgentFenceRegistry + deviceID
	deadline := time.Now().Add(time.Second)
	for {
		if fields := rdb.HLen(context.Background(), registryKey).Val(); fields >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("contending fence attempt was not registered")
		}
		time.Sleep(time.Millisecond)
	}
	started := time.Now()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled waiter returned %v", err)
		}
		if elapsed := time.Since(started); elapsed > 250*time.Millisecond {
			t.Fatalf("wait cancellation ran detached registry cleanup inline: %s", elapsed)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("fence waiter ignored caller cancellation during registry cleanup")
	}
}

func TestRedisFenceSynchronousCleanupTracksManualCallerCancellation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		script *redis.Script
		call   func(context.Context, *RedisStateStore) error
	}{
		{
			name:   "granted-fence",
			script: luaCancelAgentFenceAcquire,
			call: func(ctx context.Context, store *RedisStateStore) error {
				if err := store.reserveAgentFenceCancelSlot(context.Background()); err != nil {
					return err
				}
				_, err := store.cancelAmbiguousAgentFenceAcquireReserved(
					ctx,
					rKeyAgentFence+"manual-cancel",
					rKeyAgentFenceRegistry+"manual-cancel",
					"manual-cancel-token",
					time.Minute,
					time.Millisecond,
				)
				return err
			},
		},
		{
			name:   "claim-intent",
			script: luaReleaseAgentFenceIntent,
			call: func(ctx context.Context, store *RedisStateStore) error {
				if err := store.reserveAgentFenceCancelSlot(context.Background()); err != nil {
					return err
				}
				_, err := store.cancelAgentFenceIntentReserved(
					ctx,
					rKeyAgentFenceIntent+"manual-cancel",
					"manual-cancel-token",
					time.Minute,
					time.Millisecond,
					false,
				)
				return err
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rdb := newTestRedisClient(t)
			store := newTestRedisStateStore(t, rdb)
			hook := &blockFirstFenceCleanupUntilContext{script: tc.script, entered: make(chan struct{})}
			store.agentFenceRDB.AddHook(hook)

			callerCtx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() { done <- tc.call(callerCtx, store) }()
			select {
			case <-hook.entered:
			case <-time.After(time.Second):
				t.Fatal("cleanup command did not start")
			}
			started := time.Now()
			cancel()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("cancelled cleanup unexpectedly confirmed synchronously")
				}
				if elapsed := time.Since(started); elapsed > 250*time.Millisecond {
					t.Fatalf("cleanup outlived manual caller cancellation: %s", elapsed)
				}
			case <-time.After(300 * time.Millisecond):
				t.Fatal("cleanup ignored manual caller cancellation")
			}
		})
	}
}

func TestRedisSessionMutationOutcomeReadbackSurvivesSpentCallerContext(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := newTestRedisStateStore(t, rdb)
	const sessionID = "session-outcome-caller-deadline"
	if created, err := store.CreateSession(context.Background(), &sessionState{
		SessionID: sessionID,
		DeviceID:  "session-outcome-device",
		Status:    "agent_acknowledged",
		Version:   1,
	}); err != nil || !created {
		t.Fatalf("create session: created=%v err=%v", created, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store.agentFenceRDB.AddHook(&injectedRedisReplyLoss{script: luaUpdateSessionFenced, after: cancel})
	updated, err := store.UpdateSession(ctx, sessionID, func(sess *sessionState) error {
		sess.LastError = "committed-but-reply-lost"
		return nil
	})
	if err != nil || updated == nil || updated.LastError != "committed-but-reply-lost" {
		t.Fatalf("detached exact readback did not recover commit: updated=%+v err=%v", updated, err)
	}
}

func TestPinnedUsageBundleRemainsRefundableAcrossClockDayChange(t *testing.T) {
	for _, backend := range []string{"memory", "redis"} {
		t.Run(backend, func(t *testing.T) {
			var rdb *redis.Client
			if backend == "redis" {
				rdb = newTestRedisClient(t)
			}
			svc := newUsageService(&config.Config{}, rdb, nil)
			t.Cleanup(svc.Close)
			chargedAt := time.Date(2026, 8, 30, 23, 59, 59, 0, time.UTC)
			svc.now = func() time.Time {
				return chargedAt.Add(2 * time.Second)
			}
			const userID = "pinned-usage-day-user"
			message, _, err := svc.tryConsumeMessageAt(context.Background(), userID, 1, 0, "pinned-day:m", chargedAt)
			if err != nil {
				t.Fatalf("reserve message: %v", err)
			}
			payload, _, err := svc.tryConsumeAttachmentBytesAt(context.Background(), userID, 64, 0, "pinned-day:b", chargedAt)
			if err != nil {
				t.Fatalf("reserve bytes: %v", err)
			}
			if message.Day != usageDay(chargedAt) || payload.Day != message.Day {
				t.Fatalf("one request split across charge days: message=%+v bytes=%+v", message, payload)
			}
			if err := svc.refundUsage(context.Background(), message, payload); err != nil {
				t.Fatalf("refund pinned bundle after clock crossed midnight: %v", err)
			}
			if backend == "redis" {
				if got := rdb.Get(context.Background(), usageDailyKey(userID, message.Day)).Val(); got != "0" {
					t.Fatalf("message meter after refund = %q, want 0", got)
				}
				if got := rdb.Get(context.Background(), usageAttachmentDailyKey(userID, message.Day)).Val(); got != "0" {
					t.Fatalf("byte meter after refund = %q, want 0", got)
				}
			}
		})
	}
}
