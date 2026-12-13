package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"

	"oss-commands-gateway/internal/config"
)

func TestShareGrantStoresRejectCJSONUnsafePersistedIntegers(t *testing.T) {
	runForEachStore(t, "UnsafeGrantInteger", func(t *testing.T, store StateStore) {
		grant := &shareGrant{
			GrantID:              "grant-unsafe-integer",
			DeviceID:             "device-a",
			OwnerUID:             "owner-a",
			GranteeEmail:         "guest@example.com",
			Role:                 "collaborator",
			Status:               "pending",
			InviteTokenExpiresAt: 1000,
			GrantExpiresAt:       maxShareGrantCJSONInteger + 1,
			CreatedAt:            10,
			UpdatedAt:            10,
		}
		if err := store.SaveShareGrant(context.Background(), grant); err == nil {
			t.Fatal("SaveShareGrant accepted an integer that Redis cjson cannot round-trip exactly")
		}
		if _, created, err := store.CreateShareGrantIfAbsent(context.Background(), grant, 10); err == nil || created {
			t.Fatalf("CreateShareGrantIfAbsent accepted an unsafe integer: created=%v err=%v", created, err)
		}
	})
}

func TestRedisAcceptShareInviteRejectsUnsafeLegacyGrantWithoutMutation(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := NewRedisStateStore(rdb)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	const (
		grantID   = "grant-legacy-unsafe-integer"
		tokenHash = "legacy-unsafe-token"
	)
	grant := &shareGrant{
		GrantID:              grantID,
		DeviceID:             "device-a",
		OwnerUID:             "owner-a",
		GranteeEmail:         "guest@example.com",
		Role:                 "collaborator",
		Status:               "pending",
		InviteTokenHash:      tokenHash,
		InviteTokenExpiresAt: 1000,
		GrantExpiresAt:       math.MaxInt64,
		CreatedAt:            10,
		UpdatedAt:            10,
	}
	raw, err := json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	if err := rdb.Set(ctx, rKeyGrant+grantID, raw, 0).Err(); err != nil {
		t.Fatal(err)
	}
	if err := rdb.Set(ctx, rKeyInviteMap+tokenHash, grantID, 0).Err(); err != nil {
		t.Fatal(err)
	}

	if accepted, err := store.AcceptShareInviteAtomic(ctx, tokenHash, "guest-uid", "guest@example.com", "", 20); !errors.Is(err, ErrInviteGrantInvalid) || accepted != nil {
		t.Fatalf("unsafe legacy grant was accepted: grant=%+v err=%v", accepted, err)
	}
	gotRaw, err := rdb.Get(ctx, rKeyGrant+grantID).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotRaw, raw) {
		t.Fatalf("failed acceptance mutated the unsafe grant: got=%s want=%s", gotRaw, raw)
	}
	if mapped, err := rdb.Get(ctx, rKeyInviteMap+tokenHash).Result(); err != nil || mapped != grantID {
		t.Fatalf("failed acceptance consumed the invite mapping: mapped=%q err=%v", mapped, err)
	}
	if indexed, err := rdb.SIsMember(ctx, rKeyGrantGranteeIdx+"guest-uid", grantID).Result(); err != nil || indexed {
		t.Fatalf("failed acceptance added the grantee index: indexed=%v err=%v", indexed, err)
	}
}

func TestRedisInvalidGrantCannotBeRecoveredAsSuccessfulAcceptance(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := NewRedisStateStore(rdb)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	const (
		grantID   = "grant-invalid-recovery"
		tokenHash = "invalid-recovery-token"
	)
	grant := &shareGrant{
		GrantID:              grantID,
		DeviceID:             "device-a",
		OwnerUID:             "owner-a",
		GranteeUID:           "guest-uid",
		GranteeEmail:         "guest@example.com",
		Role:                 "collaborator",
		Status:               "active",
		InviteTokenHash:      tokenHash,
		InviteTokenExpiresAt: 1000,
		GrantExpiresAt:       math.MaxInt64,
		AcceptedAt:           20,
		CreatedAt:            10,
		UpdatedAt:            20,
	}
	raw, err := json.Marshal(grant)
	if err != nil {
		t.Fatal(err)
	}
	if err := rdb.Set(ctx, rKeyGrant+grantID, raw, 0).Err(); err != nil {
		t.Fatal(err)
	}
	if err := rdb.Set(ctx, rKeyInviteMap+tokenHash, grantID, 0).Err(); err != nil {
		t.Fatal(err)
	}

	accepted, err := store.AcceptShareInviteAtomic(ctx, tokenHash, "guest-uid", "guest@example.com", "", 20)
	if !errors.Is(err, ErrInviteGrantInvalid) || accepted != nil {
		t.Fatalf("deterministic validation was recovered as success: grant=%+v err=%v", accepted, err)
	}
	gotRaw, err := rdb.Get(ctx, rKeyGrant+grantID).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotRaw, raw) {
		t.Fatalf("failed acceptance mutated the invalid active grant: got=%s want=%s", gotRaw, raw)
	}
	if mapped, err := rdb.Get(ctx, rKeyInviteMap+tokenHash).Result(); err != nil || mapped != grantID {
		t.Fatalf("failed acceptance consumed the stale invite mapping: mapped=%q err=%v", mapped, err)
	}
}

func TestRedisRevokeCleansCJSONRoundedLegacyGrant(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := NewRedisStateStore(rdb)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	const grantID = "grant-cjson-rounded-cleanup"
	raw := []byte(`{"grantId":"grant-cjson-rounded-cleanup","deviceId":"device-a","ownerUid":"owner1","granteeUid":"guest-uid","granteeEmail":"guest@example.com","role":"collaborator","status":"active","inviteTokenHash":"token-hash","inviteTokenExpiresAt":1000,"grantExpiresAt":9.2233720368548e+18,"acceptedAt":20,"createdAt":10,"updatedAt":20}`)
	if err := rdb.Set(ctx, rKeyGrant+grantID, raw, 0).Err(); err != nil {
		t.Fatal(err)
	}
	if err := rdb.SAdd(ctx, rKeyGrantDevIdx+"device-a", grantID).Err(); err != nil {
		t.Fatal(err)
	}
	if err := rdb.SAdd(ctx, rKeyGrantDevAllIdx+"device-a", grantID).Err(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.GetShareGrant(ctx, grantID); err == nil {
		t.Fatal("fixture must be unreadable through the strict access-control path")
	}

	h := NewHandlerWithOptions(&config.Config{
		FrontendURL:   "https://frontend.example",
		StateBackend:  config.StateBackendRedis,
		PublicBaseURL: "http://localhost:8080",
	}, HandlerOptions{Store: store})
	app := newGatewayTestApp(h)
	resp := mustDoJSON(t, app, "POST", "/gateway/v1/shares/grants/"+grantID+"/revoke", nil, "owner1", "owner@example.com", fiber.StatusOK)
	if resp["status"] != "revoked" {
		t.Fatalf("unexpected revoke response: %v", resp)
	}

	persisted, found, err := store.GetShareGrant(ctx, grantID)
	if err != nil || !found || persisted.Status != "revoked" || persisted.GrantExpiresAt != 0 {
		t.Fatalf("rounded legacy grant was not cleaned: grant=%+v found=%v err=%v", persisted, found, err)
	}
	if indexed, err := rdb.SIsMember(ctx, rKeyGrantDevIdx+"device-a", grantID).Result(); err != nil || indexed {
		t.Fatalf("revoked legacy grant remains in the active index: indexed=%v err=%v", indexed, err)
	}
}

func TestRedisRevocationDecoderRejectsMalformedAuthorizationFieldsWithoutMutation(t *testing.T) {
	tests := []struct {
		name     string
		fragment string
	}{
		{name: "duplicate owner", fragment: `"ownerUid":7,"ownerUid":"attacker"`},
		{name: "case-alias owner", fragment: `"OwnerUid":7,"ownerUid":"attacker"`},
		{name: "duplicate grantee", fragment: `"granteeUid":7,"granteeUid":"attacker"`},
		{name: "duplicate status", fragment: `"status":7,"status":"active"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rdb := newTestRedisClient(t)
			store := NewRedisStateStore(rdb)
			t.Cleanup(func() { _ = store.Close() })
			ctx := context.Background()
			grantID := "grant-malformed-auth-" + strings.ReplaceAll(tt.name, " ", "-")
			raw := []byte(fmt.Sprintf(`{"grantId":%q,"deviceId":"device-a",%s,"granteeEmail":"guest@example.com","role":"collaborator","inviteTokenHash":"token-hash","inviteTokenExpiresAt":1000,"grantExpiresAt":9.2233720368548e+18,"acceptedAt":20,"createdAt":10,"updatedAt":20}`, grantID, tt.fragment))
			if err := rdb.Set(ctx, rKeyGrant+grantID, raw, 0).Err(); err != nil {
				t.Fatal(err)
			}
			if err := rdb.SAdd(ctx, rKeyGrantDevIdx+"device-a", grantID).Err(); err != nil {
				t.Fatal(err)
			}

			if grant, found, err := store.GetShareGrantForRevocation(ctx, grantID); !errors.Is(err, ErrInviteGrantInvalid) || found || grant != nil {
				t.Fatalf("malformed authorization field was accepted: grant=%+v found=%v err=%v", grant, found, err)
			}
			gotRaw, err := rdb.Get(ctx, rKeyGrant+grantID).Bytes()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotRaw, raw) {
				t.Fatalf("failed cleanup read mutated malformed grant: got=%s want=%s", gotRaw, raw)
			}
			if indexed, err := rdb.SIsMember(ctx, rKeyGrantDevIdx+"device-a", grantID).Result(); err != nil || !indexed {
				t.Fatalf("failed cleanup read mutated active index: indexed=%v err=%v", indexed, err)
			}
		})
	}
}

func TestRedisAcceptShareInvitePreservesLargestExactCJSONInteger(t *testing.T) {
	rdb := newTestRedisClient(t)
	store := NewRedisStateStore(rdb)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	const (
		grantID   = "grant-largest-exact-integer"
		tokenHash = "largest-exact-token"
	)
	grant := &shareGrant{
		GrantID:              grantID,
		DeviceID:             "device-a",
		OwnerUID:             "owner-a",
		GranteeEmail:         "guest@example.com",
		Role:                 "collaborator",
		Status:               "pending",
		InviteTokenHash:      tokenHash,
		InviteTokenExpiresAt: 1000,
		GrantExpiresAt:       maxShareGrantCJSONInteger,
		CreatedAt:            10,
		UpdatedAt:            10,
	}
	if err := store.SaveShareGrant(ctx, grant); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveInviteGrantMapping(ctx, tokenHash, grantID); err != nil {
		t.Fatal(err)
	}

	accepted, err := store.AcceptShareInviteAtomic(ctx, tokenHash, "guest-uid", "guest@example.com", "", 20)
	if err != nil || accepted == nil {
		t.Fatalf("accept exact-boundary grant: grant=%+v err=%v", accepted, err)
	}
	if accepted.GrantExpiresAt != maxShareGrantCJSONInteger {
		t.Fatalf("accept rounded grant expiry: got=%d want=%d", accepted.GrantExpiresAt, maxShareGrantCJSONInteger)
	}
	persisted, found, err := store.GetShareGrant(ctx, grantID)
	if err != nil || !found || persisted.GrantExpiresAt != maxShareGrantCJSONInteger {
		t.Fatalf("persisted exact-boundary grant mismatch: grant=%+v found=%v err=%v", persisted, found, err)
	}
}
