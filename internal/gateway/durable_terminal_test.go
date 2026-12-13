package gateway

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"oss-commands-gateway/internal/config"
)

// One row per table. Query deliberately returns a stale secondary index image.
type terminalDynamo struct {
	rows           map[string]map[string]types.AttributeValue
	index          map[string]types.AttributeValue
	unavailable    bool
	loseRouteReply bool
}

func (db *terminalDynamo) PutItem(_ context.Context, in *dynamodb.PutItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error) {
	if db.unavailable {
		return nil, errors.New("synthetic store failure")
	}
	table := aws.ToString(in.TableName)
	old := db.rows[table]
	status, _ := old["status"].(*types.AttributeValueMemberS)
	switch aws.ToString(in.ConditionExpression) {
	case "attribute_not_exists(#status) OR #status = :pending":
		if status != nil && status.Value != in.ExpressionAttributeValues[":pending"].(*types.AttributeValueMemberS).Value {
			return nil, &types.ConditionalCheckFailedException{}
		}
	case "(attribute_not_exists(#status) OR #status <> :revoked) AND (attribute_not_exists(#version) OR #version < :next)":
		if status != nil && status.Value == in.ExpressionAttributeValues[":revoked"].(*types.AttributeValueMemberS).Value {
			return nil, &types.ConditionalCheckFailedException{}
		}
		if stored, ok := old["version"].(*types.AttributeValueMemberN); ok {
			prior, err := strconv.ParseInt(stored.Value, 10, 64)
			if err != nil {
				return nil, err
			}
			next, err := strconv.ParseInt(in.ExpressionAttributeValues[":next"].(*types.AttributeValueMemberN).Value, 10, 64)
			if err != nil {
				return nil, err
			}
			if prior >= next {
				return nil, &types.ConditionalCheckFailedException{}
			}
		}
	}
	db.rows[table] = in.Item
	if table == "routes" && db.loseRouteReply {
		db.loseRouteReply = false
		db.unavailable = true
		return nil, context.DeadlineExceeded
	}
	return &dynamodb.PutItemOutput{}, nil
}

func (db *terminalDynamo) Scan(_ context.Context, in *dynamodb.ScanInput, _ ...func(*dynamodb.Options)) (*dynamodb.ScanOutput, error) {
	if !aws.ToBool(in.ConsistentRead) {
		return nil, errors.New("scan must be consistent")
	}
	out := &dynamodb.ScanOutput{}
	if row := db.rows[aws.ToString(in.TableName)]; row != nil {
		out.Items = append(out.Items, row)
	}
	return out, nil
}
func (db *terminalDynamo) Query(context.Context, *dynamodb.QueryInput, ...func(*dynamodb.Options)) (*dynamodb.QueryOutput, error) {
	out := &dynamodb.QueryOutput{}
	if db.index != nil {
		out.Items = append(out.Items, db.index)
	}
	return out, nil
}
func (db *terminalDynamo) GetItem(_ context.Context, in *dynamodb.GetItemInput, _ ...func(*dynamodb.Options)) (*dynamodb.GetItemOutput, error) {
	if !aws.ToBool(in.ConsistentRead) {
		return nil, errors.New("base read must be consistent")
	}
	return &dynamodb.GetItemOutput{Item: db.rows[aws.ToString(in.TableName)]}, nil
}

func terminalFixture(t *testing.T, store StateStore) (*Handler, *terminalDynamo) {
	h := NewHandlerWithOptions(&config.Config{StateBackend: config.StateBackendMemory, PublicBaseURL: "http://localhost:8080"}, HandlerOptions{Store: store})
	t.Cleanup(h.Close)
	db := &terminalDynamo{rows: make(map[string]map[string]types.AttributeValue)}
	h.durable = &durableStore{client: db, routesTable: "routes", grantsTable: "grants"}
	return h, db
}

func TestDurableTerminalRouteDeletion(t *testing.T) {
	runForEachStore(t, "delete", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		h, db := terminalFixture(t, store)
		app := newGatewayIntegrationTestApp(h)
		id := "rt_af9b719310e43856b8e9e9d55222f1b1"
		route := &integrationRoute{RouteID: id, OwnerUID: "owner1", DeviceID: "device1", Status: "inactive", Version: 7}
		if err := h.durable.PutRoute(ctx, route); err != nil {
			t.Fatal(err)
		}
		db.index = db.rows["routes"]
		if got, found, err := h.getIntegrationRoute(ctx, id); err != nil || !found || got.Version != 7 {
			t.Fatalf("restore before delete: %v %v", found, err)
		}
		path := "/gateway/v1/integrations/routes/" + id
		db.unavailable = true
		mustDoJSON(t, app, "DELETE", path, nil, "owner1", "owner@example.com", 503)
		if _, found, err := store.GetIntegrationRoute(ctx, id); err != nil || !found {
			t.Fatalf("delete no longer retryable: %v %v", found, err)
		}
		db.unavailable = false
		mustDoJSON(t, app, "DELETE", path, nil, "owner1", "owner@example.com", 200)
		if err := h.durable.PutRoute(ctx, route); err == nil {
			t.Fatal("stale route write overwrote tombstone")
		}
		if _, found, err := h.durable.GetRouteByID(ctx, id); found || err != nil {
			t.Fatalf("stale GSI restored route: %v %v", found, err)
		}
		// Simulate a lookup that already read the old row before deletion.
		h.durable.getRouteByIDFn = func(context.Context, string) (*integrationRoute, bool, error) {
			return cloneIntegrationRoute(route), true, nil
		}
		if _, found, err := h.getIntegrationRoute(ctx, id); found || err != nil {
			t.Fatalf("in-flight lookup restored route: %v %v", found, err)
		}
		if _, found, err := store.GetIntegrationRoute(ctx, id); found || err != nil {
			t.Fatalf("deleted route was cached: %v %v", found, err)
		}
		// Crash after the durable write and before live-store removal.
		if err := store.SaveIntegrationRoute(ctx, route); err != nil {
			t.Fatal(err)
		}
		if err := h.durable.HydrateStateStore(ctx, store); err != nil {
			t.Fatal(err)
		}
		if _, found, err := store.GetIntegrationRoute(ctx, id); found || err != nil {
			t.Fatalf("stale live route survived restart: %v %v", found, err)
		}
	})
}

func TestDurableTerminalShareRevocation(t *testing.T) {
	for _, action := range []string{"revoke", "leave"} {
		runForEachStore(t, action, func(t *testing.T, store StateStore) {
			ctx := context.Background()
			h, db := terminalFixture(t, store)
			app := newGatewayTestApp(h)
			grant := &shareGrant{GrantID: "grant1", DeviceID: "device1", OwnerUID: "owner1", GranteeUID: "collab1", GranteeEmail: "friend@example.com", Status: "active"}
			if err := h.durable.PutGrant(ctx, grant); err != nil {
				t.Fatal(err)
			}
			if err := h.durable.HydrateStateStore(ctx, store); err != nil {
				t.Fatal(err)
			}
			path := "/gateway/v1/shares/grants/" + grant.GrantID + "/" + action
			uid := grant.OwnerUID
			if action == "leave" {
				uid = grant.GranteeUID
			}
			db.unavailable = true
			mustDoJSON(t, app, "POST", path, nil, uid, "test@example.com", 503)
			db.unavailable = false
			mustDoJSON(t, app, "POST", path, nil, uid, "test@example.com", 200)
			if err := h.durable.PutGrant(ctx, grant); err == nil {
				t.Fatal("delayed acceptance persisted after revocation")
			}
			if err := store.RestoreShareGrant(ctx, grant); err != nil {
				t.Fatal(err)
			}
			check := func() {
				t.Helper()
				current, found, err := store.GetShareGrant(ctx, grant.GrantID)
				if err != nil || !found || current.Status != "revoked" {
					t.Fatalf("stale grant: %v %v %v", current, found, err)
				}
			}
			check()
			if err := store.SaveShareGrant(ctx, grant); err != nil {
				t.Fatal(err)
			}
			if err := h.durable.HydrateStateStore(ctx, store); err != nil {
				t.Fatal(err)
			}
			check()
		})
	}
}

func TestDurableTerminalStartupFailure(t *testing.T) {
	for _, cfg := range []*config.Config{
		{GatewayShareGrantsTableName: "grants"},
		{GatewayIntegrationRoutesTableName: "routes"},
	} {
		h := NewHandler(cfg)
		if h.HydrationError() == nil {
			t.Fatal("missing durable client accepted")
		}
		h.Close()
	}
	h := NewHandler(&config.Config{})
	defer h.Close()
	if err := h.HydrationError(); err != nil {
		t.Fatalf("standalone startup failed: %v", err)
	}
}

func TestFailedDurableRouteWrites(t *testing.T) {
	runForEachStore(t, "write", func(t *testing.T, store StateStore) {
		ctx := context.Background()
		h, db := terminalFixture(t, store)
		app := newGatewayIntegrationTestApp(h)
		key, _ := testEd25519Identity("owner1")
		mustDoJSON(t, app, "PUT", "/gateway/v1/devices/device1/identity-key", identityPayload(key), "owner1", "owner@example.com", 204)
		path := "/gateway/v1/integrations/routes"
		body := map[string]any{"device_id": "device1", "interface_type": "webhook", "token_auth_mode": "path"}
		db.unavailable = true
		failed := mustDoJSON(t, app, "POST", path, body, "owner1", "owner@example.com", 503)
		if failed["route_id"] == nil || failed["route_token"] != nil || failed["public_url"] != nil {
			t.Fatal("failed create did not return a safe route reference")
		}
		if routes, err := store.ListIntegrationRoutesByOwner(ctx, "owner1"); err != nil || len(routes) != 0 {
			t.Fatalf("orphan after failed create: %v, %v", routes, err)
		}
		db.unavailable = false
		created := mustDoJSON(t, app, "POST", path, body, "owner1", "owner@example.com", 201)
		id := created["route"].(map[string]any)["route_id"].(string)
		original, found, err := store.GetIntegrationRoute(ctx, id)
		if err != nil || !found {
			t.Fatal("route missing")
		}
		path += "/" + id
		db.unavailable = true
		update := map[string]any{"deadline_ms": 6000}
		for _, response := range []map[string]any{
			mustDoJSON(t, app, "PUT", path, update, "owner1", "owner@example.com", 503),
			mustDoJSON(t, app, "POST", path+"/rotate-token", map[string]any{"grace_seconds": 0}, "owner1", "owner@example.com", 503),
		} {
			if response["route_id"] != id || response["live_change_may_have_applied"] != true || response["route_token"] != nil || response["public_url"] != nil {
				t.Fatal("unconfirmed write missing recovery information or disclosed credentials")
			}
		}
		db.unavailable = false
		if h.rollbackRouteCreate(ctx, *original) {
			t.Fatal("late cleanup deleted a concurrent route mutation")
		}
		retried := mustDoJSON(t, app, "POST", path+"/rotate-token", nil, "owner1", "owner@example.com", 200)
		route, found, err := h.durable.getRouteForOwner(ctx, "owner1", id)
		if err != nil || !found || route.DeadlineMs != 6000 || route.TokenCurrentHash != hashRouteToken(retried["route_token"].(string)) {
			t.Fatalf("route did not recover: %v", err)
		}
	})
}

func TestFailedDurableShareWrites(t *testing.T) {
	runForEachStore(t, "invite", func(t *testing.T, store StateStore) {
		h, db := terminalFixture(t, store)
		app := newGatewayTestApp(h)
		key, _ := testEd25519Identity("owner1")
		mustDoJSON(t, app, "PUT", "/gateway/v1/devices/device1/identity-key", identityPayload(key), "owner1", "owner@example.com", 204)
		path := "/gateway/v1/shares/invites"
		body := map[string]any{"deviceId": "device1", "email": "friend@example.com"}
		db.unavailable = true
		failed := mustDoJSON(t, app, "POST", path, body, "owner1", "owner@example.com", 503)
		if failed["grantId"] == nil || failed["inviteUrl"] != nil {
			t.Fatal("failed invite did not return a safe grant reference")
		}
		db.unavailable = false
		created := mustDoJSON(t, app, "POST", path, body, "owner1", "owner@example.com", 201)
		parts := strings.Split(created["inviteUrl"].(string), "/")
		db.unavailable = true
		failed = mustDoJSON(t, app, "POST", path+"/accept", map[string]any{"token": parts[len(parts)-1]}, "friend1", "friend@example.com", 503)
		if failed["grantId"] != created["grantId"] || failed["live_change_may_have_applied"] != true || failed["inviteUrl"] != nil {
			t.Fatal("unconfirmed acceptance missing recovery information")
		}
		db.unavailable = false
		mustDoJSON(t, app, "POST", "/gateway/v1/shares/grants/"+created["grantId"].(string)+"/revoke", nil, "owner1", "owner@example.com", 200)
		db.rows = make(map[string]map[string]types.AttributeValue) // The fake holds only one grant per table.
		mustDoJSON(t, app, "POST", path, body, "owner1", "owner@example.com", 201)
	})
}

func TestDurableLostCreateResponseAllowsImmediateDelete(t *testing.T) {
	runForEachStore(t, "ambiguous create", func(t *testing.T, store StateStore) {
		ctx := t.Context()
		h, db := terminalFixture(t, store)
		app := newGatewayIntegrationTestApp(h)
		key, _ := testEd25519Identity("owner1")
		mustDoJSON(t, app, "PUT", "/gateway/v1/devices/device1/identity-key", identityPayload(key), "owner1", "owner@example.com", 204)
		path := "/gateway/v1/integrations/routes"
		body := map[string]any{"device_id": "device1", "interface_type": "webhook", "token_auth_mode": "path"}
		db.loseRouteReply = true
		failed := mustDoJSON(t, app, "POST", path, body, "owner1", "owner@example.com", 503)
		id := failed["route_id"].(string)
		if !db.unavailable || db.rows["routes"] == nil || failed["live_change_may_have_applied"] != true {
			t.Fatal("expected unconfirmed durable create")
		}
		db.unavailable = false
		db.index = db.rows["routes"]
		if _, found, err := h.getIntegrationRoute(ctx, id); err != nil || found {
			t.Fatalf("barrier did not block stale restoration: %v %v", found, err)
		}
		db.index = nil // a new route may not yet have reached the index
		mustDoJSON(t, app, "DELETE", path+"/"+id, nil, "other", "other@example.com", 404)
		mustDoJSON(t, app, "DELETE", path+"/"+id, nil, "owner1", "owner@example.com", 200)
		if db.rows["routes"]["status"].(*types.AttributeValueMemberS).Value != "revoked" {
			t.Fatal("immediate retry did not install a durable marker")
		}
		if n, err := store.CountIntegrationRoutes(ctx); err != nil || n != 0 {
			t.Fatalf("delete barrier counted as a live route: n=%d err=%v", n, err)
		}
	})
}

func TestDurableColdRestoreAndRouteVersions(t *testing.T) {
	runForEachStore(t, "cold restart", func(t *testing.T, store StateStore) {
		ctx := t.Context()
		h, db := terminalFixture(t, store)
		r := &integrationRoute{RouteID: "rt_restore", OwnerUID: "owner", DeviceID: "device", Status: "inactive", Version: 11}
		g := &shareGrant{GrantID: "grant", DeviceID: "device", OwnerUID: "owner", GranteeUID: "user", Status: "active", GranteeEmail: "guest@example.com", InviteTokenHash: "secret"}
		if err := h.durable.PutRoute(ctx, r); err != nil {
			t.Fatal(err)
		}
		if err := h.durable.PutGrant(ctx, g); err != nil {
			t.Fatal(err)
		}
		for _, v := range []int64{10, 11, 9} {
			stale := *r
			stale.Version = v
			if err := h.durable.PutRoute(ctx, &stale); err == nil {
				t.Fatalf("version %d replaced version %d", v, r.Version)
			}
		}
		r.Version++
		if err := h.durable.PutRoute(ctx, r); err != nil {
			t.Fatal(err)
		}
		if err := h.durable.HydrateStateStore(ctx, store); err != nil {
			t.Fatal(err)
		}
		if got, ok, err := store.GetIntegrationRoute(ctx, r.RouteID); !ok || err != nil || got.Version != r.Version {
			t.Fatalf("live route did not restore: %v %v", got, err)
		}
		if got, ok, err := store.GetShareGrant(ctx, g.GrantID); !ok || err != nil || got.Status != "active" {
			t.Fatalf("live grant did not restore: %v %v", got, err)
		}
		if err := h.durable.DeleteRoute(ctx, r.OwnerUID, r.RouteID); err != nil {
			t.Fatal(err)
		}
		g.Status = "revoked"
		if err := h.durable.PutGrant(ctx, g); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"inviteTokenHash", "granteeEmailCanonical", "gsi3pk"} {
			if _, ok := db.rows["grants"][key]; ok {
				t.Fatalf("terminal row retained %s", key)
			}
		}

		// Restore a fresh cache, without the original store's barriers.
		cold := memoryFactory(t)
		if _, ok := store.(*RedisStateStore); ok {
			cold = redisFactory(t)
		}
		if err := h.durable.HydrateStateStore(ctx, cold); err != nil {
			t.Fatal(err)
		}
		if n, err := cold.CountIntegrationRoutes(ctx); n != 0 || err != nil {
			t.Fatalf("cold route restore: %d %v", n, err)
		}
		if n, err := cold.CountShareGrants(ctx); n != 0 || err != nil {
			t.Fatalf("cold grant restore: %d %v", n, err)
		}
	})
}

func TestDurableUnsafeGrantIsRevokeOnly(t *testing.T) {
	runForEachStore(t, "legacy expiry", func(t *testing.T, store StateStore) {
		ctx := t.Context()
		h, db := terminalFixture(t, store)
		g := &shareGrant{GrantID: "legacy", DeviceID: "device", OwnerUID: "owner", Status: "pending", GrantExpiresAt: maxShareGrantCJSONInteger + 1, InviteTokenHash: "unsafe"}
		if err := h.durable.PutGrant(ctx, g); err != nil {
			t.Fatal(err)
		}
		if err := store.SaveInviteGrantMapping(ctx, g.InviteTokenHash, g.GrantID); err != nil {
			t.Fatal(err)
		}
		if err := h.durable.HydrateStateStore(ctx, store); err != nil {
			t.Fatal(err)
		}
		if got, ok, err := store.GetShareGrant(ctx, g.GrantID); !ok || err != nil || got.Status != "revoked" || got.GrantExpiresAt != 0 {
			t.Fatalf("unsafe expiry became usable: %v %v", got, err)
		}
		if _, ok, err := store.GetInviteGrantID(ctx, g.InviteTokenHash); ok || err != nil {
			t.Fatalf("unsafe invite restored: %v %v", ok, err)
		}
		mustDoJSON(t, newGatewayTestApp(h), "POST", "/gateway/v1/shares/grants/legacy/revoke", nil, "owner", "owner@example.com", 200)
		if db.rows["grants"]["status"].(*types.AttributeValueMemberS).Value != "revoked" {
			t.Fatal("failed to retire unsafe grant")
		}
	})
}

type failingGrantIndexStore struct {
	StateStore
	failed bool
}

func (s *failingGrantIndexStore) DeleteShareGrantFromDeviceIndex(ctx context.Context, deviceID, grantID string) error {
	if !s.failed {
		s.failed = true
		return errors.New("synthetic index failure")
	}
	return s.StateStore.DeleteShareGrantFromDeviceIndex(ctx, deviceID, grantID)
}

func TestDurableRetryCleansGrantIndexAndSubscribers(t *testing.T) {
	for _, action := range []string{"revoke", "leave"} {
		runForEachStore(t, action, func(t *testing.T, base StateStore) {
			ctx := t.Context()
			store := &failingGrantIndexStore{StateStore: base}
			h, _ := terminalFixture(t, store)
			app := newGatewayTestApp(h)
			g := &shareGrant{GrantID: "grant", DeviceID: "device", OwnerUID: "owner", GranteeUID: "guest", Status: "active"}
			if err := store.SaveShareGrant(ctx, g); err != nil {
				t.Fatal(err)
			}
			if err := store.SaveSession(ctx, &sessionState{SessionID: "session", DeviceID: g.DeviceID, OwnerUID: g.OwnerUID, RequesterUID: g.GranteeUID, Status: "agent_acknowledged"}); err != nil {
				t.Fatal(err)
			}
			path := "/gateway/v1/shares/grants/grant/" + action
			user := "owner"
			if action == "leave" {
				user = "guest"
			}
			mustDoJSON(t, app, "POST", path, nil, user, user+"@example.com", 500)
			sub, ok := h.subscribe("session", g.GranteeUID)
			if !ok {
				t.Fatal("subscribe failed")
			}
			defer h.unsubscribe("session", sub)
			mustDoJSON(t, app, "POST", path, nil, user, user+"@example.com", 200)
			select {
			case <-sub.evicted:
			default:
				t.Fatal("retry left stale SSE subscriber")
			}
			if grants, err := store.ListShareGrantsByDevice(ctx, g.DeviceID); err != nil || len(grants) != 0 {
				t.Fatalf("stale index after retry: %d %v", len(grants), err)
			}
		})
	}
}

type pagedTerminalDynamo struct {
	*terminalDynamo
	pages int
	last  context.Context
}

func (db *pagedTerminalDynamo) Scan(ctx context.Context, in *dynamodb.ScanInput, _ ...func(*dynamodb.Options)) (*dynamodb.ScanOutput, error) {
	if aws.ToInt32(in.Limit) != durableRestorePageSize || !aws.ToBool(in.ConsistentRead) {
		return nil, errors.New("unbounded or inconsistent scan")
	}
	if db.last != nil && db.last.Err() == nil {
		return nil, errors.New("reused page deadline")
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("missing page deadline")
	}
	db.last = ctx
	db.pages++
	page := &dynamodb.ScanOutput{}
	for i := 0; i < durableRestorePageSize; i++ {
		row := map[string]types.AttributeValue{"ownerUid": &types.AttributeValueMemberS{Value: "owner"}, "status": &types.AttributeValueMemberS{Value: "revoked"}}
		id := &types.AttributeValueMemberS{Value: fmt.Sprintf("id-%d-%d", db.pages, i)}
		if aws.ToString(in.TableName) == "routes" {
			row["routeId"] = id
		} else {
			row["grantId"] = id
			row["deviceId"] = &types.AttributeValueMemberS{Value: "device"}
		}
		page.Items = append(page.Items, row)
	}
	if len(in.ExclusiveStartKey) == 0 {
		page.LastEvaluatedKey = page.Items[len(page.Items)-1]
	}
	return page, nil
}

func TestDurableRestoreUsesBoundedPages(t *testing.T) {
	runForEachStore(t, "paged history", func(t *testing.T, store StateStore) {
		ctx := t.Context()
		h, db := terminalFixture(t, store)
		paged := &pagedTerminalDynamo{terminalDynamo: db}
		h.durable.client = paged
		if err := h.durable.HydrateStateStore(ctx, store); err != nil {
			t.Fatal(err)
		}
		if paged.pages != 4 {
			t.Fatalf("processed %d pages", paged.pages)
		}
		if n, err := store.CountShareGrants(ctx); n != 0 || err != nil {
			t.Fatalf("materialized %d revoked grants: %v", n, err)
		}
		if r, ok := store.(*RedisStateStore); ok {
			if n, err := r.rdb.DBSize(ctx).Result(); n != 0 || err != nil {
				t.Fatalf("materialized historical keys: %d err=%v", n, err)
			}
		}
	})
}

func TestDurableRedisDeleteRacesRestoreWithoutIndexLeak(t *testing.T) {
	store := redisFactory(t).(*RedisStateStore)
	ctx := t.Context()
	const owner = "race-owner"
	for i := range 32 {
		id := fmt.Sprintf("rt_%032x", i)
		route := &integrationRoute{RouteID: id, OwnerUID: owner, DeviceID: "device", Status: "inactive"}
		start := make(chan struct{})
		done := make(chan error, 2)
		go func() {
			<-start
			done <- store.RestoreIntegrationRoute(ctx, route)
		}()
		go func() {
			<-start
			done <- store.DeleteIntegrationRouteWithBarrier(ctx, id)
		}()
		close(start)
		for range 2 {
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}
	if n, err := store.rdb.SCard(ctx, rKeyRouteOwnerIdx+owner).Result(); err != nil || n != 0 {
		t.Fatalf("deletion left %d owner quota reservations: %v", n, err)
	}
	if n, err := store.CountIntegrationRoutes(ctx); err != nil || n != 0 {
		t.Fatalf("deletion left %d counted routes: %v", n, err)
	}
}
