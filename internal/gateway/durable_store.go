package gateway

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
)

// A restore must finish before a concurrent live-store delete barrier expires.
// Permanent terminal state is held in DynamoDB, including across cold restarts.
const durableRestoreBudget = 30 * time.Second
const durableRestorePageSize = 100
const routeDeletionBarrierTTL = 4 * durableRestoreBudget

type durableClient interface {
	PutItem(context.Context, *dynamodb.PutItemInput, ...func(*dynamodb.Options)) (*dynamodb.PutItemOutput, error)
	Scan(context.Context, *dynamodb.ScanInput, ...func(*dynamodb.Options)) (*dynamodb.ScanOutput, error)
	Query(context.Context, *dynamodb.QueryInput, ...func(*dynamodb.Options)) (*dynamodb.QueryOutput, error)
	GetItem(context.Context, *dynamodb.GetItemInput, ...func(*dynamodb.Options)) (*dynamodb.GetItemOutput, error)
}

// durableStore provides DynamoDB write-through and hydration for share grants
// and integration routes. Redis (via StateStore) remains the primary read/write
// path; DynamoDB is the durable backing store.
type durableStore struct {
	client         durableClient
	grantsTable    string
	routesTable    string
	getRouteByIDFn func(context.Context, string) (*integrationRoute, bool, error)
}

func newDurableStore(client *dynamodb.Client, grantsTable, routesTable string) *durableStore {
	d := &durableStore{
		grantsTable: strings.TrimSpace(grantsTable),
		routesTable: strings.TrimSpace(routesTable),
	}
	if client != nil {
		d.client = client
	}
	return d
}

// ── Share Grants ─────────────────────────────────────────────────────

// dynamoGrantItem is the DynamoDB representation of a share grant, matching the
// legacy table schema exactly (pk/sk + GSI1/GSI2/GSI3).
type dynamoGrantItem struct {
	PK                    string `dynamodbav:"pk"`
	SK                    string `dynamodbav:"sk"`
	GSI1PK                string `dynamodbav:"gsi1pk"`
	GSI1SK                string `dynamodbav:"gsi1sk"`
	GSI2PK                string `dynamodbav:"gsi2pk"`
	GSI2SK                string `dynamodbav:"gsi2sk"`
	GSI3PK                string `dynamodbav:"gsi3pk"`
	GSI3SK                string `dynamodbav:"gsi3sk"`
	GrantID               string `dynamodbav:"grantId"`
	DeviceID              string `dynamodbav:"deviceId"`
	OwnerUID              string `dynamodbav:"ownerUid"`
	OwnerEmailCanonical   string `dynamodbav:"ownerEmailCanonical,omitempty"`
	GranteeUID            string `dynamodbav:"granteeUid,omitempty"`
	GranteeEmailCanonical string `dynamodbav:"granteeEmailCanonical"`
	GranteeDeviceID       string `dynamodbav:"granteeDeviceId,omitempty"`
	Role                  string `dynamodbav:"role"`
	Status                string `dynamodbav:"status"`
	InviteTokenHash       string `dynamodbav:"inviteTokenHash,omitempty"`
	InviteTokenExpiresAt  int64  `dynamodbav:"inviteTokenExpiresAt"`
	GrantExpiresAt        int64  `dynamodbav:"grantExpiresAt"`
	AcceptedAt            int64  `dynamodbav:"acceptedAt,omitempty"`
	RevokedAt             int64  `dynamodbav:"revokedAt,omitempty"`
	RevokedByUID          string `dynamodbav:"revokedByUid,omitempty"`
	CreatedAt             int64  `dynamodbav:"createdAt"`
	UpdatedAt             int64  `dynamodbav:"updatedAt"`
}

func grantToDynamoItem(g *shareGrant) dynamoGrantItem {
	gsi1sk := fmt.Sprintf("status#%s#exp#%d#updated#%d", g.Status, g.GrantExpiresAt, g.UpdatedAt)
	gsi2sk := fmt.Sprintf("device#%s#created#%d", g.DeviceID, g.CreatedAt)
	gsi3sk := fmt.Sprintf("status#%s#exp#%d", g.Status, g.InviteTokenExpiresAt)

	return dynamoGrantItem{
		PK:                    "device#" + g.DeviceID,
		SK:                    "grant#" + g.GrantID,
		GSI1PK:                "grantee#" + g.GranteeUID,
		GSI1SK:                gsi1sk,
		GSI2PK:                "owner#" + g.OwnerUID,
		GSI2SK:                gsi2sk,
		GSI3PK:                "invite#" + g.InviteTokenHash,
		GSI3SK:                gsi3sk,
		GrantID:               g.GrantID,
		DeviceID:              g.DeviceID,
		OwnerUID:              g.OwnerUID,
		OwnerEmailCanonical:   g.OwnerEmail,
		GranteeUID:            g.GranteeUID,
		GranteeEmailCanonical: g.GranteeEmail,
		GranteeDeviceID:       g.GranteeDeviceID,
		Role:                  g.Role,
		Status:                g.Status,
		InviteTokenHash:       g.InviteTokenHash,
		InviteTokenExpiresAt:  g.InviteTokenExpiresAt,
		GrantExpiresAt:        g.GrantExpiresAt,
		AcceptedAt:            g.AcceptedAt,
		RevokedAt:             g.RevokedAt,
		RevokedByUID:          g.RevokedByUID,
		CreatedAt:             g.CreatedAt,
		UpdatedAt:             g.UpdatedAt,
	}
}

func dynamoItemToGrant(item dynamoGrantItem) *shareGrant {
	return &shareGrant{
		GrantID:              item.GrantID,
		DeviceID:             item.DeviceID,
		OwnerUID:             item.OwnerUID,
		OwnerEmail:           item.OwnerEmailCanonical,
		GranteeUID:           item.GranteeUID,
		GranteeEmail:         item.GranteeEmailCanonical,
		GranteeDeviceID:      item.GranteeDeviceID,
		Role:                 item.Role,
		Status:               item.Status,
		InviteTokenHash:      item.InviteTokenHash,
		InviteTokenExpiresAt: item.InviteTokenExpiresAt,
		GrantExpiresAt:       item.GrantExpiresAt,
		AcceptedAt:           item.AcceptedAt,
		RevokedAt:            item.RevokedAt,
		RevokedByUID:         item.RevokedByUID,
		CreatedAt:            item.CreatedAt,
		UpdatedAt:            item.UpdatedAt,
	}
}

// A delayed invite or acceptance write may never replace a revocation.
// Terminal writes are idempotent so a failed live-store commit can be retried.
func (d *durableStore) PutGrant(ctx context.Context, g *shareGrant) error {
	if d == nil || d.grantsTable == "" || g == nil {
		return nil
	}
	if d.client == nil {
		return fmt.Errorf("durable grants unavailable")
	}
	item, err := attributevalue.MarshalMap(grantToDynamoItem(g))
	if err != nil {
		return err
	}
	input := &dynamodb.PutItemInput{TableName: aws.String(d.grantsTable), Item: item}
	if g.Status == "revoked" {
		// Retain the write fence and identity needed to clean a stale cache,
		// without retaining invite hashes, email addresses or secondary indexes.
		for key := range item {
			switch key {
			case "pk", "sk", "grantId", "deviceId", "ownerUid", "granteeUid", "status", "revokedAt", "revokedByUid", "updatedAt":
			default:
				delete(item, key)
			}
		}
	} else {
		input.ConditionExpression = aws.String("attribute_not_exists(#status) OR #status = :pending")
		input.ExpressionAttributeNames = map[string]string{"#status": "status"}
		input.ExpressionAttributeValues = map[string]types.AttributeValue{":pending": &types.AttributeValueMemberS{Value: "pending"}}
	}
	_, err = d.client.PutItem(ctx, input)
	if err != nil {
		slog.Warn("durable: write grant failed", "grantId", g.GrantID, "err", err)
	}
	return err
}

// ── Integration Routes ───────────────────────────────────────────────

// dynamoRouteItem is the DynamoDB representation of an integration route.
// Key: ownerUid (HASH) + routeId (RANGE). GSI RouteIdIndex: routeId (HASH).
type dynamoRouteItem struct {
	OwnerUID               string `dynamodbav:"ownerUid"`
	RouteID                string `dynamodbav:"routeId"`
	DeviceID               string `dynamodbav:"deviceId"`
	InterfaceID            string `dynamodbav:"interfaceId,omitempty"`
	InterfaceType          string `dynamodbav:"interfaceType"`
	TokenAuthMode          string `dynamodbav:"tokenAuthMode"`
	Status                 string `dynamodbav:"status"`
	Version                int64  `dynamodbav:"version,omitempty"`
	DeadlineMs             int    `dynamodbav:"deadlineMs"`
	MaxBodyBytes           int    `dynamodbav:"maxBodyBytes"`
	TokenMaxAgeDays        int    `dynamodbav:"tokenMaxAgeDays"`
	TokenExpiresAt         string `dynamodbav:"tokenExpiresAt"`
	TokenLastUsedAt        string `dynamodbav:"tokenLastUsedAt,omitempty"`
	CreatedAt              string `dynamodbav:"createdAt"`
	UpdatedAt              string `dynamodbav:"updatedAt"`
	TokenCurrentHash       string `dynamodbav:"tokenCurrentHash,omitempty"`
	TokenPreviousHash      string `dynamodbav:"tokenPreviousHash,omitempty"`
	TokenPreviousExpiresAt string `dynamodbav:"tokenPreviousExpiresAt,omitempty"`
}

func routeToDynamoItem(r *integrationRoute) dynamoRouteItem {
	return dynamoRouteItem{
		OwnerUID:               r.OwnerUID,
		RouteID:                r.RouteID,
		DeviceID:               r.DeviceID,
		InterfaceID:            r.InterfaceID,
		InterfaceType:          r.InterfaceType,
		TokenAuthMode:          r.TokenAuthMode,
		Status:                 r.Status,
		Version:                max(r.Version, int64(1)),
		DeadlineMs:             r.DeadlineMs,
		MaxBodyBytes:           r.MaxBodyBytes,
		TokenMaxAgeDays:        r.TokenMaxAgeDays,
		TokenExpiresAt:         r.TokenExpiresAt,
		TokenLastUsedAt:        r.TokenLastUsedAt,
		CreatedAt:              r.CreatedAt,
		UpdatedAt:              r.UpdatedAt,
		TokenCurrentHash:       r.TokenCurrentHash,
		TokenPreviousHash:      r.TokenPreviousHash,
		TokenPreviousExpiresAt: r.TokenPreviousExpiresAt,
	}
}

func dynamoItemToRoute(item dynamoRouteItem) *integrationRoute {
	return &integrationRoute{
		RouteID:                item.RouteID,
		OwnerUID:               item.OwnerUID,
		DeviceID:               item.DeviceID,
		InterfaceID:            item.InterfaceID,
		InterfaceType:          item.InterfaceType,
		TokenAuthMode:          item.TokenAuthMode,
		Status:                 item.Status,
		Version:                item.Version,
		DeadlineMs:             item.DeadlineMs,
		MaxBodyBytes:           item.MaxBodyBytes,
		TokenMaxAgeDays:        item.TokenMaxAgeDays,
		TokenExpiresAt:         item.TokenExpiresAt,
		TokenLastUsedAt:        item.TokenLastUsedAt,
		CreatedAt:              item.CreatedAt,
		UpdatedAt:              item.UpdatedAt,
		TokenCurrentHash:       item.TokenCurrentHash,
		TokenPreviousHash:      item.TokenPreviousHash,
		TokenPreviousExpiresAt: item.TokenPreviousExpiresAt,
	}
}

// Reject late writes from older versions, especially after a terminal delete.
func (d *durableStore) PutRoute(ctx context.Context, r *integrationRoute) error {
	if d == nil || d.routesTable == "" || r == nil {
		return nil
	}
	if d.client == nil {
		return fmt.Errorf("durable routes unavailable")
	}
	item, err := attributevalue.MarshalMap(routeToDynamoItem(r))
	if err != nil {
		return err
	}
	_, err = d.client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName:                 aws.String(d.routesTable),
		Item:                      item,
		ConditionExpression:       aws.String("(attribute_not_exists(#status) OR #status <> :revoked) AND (attribute_not_exists(#version) OR #version < :next)"),
		ExpressionAttributeNames:  map[string]string{"#status": "status", "#version": "version"},
		ExpressionAttributeValues: map[string]types.AttributeValue{":revoked": &types.AttributeValueMemberS{Value: "revoked"}, ":next": item["version"]},
	})
	if err != nil {
		slog.Warn("durable: write route failed", "routeId", r.RouteID, "err", err)
	}
	return err
}

// A deleted ID is never reused. Keep only its keys and a terminal marker,
// without retaining the route credentials or configuration.
func (d *durableStore) DeleteRoute(ctx context.Context, ownerUID, routeID string) error {
	if d == nil || d.routesTable == "" {
		return nil
	}
	if d.client == nil {
		return fmt.Errorf("durable routes unavailable")
	}
	_, err := d.client.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: aws.String(d.routesTable),
		Item: map[string]types.AttributeValue{
			"ownerUid": &types.AttributeValueMemberS{Value: ownerUID},
			"routeId":  &types.AttributeValueMemberS{Value: routeID},
			"status":   &types.AttributeValueMemberS{Value: "revoked"},
		},
	})
	if err != nil {
		slog.Warn("durable: retire route failed", "routeId", routeID, "err", err)
	}
	return err
}

// GetRouteByID looks up a route directly from DynamoDB using the RouteIdIndex
// GSI so callers can recover from live store misses after Redis eviction or
// partial hydration failures.
func (d *durableStore) GetRouteByID(ctx context.Context, routeID string) (*integrationRoute, bool, error) {
	if d == nil || strings.TrimSpace(routeID) == "" {
		return nil, false, nil
	}
	if d.getRouteByIDFn != nil {
		return d.getRouteByIDFn(ctx, routeID)
	}
	if d.client == nil || d.routesTable == "" {
		return nil, false, nil
	}

	out, err := d.client.Query(ctx, &dynamodb.QueryInput{
		TableName:              aws.String(d.routesTable),
		IndexName:              aws.String("RouteIdIndex"),
		KeyConditionExpression: aws.String("routeId = :routeId"),
		ExpressionAttributeValues: map[string]types.AttributeValue{
			":routeId": &types.AttributeValueMemberS{Value: routeID},
		},
		Limit: aws.Int32(1),
	})
	if err != nil {
		return nil, false, fmt.Errorf("durable: query route by id: %w", err)
	}
	if len(out.Items) == 0 {
		return nil, false, nil
	}

	// A secondary index may still contain the former route after deletion.
	// Use it only to recover the owner, then consult the base table.
	owner, ok := out.Items[0]["ownerUid"].(*types.AttributeValueMemberS)
	if !ok || owner.Value == "" {
		return nil, false, fmt.Errorf("durable: missing route owner")
	}
	return d.getRouteForOwner(ctx, owner.Value, routeID)
}

func (d *durableStore) getRouteForOwner(ctx context.Context, ownerUID, routeID string) (*integrationRoute, bool, error) {
	if d.client == nil {
		return nil, false, fmt.Errorf("durable routes unavailable")
	}
	row, err := d.client.GetItem(ctx, &dynamodb.GetItemInput{
		TableName:      aws.String(d.routesTable),
		ConsistentRead: aws.Bool(true),
		Key:            map[string]types.AttributeValue{"ownerUid": &types.AttributeValueMemberS{Value: ownerUID}, "routeId": &types.AttributeValueMemberS{Value: routeID}},
	})
	if err != nil {
		return nil, false, fmt.Errorf("durable: read current route: %w", err)
	}
	var item dynamoRouteItem
	if err := attributevalue.UnmarshalMap(row.Item, &item); err != nil {
		return nil, false, fmt.Errorf("durable: unmarshal route row: %w", err)
	}
	if item.OwnerUID != ownerUID || item.RouteID != routeID || item.Status == "revoked" {
		return nil, false, nil
	}
	return dynamoItemToRoute(item), true, nil
}

// ── Startup Hydration ────────────────────────────────────────────────

// Read and apply a bounded page under one deadline. Even a page of active
// records must finish before any concurrent deletion barrier can expire. A
// large history can take more than one deadline in aggregate.
func (d *durableStore) restorePages(ctx context.Context, table string, apply func(context.Context, []map[string]types.AttributeValue) error) error {
	var cursor map[string]types.AttributeValue
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		pageCtx, cancel := context.WithTimeout(ctx, durableRestoreBudget)
		page, err := d.client.Scan(pageCtx, &dynamodb.ScanInput{
			TableName:         aws.String(table),
			ExclusiveStartKey: cursor,
			ConsistentRead:    aws.Bool(true),
			Limit:             aws.Int32(durableRestorePageSize),
		})
		if err == nil {
			err = apply(pageCtx, page.Items)
		}
		if err == nil {
			err = pageCtx.Err()
		}
		cancel()
		if err != nil {
			return err
		}
		cursor = page.LastEvaluatedKey
		if len(cursor) == 0 {
			return nil
		}
	}
}

// HydrateStateStore only inserts missing live rows. A durable revocation
// wins over a stale cache left by a crash between the two writes.
func (d *durableStore) HydrateStateStore(ctx context.Context, store StateStore) error {
	if d == nil || (d.grantsTable == "" && d.routesTable == "") {
		return nil
	}
	if d.client == nil {
		return fmt.Errorf("DynamoDB client required for configured grant or route table")
	}
	if d.grantsTable != "" {
		err := d.restorePages(ctx, d.grantsTable, func(ctx context.Context, rows []map[string]types.AttributeValue) error {
			var revoked []*shareGrant
			for _, raw := range rows {
				var item dynamoGrantItem
				if err := attributevalue.UnmarshalMap(raw, &item); err != nil {
					return fmt.Errorf("unmarshal grant: %w", err)
				}
				if item.GrantID == "" || item.DeviceID == "" {
					continue
				}
				g := dynamoItemToGrant(item)
				if g.Status == "revoked" {
					if !validShareGrantCJSONInteger(g.GrantExpiresAt) {
						g.GrantExpiresAt = 0
					}
					g.InviteTokenHash = ""
					revoked = append(revoked, g)
					continue
				}
				if !validShareGrantCJSONInteger(g.GrantExpiresAt) {
					// Legacy unsafe expiries must never turn into non-expiring
					// access. Quarantine as revoked so an owner can finish cleanup.
					g.Status, g.GrantExpiresAt = "revoked", 0
					// Keep the hash on the live row until reconciliation has
					// removed its invite mapping, including across a crash.
					if err := store.SaveShareGrant(ctx, g); err != nil {
						return fmt.Errorf("quarantine grant %s: %w", g.GrantID, err)
					}
					g.InviteTokenHash = ""
					revoked = append(revoked, g)
					continue
				}
				if err := store.RestoreShareGrant(ctx, g); err != nil {
					return fmt.Errorf("restore grant %s: %w", g.GrantID, err)
				}
			}
			if len(revoked) > 0 {
				return store.ReconcileRevokedGrants(ctx, revoked)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("hydrate grants: %w", err)
		}
	}
	if d.routesTable != "" {
		err := d.restorePages(ctx, d.routesTable, func(ctx context.Context, rows []map[string]types.AttributeValue) error {
			var deleted []*integrationRoute
			for _, raw := range rows {
				var item dynamoRouteItem
				if err := attributevalue.UnmarshalMap(raw, &item); err != nil {
					return fmt.Errorf("unmarshal route: %w", err)
				}
				if item.RouteID == "" {
					continue
				}
				r := dynamoItemToRoute(item)
				if r.Status == "revoked" {
					deleted = append(deleted, r)
					continue
				}
				if err := store.RestoreIntegrationRoute(ctx, r); err != nil {
					return fmt.Errorf("restore route %s: %w", r.RouteID, err)
				}
			}
			if len(deleted) > 0 {
				return store.ReconcileDeletedRoutes(ctx, deleted)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("hydrate routes: %w", err)
		}
	}
	return nil
}
