package gateway

import (
	"context"
	"fmt"
)

// getIntegrationRoute loads a route from the live state store and, on a miss,
// attempts to rehydrate it from the durable store so route management keeps
// working after Redis eviction or incomplete startup hydration.
func (h *Handler) getIntegrationRoute(ctx context.Context, routeID string) (*integrationRoute, bool, error) {
	route, found, err := h.store.GetIntegrationRoute(ctx, routeID)
	if err != nil || found || h.durable == nil {
		return route, found, err
	}

	ctx, cancel := context.WithTimeout(ctx, durableRestoreBudget)
	defer cancel()
	durableRoute, durableFound, err := h.durable.GetRouteByID(ctx, routeID)
	if err != nil {
		return nil, false, err
	}
	if !durableFound || durableRoute == nil || durableRoute.Status == "revoked" {
		return nil, false, nil
	}

	if err := h.store.RestoreIntegrationRoute(ctx, durableRoute); err != nil {
		return nil, false, fmt.Errorf("rehydrate route %s: %w", routeID, err)
	}
	// A live mutation or deletion can win while the durable read is in flight.
	return h.store.GetIntegrationRoute(ctx, routeID)
}

// A create may have committed in DynamoDB despite a lost response. Its live
// rollback blocks restoration, including while a failed tombstone is retried.
// DELETE can prove ownership directly against the base key without restoring
// the route or waiting for the secondary index or deletion barrier to settle.
func (h *Handler) routeForDeletion(ctx context.Context, ownerUID, routeID string) (*integrationRoute, bool, error) {
	if h.durable == nil || h.durable.routesTable == "" {
		return h.getIntegrationRoute(ctx, routeID)
	}
	if route, found, err := h.store.GetIntegrationRoute(ctx, routeID); err != nil || found {
		return route, found, err
	}
	ctx, cancel := context.WithTimeout(ctx, durableRestoreBudget)
	defer cancel()
	return h.durable.getRouteForOwner(ctx, ownerUID, routeID)
}
