package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFixedWindowCardinalityAndExpiry(t *testing.T) {
	lim := newFixedWindowLimiter(2, time.Minute)
	now := time.Unix(6000, 0)
	for i := range maxFixedWindowKeys {
		if !lim.Allow(strconv.Itoa(i), now) {
			t.Fatal("early capacity failure", i)
		}
	}
	if lim.Allow("extra", now) || !lim.Allow("1", now) || lim.Allow("1", now) {
		t.Fatal("capacity must preserve active allowances and limits")
	}
	later := now.Add(time.Minute)
	if !lim.Allow("extra", later) || len(lim.counters) != 1 {
		t.Fatal("expired window retained")
	}
	if !lim.Allow("extra", now) || lim.Allow("extra", later) {
		t.Fatal("out-of-order arrival reset the window")
	}
}

func TestTunnelRouteBatches(t *testing.T) {
	ctx := context.Background()
	ids := make([]any, maxIntegrationRoutesPerOwner)
	for i := range ids {
		id := fmt.Sprintf("rt_%032x", i)
		if i%2 == 0 {
			ids[i] = id
		} else {
			ids[i] = map[string]string{"route_id": id}
		}
	}
	data, _ := json.Marshal(ids)
	if got, err := decodeTunnelRoutes(ctx, data); err != nil || len(got) != len(ids) || got[0] != ids[0] {
		t.Fatalf("valid batch: %v %v", got, err)
	}
	extra, _ := json.Marshal(append(ids, ids[0]))
	for _, bad := range []string{string(extra), `["invalid"]`, `[{"route_id":1}]`, `[null]`, `{}`, strings.Repeat(" ", maxTunnelControlBytes+1)} {
		if _, err := decodeTunnelRoutes(ctx, []byte(bad)); !errors.Is(err, errInvalidTunnelRoutes) {
			t.Fatalf("invalid routes: %v", err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := decodeTunnelRoutes(canceled, data); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled batch: %v", err)
	}
	for _, kind := range []string{"tunnel.activate", "tunnel.deactivate"} {
		payload, _ := json.Marshal(map[string]any{"type": kind, "routes": ids, "padding": strings.Repeat(" ", maxTunnelControlBytes)})
		if _, err := decodeTunnelFrame(payload); err == nil {
			t.Fatal("accepted large control message", kind)
		}
	}
}

func TestTunnelResponseCodeAndHeaderBounds(t *testing.T) {
	for _, code := range []string{"0", "101", "600", "200.5", "null", `"201"`, "false"} {
		frame, err := decodeTunnelFrame([]byte(`{"type":"tunnel.response","body_base64":"YQ==","status":` + code + `}`))
		if err != nil {
			t.Fatal(err)
		}
		if resp := frame.response(); resp.Status != 502 || resp.BodyBase64 != "" {
			t.Fatalf("unexpected response for status %s", code)
		}
	}
	valid, err := decodeTunnelFrame([]byte(`{"type":"tunnel.response","status":201,"headers":[["Content-Type","text/plain"]],"body_base64":"` + strings.Repeat("A", maxTunnelControlBytes+4) + `"}`))
	if err != nil || valid.response().Status != 201 || len(valid.response().Headers) != 1 {
		t.Fatal("valid large response rejected", err)
	}
	valid.Headers = json.RawMessage(strings.Repeat(" ", maxTunnelHeaderBytes+1))
	if valid.response().Status != 502 {
		t.Fatal("oversized header section accepted")
	}
}
