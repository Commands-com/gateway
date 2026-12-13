package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
)

const (
	// 10 MiB of application data encoded as base64 plus JSON framing.
	maxTunnelFrameSize    = 16 << 20
	maxTunnelControlBytes = 64 << 10
	maxTunnelHeaderBytes  = 64 << 10
)

var errInvalidTunnelRoutes = errors.New("invalid_routes")

// Avoid expanding arbitrary inbound JSON into a generic object tree.
type inboundTunnelFrame struct {
	Type       string          `json:"type"`
	RequestID  string          `json:"request_id"`
	Routes     json.RawMessage `json:"routes"`
	Status     json.RawMessage `json:"status"`
	Headers    json.RawMessage `json:"headers"`
	BodyBase64 string          `json:"body_base64"`
}

func decodeTunnelFrame(payload []byte) (inboundTunnelFrame, error) {
	var frame inboundTunnelFrame
	if len(payload) > maxTunnelFrameSize {
		return frame, errors.New("frame_too_large")
	}
	if json.Unmarshal(payload, &frame) != nil {
		return frame, errors.New("invalid_json")
	}
	frame.Type = strings.TrimSpace(frame.Type)
	frame.RequestID = strings.TrimSpace(frame.RequestID)
	if (frame.Type != "tunnel.response" && len(payload) > maxTunnelControlBytes) ||
		len(frame.RequestID) > 1024 || len(frame.Routes) > maxTunnelControlBytes {
		return frame, errors.New("frame_too_large")
	}
	return frame, nil
}

// Validate the whole batch before taking a generation lock or mutating any
// route. Clients may send plain IDs or objects with a route_id field.
func decodeTunnelRoutes(ctx context.Context, data json.RawMessage) ([]string, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if len(data) > maxTunnelControlBytes {
		return nil, errInvalidTunnelRoutes
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if token, err := dec.Token(); err != nil || token != json.Delim('[') {
		return nil, errInvalidTunnelRoutes
	}
	var ids []string
	for dec.More() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if len(ids) >= maxIntegrationRoutesPerOwner {
			return nil, errInvalidTunnelRoutes
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, errInvalidTunnelRoutes
		}
		var id string
		if raw[0] == '{' {
			var entry struct {
				RouteID string `json:"route_id"`
			}
			if json.Unmarshal(raw, &entry) != nil {
				return nil, errInvalidTunnelRoutes
			}
			id = entry.RouteID
		} else if json.Unmarshal(raw, &id) != nil {
			return nil, errInvalidTunnelRoutes
		}
		if !routeIDPattern.MatchString(id) {
			return nil, errInvalidTunnelRoutes
		}
		ids = append(ids, id)
	}
	if token, err := dec.Token(); err != nil || token != json.Delim(']') {
		return nil, errInvalidTunnelRoutes
	}
	return ids, nil
}

// Invalid metadata must complete the waiting request with a 502 instead
// of falling back to success or waiting for the request to expire.
func (f inboundTunnelFrame) response() *tunnelResponse {
	resp := &tunnelResponse{Status: 200, BodyBase64: strings.TrimSpace(f.BodyBase64)}
	if len(f.Status) > 0 {
		var status int
		if json.Unmarshal(f.Status, &status) != nil || status < 200 || status > 599 {
			return &tunnelResponse{Status: 502}
		}
		resp.Status = status
	}
	if len(f.Headers) > 0 && (len(f.Headers) > maxTunnelHeaderBytes || json.Unmarshal(f.Headers, &resp.Headers) != nil) {
		return &tunnelResponse{Status: 502}
	}
	return resp
}
