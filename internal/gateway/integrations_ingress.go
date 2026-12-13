package gateway

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"regexp"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
)

const (
	publicIngressAllowMethods        = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
	publicIngressDefaultAllowHeaders = "Content-Type, Accept, X-Webchat-Secret"
	publicIngressMaxAgeSeconds       = "86400"
	publicIngressVaryHeader          = "Origin, Access-Control-Request-Headers"
)

// PublicIngressSecurityHeaders runs before the rate limiters and also covers
// preflight, error and unmatched responses under /integrations.
func PublicIngressSecurityHeaders(c fiber.Ctx) error {
	if !allowPublicIngress(c) {
		return c.SendStatus(fiber.StatusForbidden)
	}
	return c.Next()
}

func allowPublicIngress(c fiber.Ctx) bool {
	c.Set(fiber.HeaderContentSecurityPolicy, "default-src 'none'; frame-ancestors 'none'; sandbox")
	c.Set(fiber.HeaderXContentTypeOptions, "nosniff")
	c.Set(fiber.HeaderXFrameOptions, "DENY")
	c.Set(fiber.HeaderReferrerPolicy, "no-referrer")
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.Get("Service-Worker") == "" && !strings.EqualFold(strings.TrimSpace(c.Get("Sec-Fetch-Dest")), "serviceworker")
}

func (h *Handler) HandlePublicIngress(c fiber.Ctx) error {
	// Embedded consumers can mount the handler without the app middleware.
	if !allowPublicIngress(c) {
		return c.SendStatus(fiber.StatusForbidden)
	}
	corsEnabled := applyPublicIngressCORSHeaders(c)

	// The message bus can retain a request past the Fiber handler's lifetime.
	// Copy strings backed by Fiber's pooled request buffers before handing off.
	routeID := strings.Clone(strings.TrimSpace(c.Params("route_id")))
	routeToken := strings.TrimSpace(c.Params("route_token"))
	if routeID == "" || routeToken == "" {
		return c.SendStatus(fiber.StatusNotFound)
	}
	if strings.EqualFold(c.Method(), fiber.MethodOptions) {
		return c.SendStatus(fiber.StatusNoContent)
	}

	now := time.Now().UTC()
	route, found, err := h.getIntegrationRoute(c.Context(), routeID)
	if err != nil {
		return c.SendStatus(fiber.StatusServiceUnavailable)
	}
	var routeCopy integrationRoute
	if found && route != nil {
		routeCopy = *route
	}
	if !found {
		return c.SendStatus(fiber.StatusNotFound)
	}

	if !constantTimeRouteTokenMatch(&routeCopy, routeToken, now) {
		return c.SendStatus(fiber.StatusNotFound)
	}
	if routeCopy.TokenExpiresAt != "" {
		expiresAt, err := time.Parse(time.RFC3339, routeCopy.TokenExpiresAt)
		if err != nil || !now.Before(expiresAt) {
			return c.SendStatus(fiber.StatusNotFound)
		}
	}
	if routeCopy.Status != "active" {
		return c.SendStatus(fiber.StatusServiceUnavailable)
	}
	activationToken := strings.TrimSpace(routeCopy.ActivationStatusToken)
	if activationToken == "" {
		return c.SendStatus(fiber.StatusServiceUnavailable)
	}

	// Enforce body size limit BEFORE reading the body into memory to prevent
	// large requests from being fully buffered before rejection. Check
	// Content-Length header first (cheap), then verify actual body length.
	maxBody := routeCopy.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultIntegrationMaxBodyBytes
	}
	if contentLen := c.Request().Header.ContentLength(); contentLen > maxBody {
		return c.SendStatus(fiber.StatusRequestEntityTooLarge)
	}
	bodyBytes := c.Body()
	if len(bodyBytes) > maxBody {
		return c.SendStatus(fiber.StatusRequestEntityTooLarge)
	}

	if err := h.store.TouchIntegrationRouteLastUsed(c.Context(), routeID, now.Format(time.RFC3339)); err != nil {
		slog.Warn("route touch failed", "route", routeID, "err", err)
	}

	headers := make([][]string, 0)
	c.Request().Header.VisitAll(func(key, value []byte) {
		head := string(key)
		headLower := strings.ToLower(head)
		if headLower == "host" || headLower == "connection" || headLower == "transfer-encoding" {
			return
		}
		headers = append(headers, []string{head, string(value)})
	})

	requestID := "req_" + uuid.New().String()[:12]
	rawTarget := strings.Clone(c.OriginalURL())
	bodyBase64 := ""
	if len(bodyBytes) > 0 {
		bodyBase64 = base64.StdEncoding.EncodeToString(bodyBytes)
	}

	scheme := "https"
	if strings.EqualFold(c.Scheme(), "http") {
		scheme = "http"
	}
	host := strings.Clone(c.Hostname())
	authority := c.Host()
	if host == "" {
		host, authority = "localhost", "localhost"
	}

	requestFrame := map[string]any{
		"type":              "tunnel.request",
		"request_id":        requestID,
		"route_id":          routeID,
		"method":            strings.Clone(c.Method()),
		"scheme":            scheme,
		"host":              host,
		"external_url":      fmt.Sprintf("%s://%s%s", scheme, authority, rawTarget),
		"raw_target":        rawTarget,
		"raw_target_base64": base64.StdEncoding.EncodeToString([]byte(rawTarget)),
		"path":              strings.Clone(c.Path()),
		"query":             string(c.Request().URI().QueryString()),
		"headers":           headers,
		"body_base64":       bodyBase64,
		"received_at":       now.Format(time.RFC3339),
		"deadline_ms":       routeCopy.DeadlineMs,
	}

	deadline := time.Duration(routeCopy.DeadlineMs) * time.Millisecond
	if deadline <= 0 {
		deadline = time.Duration(defaultIntegrationDeadlineMS) * time.Millisecond
	}

	// Use a detached context for sendTunnelRequest because it spawns
	// background goroutines that outlive the Fiber handler. Fiber recycles
	// the underlying fasthttp.RequestCtx after the handler returns, so
	// passing c.Context() would cause data races or panics.
	// The route deadline starts when ingress was accepted, not after body,
	// subscription, and routing setup. Preserve that absolute budget across
	// nodes so delayed setup cannot outlive the HTTP request and still launch a
	// device-side action.
	tunnelCtx, tunnelCancel := context.WithDeadline(context.Background(), now.Add(deadline))
	defer tunnelCancel()
	inflight, err := h.sendTunnelRequest(tunnelCtx, routeID, activationToken, requestFrame)
	if err != nil {
		slog.Warn("tunnel send failed", "route", routeID, "err", err)
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(tunnelCtx.Err(), context.DeadlineExceeded) {
			return c.SendStatus(fiber.StatusGatewayTimeout)
		}
		return c.SendStatus(fiber.StatusServiceUnavailable)
	}
	select {
	case resp := <-inflight.responseCh:
		return sendPublicIngressResponse(c, resp, corsEnabled)
	case <-tunnelCtx.Done():
		slog.Warn("deadline exceeded", "route", routeID, "request", requestID, "deadline_ms", routeCopy.DeadlineMs)
		return c.SendStatus(fiber.StatusGatewayTimeout)
	}
}

// Check the complete response before setting any agent-provided headers. Both
// local and cross-node replies pass through this final HTTP boundary.
func sendPublicIngressResponse(c fiber.Ctx, resp *tunnelResponse, corsEnabled bool) error {
	if resp == nil || resp.Status < 200 || resp.Status > 599 {
		return c.SendStatus(fiber.StatusBadGateway)
	}
	body, err := base64.StdEncoding.DecodeString(resp.BodyBase64)
	if err != nil {
		return c.SendStatus(fiber.StatusBadGateway)
	}

	var contentType string
	attachment := false
	for _, pair := range resp.Headers {
		if len(pair) != 2 || !tunnelHeaderName.MatchString(pair[0]) || invalidTunnelHeaderValue.MatchString(pair[1]) {
			continue
		}
		key, value := pair[0], pair[1]
		lower := strings.ToLower(key)
		if isBlockedTunnelResponseHeader(lower) {
			continue
		}
		switch lower {
		case "content-type":
			if contentType != "" || !passiveTunnelContentType(value) {
				attachment = true
			}
			contentType = value
			continue
		case "vary":
			if corsEnabled {
				value = combineHeaderValueTokens(publicIngressVaryHeader, value)
			}
		}
		c.Set(key, value)
	}
	// A tunnel may provide arbitrary bytes but must not host an executable
	// browser resource on the gateway origin. Preserve the bytes for clients.
	switch {
	case attachment:
		c.Set(fiber.HeaderContentType, "application/octet-stream")
		c.Set(fiber.HeaderContentDisposition, "attachment")
	case contentType != "":
		c.Set(fiber.HeaderContentType, contentType)
	case len(body) > 0:
		c.Set(fiber.HeaderContentType, "text/plain; charset=utf-8")
	}
	return c.Status(resp.Status).Send(body)
}

// Only recognized passive types can be rendered inline. Unknown or malformed
// types (including ambiguous duplicate Content-Type fields) are downloads.
func passiveTunnelContentType(value string) bool {
	mediaType, _, err := mime.ParseMediaType(value)
	if err != nil {
		return false
	}
	switch mediaType {
	case "text/plain", "text/event-stream", "application/json", "application/x-www-form-urlencoded",
		"image/jpeg", "image/png", "image/gif", "image/webp", "image/avif":
		return true
	}
	return strings.HasPrefix(mediaType, "application/") && strings.HasSuffix(mediaType, "+json") &&
		!strings.Contains(mediaType, "javascript") && !strings.Contains(mediaType, "ecmascript")
}

func applyPublicIngressCORSHeaders(c fiber.Ctx) bool {
	origin := strings.TrimSpace(c.Get("Origin"))
	if origin == "" {
		return false
	}

	allowHeaders := strings.TrimSpace(c.Get("Access-Control-Request-Headers"))
	if allowHeaders == "" {
		allowHeaders = publicIngressDefaultAllowHeaders
	}

	c.Set("Access-Control-Allow-Origin", origin)
	c.Set("Access-Control-Allow-Methods", publicIngressAllowMethods)
	c.Set("Access-Control-Allow-Headers", allowHeaders)
	c.Set("Access-Control-Max-Age", publicIngressMaxAgeSeconds)
	c.Set("Vary", publicIngressVaryHeader)
	return true
}

func combineHeaderValueTokens(values ...string) string {
	seen := make(map[string]struct{})
	ordered := make([]string, 0)
	for _, value := range values {
		for _, token := range strings.Split(value, ",") {
			trimmed := strings.TrimSpace(token)
			if trimmed == "" {
				continue
			}
			key := strings.ToLower(trimmed)
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			ordered = append(ordered, trimmed)
		}
	}
	return strings.Join(ordered, ", ")
}

// blockedTunnelResponseHeaders is the set of HTTP headers that must not be
// passed through from the agent's tunnel response to the public HTTP client.
// These include hop-by-hop headers, headers that could cause HTTP desync, and
// security-sensitive headers that could enable session fixation. Browser-facing
// CORS for public ingress is owned by the gateway and applied above.
var blockedTunnelResponseHeaders = map[string]struct{}{
	"service-worker-allowed":              {},
	"content-security-policy":             {},
	"content-security-policy-report-only": {},
	"content-disposition":                 {},
	"clear-site-data":                     {},
	"refresh":                             {},
	"x-content-type-options":              {},
	"x-frame-options":                     {},
	"referrer-policy":                     {},
	"cache-control":                       {},
	"strict-transport-security":           {},
	"alt-svc":                             {},
	"report-to":                           {},
	"reporting-endpoints":                 {},
	"nel":                                 {},
	"link":                                {},
	"www-authenticate":                    {},
	"proxy-connection":                    {},
	"host":                                {},
	"connection":                          {},
	"transfer-encoding":                   {},
	"content-length":                      {},
	"set-cookie":                          {},
	"set-cookie2":                         {},
	"proxy-authenticate":                  {},
	"proxy-authorization":                 {},
	"te":                                  {},
	"trailer":                             {},
	"upgrade":                             {},
	"keep-alive":                          {},
}

func isBlockedTunnelResponseHeader(headerLower string) bool {
	_, blocked := blockedTunnelResponseHeaders[headerLower]
	return blocked || strings.HasPrefix(headerLower, "access-control-")
}

// RFC 9110 field names use the ASCII token alphabet. Field values may contain
// horizontal tabs but no other control characters.
var tunnelHeaderName = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9a-zA-Z-]+$")
var invalidTunnelHeaderValue = regexp.MustCompile("[\\x00-\\x08\\x0a-\\x1f\\x7f]")
