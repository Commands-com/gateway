package gateway

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v3"
)

// Each limiter retains at most one window of bounded, owned keys. Reject
// new keys at capacity without evicting existing clients' active limits.
const maxFixedWindowKeys = 65536

type fixedWindowLimiter struct {
	mu        sync.Mutex
	limit     int
	windowSec int64
	windowID  int64
	counters  map[string]int
}

func newFixedWindowLimiter(limit int, window time.Duration) *fixedWindowLimiter {
	if window <= 0 {
		window = time.Minute
	}
	windowSec := int64(window / time.Second)
	if windowSec <= 0 {
		windowSec = 1
	}
	return &fixedWindowLimiter{
		limit:     limit,
		windowSec: windowSec,
		counters:  make(map[string]int),
	}
}

func (l *fixedWindowLimiter) Allow(key string, now time.Time) bool {
	if l == nil || l.limit <= 0 {
		return true
	}
	key = strings.TrimSpace(key)
	if key == "" {
		key = "_"
	}

	windowID := now.Unix() / l.windowSec

	l.mu.Lock()
	defer l.mu.Unlock()

	// A caller can have sampled the previous window before waiting on mu.
	// Never let a later lock acquisition roll all counters back.
	if windowID > l.windowID {
		clear(l.counters)
		l.windowID = windowID
	}
	count, exists := l.counters[key]
	if count >= l.limit || (!exists && len(l.counters) >= maxFixedWindowKeys) {
		return false
	}
	// Fiber may return a borrowed slice of its reusable request buffer.
	l.counters[strings.Clone(key)] = count + 1
	return true
}

type IngressRateLimiter struct {
	window  time.Duration
	global  *fixedWindowLimiter
	byIP    *fixedWindowLimiter
	byRoute *fixedWindowLimiter
}

// OAuthRateLimiter applies per-IP rate limiting to OAuth endpoints.
type OAuthRateLimiter struct {
	window time.Duration
	byIP   *fixedWindowLimiter
}

func NewIngressRateLimiter(globalLimit, ipLimit, routeLimit int, window time.Duration) *IngressRateLimiter {
	if window <= 0 {
		window = time.Minute
	}
	return &IngressRateLimiter{
		window:  window,
		global:  newFixedWindowLimiter(globalLimit, window),
		byIP:    newFixedWindowLimiter(ipLimit, window),
		byRoute: newFixedWindowLimiter(routeLimit, window),
	}
}

func (l *IngressRateLimiter) GlobalMiddleware() fiber.Handler {
	return func(c fiber.Ctx) error {
		if l.global.Allow("global", time.Now().UTC()) {
			return c.Next()
		}
		c.Set("Retry-After", strconv.Itoa(int(l.window.Seconds())))
		return c.SendStatus(fiber.StatusTooManyRequests)
	}
}

func (l *IngressRateLimiter) IPMiddleware() fiber.Handler {
	return func(c fiber.Ctx) error {
		key := strings.TrimSpace(c.IP())
		if l.byIP.Allow(key, time.Now().UTC()) {
			return c.Next()
		}
		c.Set("Retry-After", strconv.Itoa(int(l.window.Seconds())))
		return c.SendStatus(fiber.StatusTooManyRequests)
	}
}

func (l *IngressRateLimiter) RouteMiddleware() fiber.Handler {
	return func(c fiber.Ctx) error {
		key := c.Params("route_id")
		if !routeIDPattern.MatchString(key) {
			return c.SendStatus(fiber.StatusNotFound)
		}
		if l.byRoute.Allow(key, time.Now().UTC()) {
			return c.Next()
		}
		c.Set("Retry-After", strconv.Itoa(int(l.window.Seconds())))
		return c.SendStatus(fiber.StatusTooManyRequests)
	}
}

func NewOAuthRateLimiter(ipLimit int, window time.Duration) *OAuthRateLimiter {
	if window <= 0 {
		window = time.Minute
	}
	return &OAuthRateLimiter{
		window: window,
		byIP:   newFixedWindowLimiter(ipLimit, window),
	}
}

func (l *OAuthRateLimiter) Middleware() fiber.Handler {
	return func(c fiber.Ctx) error {
		key := strings.TrimSpace(c.IP())
		if l.byIP.Allow(key, time.Now().UTC()) {
			return c.Next()
		}
		c.Set("Retry-After", strconv.Itoa(int(l.window.Seconds())))
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": "too_many_requests"})
	}
}
