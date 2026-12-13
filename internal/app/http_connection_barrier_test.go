package app

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"

	"oss-commands-gateway/internal/config"
)

func shutdownBarrierTestConfig() *config.Config {
	return &config.Config{
		Port:                        "8080",
		PublicBaseURL:               "http://localhost:8080",
		AllowOrigins:                []string{"*"},
		RedirectAllowlist:           []string{"urn:ietf:wg:oauth:2.0:oob"},
		FrontendURL:                 "https://example.com",
		JWTSigningKey:               "test-signing-key-that-is-at-least-thirty-two-bytes",
		AccessTokenTTL:              time.Hour,
		AuthCodeTTL:                 5 * time.Minute,
		RefreshTokenTTL:             24 * time.Hour,
		DemoTokenTTL:                time.Hour,
		Audience:                    "commands-gateway",
		StateBackend:                config.StateBackendMemory,
		AuthMode:                    config.AuthModeDemo,
		IngressRateWindowSeconds:    60,
		IngressGlobalLimitPerWindow: 1000,
		IngressIPLimitPerWindow:     1000,
		IngressRouteLimitPerWindow:  1000,
	}
}

func listenForShutdownBarrierTest(t *testing.T, app *fiber.App) (net.Listener, <-chan error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- app.Listener(listener) }()
	t.Cleanup(func() { _ = listener.Close() })
	return listener, serveDone
}

func waitForConnectionAdmission(t *testing.T, app *fiber.App) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for app.Server().GetCurrentConcurrency() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("connection was not admitted by fasthttp")
		}
		time.Sleep(time.Millisecond)
	}
}

func waitForServeExit(t *testing.T, serveDone <-chan error) {
	t.Helper()
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("serve returned an error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("listener did not exit after shutdown")
	}
}

func TestShutdownTimeoutClosesIncompleteHeaderBeforeResourceTeardown(t *testing.T) {
	app, err := New(shutdownBarrierTestConfig())
	if err != nil {
		t.Fatalf("app init: %v", err)
	}

	handlerEntered := make(chan struct{}, 1)
	app.Get("/late-after-shutdown", func(c fiber.Ctx) error {
		handlerEntered <- struct{}{}
		return c.SendStatus(fiber.StatusNoContent)
	})
	listener, serveDone := listenForShutdownBarrierTest(t, app)

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET /late-after-shutdown HTTP/1.1\r\nHost: test")); err != nil {
		t.Fatalf("write partial request: %v", err)
	}
	waitForConnectionAdmission(t, app)

	shutdownDone := make(chan error, 1)
	go func() { shutdownDone <- app.ShutdownWithTimeout(20 * time.Millisecond) }()
	select {
	case err := <-shutdownDone:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdown error = %v, want context deadline exceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("bounded shutdown did not force-close an incomplete request")
	}

	// Sending the rest of the header cannot resurrect the request after the
	// shutdown hook has closed gateway resources. A local write can race the
	// peer FIN and appear successful, so use the read side as the definitive
	// transport signal and independently assert that the handler never ran.
	_, _ = conn.Write([]byte("\r\n\r\n"))
	if err := conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	if _, err := conn.Read(one[:]); err == nil {
		t.Fatal("incomplete request connection remained readable after shutdown")
	} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatal("incomplete request connection remained open after shutdown")
	}
	select {
	case <-handlerEntered:
		t.Fatal("an incomplete request entered its handler after shutdown")
	case <-time.After(25 * time.Millisecond):
	}
	waitForServeExit(t, serveDone)
}

func TestShutdownTimeoutForceClosesAndJoinsRunningRequest(t *testing.T) {
	app, err := New(shutdownBarrierTestConfig())
	if err != nil {
		t.Fatalf("app init: %v", err)
	}

	requestStarted := make(chan struct{})
	requestFinished := make(chan struct{})
	releaseRequest := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(releaseRequest) }) })
	app.Get("/running-at-shutdown", func(c fiber.Ctx) error {
		close(requestStarted)
		<-releaseRequest
		close(requestFinished)
		return c.SendStatus(fiber.StatusNoContent)
	})
	postShutdownReached := make(chan struct{})
	app.Hooks().OnPostShutdown(func(_ error) error {
		close(postShutdownReached)
		return nil
	})
	listener, serveDone := listenForShutdownBarrierTest(t, app)

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET /running-at-shutdown HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatalf("write request: %v", err)
	}
	select {
	case <-requestStarted:
	case <-time.After(time.Second):
		t.Fatal("request handler did not start")
	}

	shutdownDone := make(chan error, 1)
	go func() { shutdownDone <- app.ShutdownWithTimeout(20 * time.Millisecond) }()
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	if _, err := conn.Read(one[:]); err == nil {
		t.Fatal("running request connection was not force-closed")
	} else if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		t.Fatal("running request connection was not force-closed before the read deadline")
	}

	select {
	case err := <-shutdownDone:
		t.Fatalf("shutdown returned before its running callback exited: %v", err)
	default:
	}
	select {
	case <-postShutdownReached:
		t.Fatal("post-shutdown resource teardown advanced past a running callback")
	default:
	}
	select {
	case <-requestFinished:
		t.Fatal("test request unexpectedly finished before release")
	default:
	}

	releaseOnce.Do(func() { close(releaseRequest) })
	select {
	case <-requestFinished:
	case <-time.After(time.Second):
		t.Fatal("request did not finish after release")
	}
	select {
	case err := <-shutdownDone:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdown error = %v, want context deadline exceeded", err)
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown did not join the released request")
	}
	select {
	case <-postShutdownReached:
	case <-time.After(time.Second):
		t.Fatal("post-shutdown hooks did not run after request join")
	}
	waitForServeExit(t, serveDone)
}
