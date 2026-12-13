package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"oss-commands-gateway/internal/app"
	"oss-commands-gateway/internal/config"
)

const gracefulShutdownTimeout = 30 * time.Second

type shutdownOutcome struct {
	started bool
	err     error
}

type shutdownReadyListener struct {
	net.Listener
	once  sync.Once
	ready func()
}

func (l *shutdownReadyListener) Accept() (net.Conn, error) {
	// fasthttp records the listener immediately before its first Accept call,
	// so this is the first point at which Shutdown cannot race ahead of
	// listener installation.
	l.once.Do(l.ready)
	return l.Listener.Accept()
}

// serveUntilShutdown keeps the process alive until the entire shutdown call,
// including Fiber's post-shutdown hooks, has completed. Closing the listener
// makes Listen return before those hooks necessarily finish, so a
// fire-and-forget shutdown goroutine can otherwise be cut off by process exit.
func serveUntilShutdown(
	ctx context.Context,
	listen func(markReady func()) error,
	shutdown func() error,
) error {
	if ctx.Err() != nil {
		// Do not start a fresh listener after shutdown has already been
		// requested. Run cleanup synchronously so startup resources still obey
		// the same post-shutdown ownership order.
		return shutdown()
	}
	listenReturned := make(chan struct{})
	listenReady := make(chan struct{})
	var readyOnce sync.Once
	markReady := func() { readyOnce.Do(func() { close(listenReady) }) }
	shutdownDone := make(chan shutdownOutcome, 1)
	go func() {
		select {
		case <-ctx.Done():
			select {
			case <-listenReady:
				shutdownDone <- shutdownOutcome{started: true, err: shutdown()}
			case <-listenReturned:
				shutdownDone <- shutdownOutcome{}
			}
		case <-listenReturned:
			// If the signal and listener exit raced, still run shutdown. In
			// the ordinary unexpected-listener-error case there is nothing to
			// drain and the caller should receive that error directly.
			if ctx.Err() != nil {
				shutdownDone <- shutdownOutcome{started: true, err: shutdown()}
			} else {
				shutdownDone <- shutdownOutcome{}
			}
		}
	}()

	listenErr := listen(markReady)
	close(listenReturned)
	outcome := <-shutdownDone
	if outcome.started {
		var errs []error
		if listenErr != nil && !errors.Is(listenErr, http.ErrServerClosed) {
			errs = append(errs, listenErr)
		}
		if outcome.err != nil {
			errs = append(errs, fmt.Errorf("shutdown failed: %w", outcome.err))
		}
		return errors.Join(errs...)
	}
	return listenErr
}

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("configuration error: %v", err)
	}

	server, err := app.New(cfg)
	if err != nil {
		log.Fatalf("startup failed: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	listener, err := net.Listen("tcp", net.JoinHostPort(cfg.BindAddress, cfg.Port))
	if err != nil {
		log.Fatalf("listen failed: %v", err)
	}
	defer listener.Close()

	if err := serveUntilShutdown(
		ctx,
		func(markReady func()) error {
			return server.Listener(&shutdownReadyListener{Listener: listener, ready: markReady})
		},
		func() error { return server.ShutdownWithTimeout(gracefulShutdownTimeout) },
	); err != nil {
		log.Fatalf("server exited: %v", err)
	}
}
