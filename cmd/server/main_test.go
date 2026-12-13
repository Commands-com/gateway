package main

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestServeUntilShutdownWaitsForPostShutdownCleanup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	shutdownStarted := make(chan struct{})
	allowCleanup := make(chan struct{})
	listenReleased := make(chan struct{})
	var shutdownCalls atomic.Int32

	done := make(chan error, 1)
	go func() {
		done <- serveUntilShutdown(
			ctx,
			func(markReady func()) error {
				markReady()
				<-listenReleased
				return http.ErrServerClosed
			},
			func() error {
				shutdownCalls.Add(1)
				close(shutdownStarted)
				// Model Fiber: its listener can return before OnPostShutdown
				// resource cleanup has completed.
				close(listenReleased)
				<-allowCleanup
				return nil
			},
		)
	}()
	cancel()
	select {
	case <-shutdownStarted:
	case <-time.After(time.Second):
		t.Fatal("shutdown did not start")
	}
	select {
	case err := <-done:
		t.Fatalf("serve returned before post-shutdown cleanup: %v", err)
	case <-time.After(25 * time.Millisecond):
	}
	close(allowCleanup)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned shutdown error: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("serve did not return after post-shutdown cleanup")
	}
	if calls := shutdownCalls.Load(); calls != 1 {
		t.Fatalf("shutdown calls: want 1, got %d", calls)
	}
}

func TestServeUntilShutdownSkipsListenWhenAlreadyCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var listenCalls atomic.Int32
	var shutdownCalls atomic.Int32
	err := serveUntilShutdown(
		ctx,
		func(func()) error { listenCalls.Add(1); return nil },
		func() error { shutdownCalls.Add(1); return nil },
	)
	if err != nil {
		t.Fatal(err)
	}
	if calls := listenCalls.Load(); calls != 0 {
		t.Fatalf("already-cancelled startup called Listen %d time(s)", calls)
	}
	if calls := shutdownCalls.Load(); calls != 1 {
		t.Fatalf("already-cancelled startup called Shutdown %d time(s)", calls)
	}
}

func TestServeUntilShutdownWaitsForListenerReadiness(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	allowReady := make(chan struct{})
	listenExit := make(chan struct{})
	shutdownStarted := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- serveUntilShutdown(ctx, func(markReady func()) error {
			cancel()
			<-allowReady
			markReady()
			<-listenExit
			return http.ErrServerClosed
		}, func() error {
			close(shutdownStarted)
			close(listenExit)
			return nil
		})
	}()
	select {
	case <-shutdownStarted:
		t.Fatal("shutdown ran before listener readiness")
	case <-time.After(25 * time.Millisecond):
	}
	close(allowReady)
	select {
	case <-shutdownStarted:
	case <-time.After(time.Second):
		t.Fatal("shutdown did not run after listener readiness")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("serve did not finish")
	}
}
