package gateway

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func TestRedisMessageBusCloseJoinsBlockedTunnelSubscriber(t *testing.T) {
	rdb := newTestRedisClient(t)
	bus := NewRedisMessageBus(rdb)
	routeID := "redis-bus-close-blocked-route"
	downstream := make(chan TunnelRequestMessage, 1)
	unsub, err := bus.SubscribeTunnelRequests(context.Background(), routeID, downstream)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer unsub()

	if err := bus.PublishTunnelRequest(context.Background(), routeID, TunnelRequestMessage{RequestID: "first"}); err != nil {
		t.Fatalf("publish first: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for len(downstream) != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(downstream) != 1 {
		t.Fatal("first delivery did not fill downstream channel")
	}
	if err := bus.PublishTunnelRequest(context.Background(), routeID, TunnelRequestMessage{RequestID: "second"}); err != nil {
		t.Fatalf("publish second: %v", err)
	}
	// Give the forwarding callback time to receive the second Redis message and
	// block on the deliberately full downstream channel.
	time.Sleep(25 * time.Millisecond)

	done := make(chan struct{})
	go func() {
		bus.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel and join blocked subscription callback")
	}

	bus.mu.Lock()
	remaining := bus.tunnelReqSubs[routeID]
	bus.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("Close returned with %d tunnel subscription(s) still registered", remaining)
	}
	if _, err := bus.SubscribeTunnelRequests(context.Background(), routeID, downstream); err == nil {
		t.Fatal("subscription admitted after Close")
	}
}

func TestRedisMessageBusCloseJoinsUnconfirmedSubscriptionSetup(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	commandSeen := make(chan struct{})
	go func() {
		buf := make([]byte, 4096)
		if _, err := serverConn.Read(buf); err == nil {
			close(commandSeen)
		}
		// Deliberately withhold every Redis reply until Close cancels the
		// subscription context and closes the pipe.
		buf = make([]byte, 4096)
		for {
			if _, err := serverConn.Read(buf); err != nil {
				return
			}
		}
	}()
	rdb := redis.NewClient(&redis.Options{
		Addr:                  "withheld-subscribe-confirmation",
		Dialer:                func(context.Context, string, string) (net.Conn, error) { return clientConn, nil },
		MaxRetries:            -1,
		ReadTimeout:           -1,
		WriteTimeout:          -1,
		ContextTimeoutEnabled: true,
		Protocol:              2,
	})
	defer rdb.Close()
	bus := NewRedisMessageBus(rdb)
	subscribeDone := make(chan error, 1)
	go func() {
		_, err := bus.SubscribeTunnelRequests(context.Background(), "unconfirmed-close-route", make(chan TunnelRequestMessage))
		subscribeDone <- err
	}()
	select {
	case <-commandSeen:
	case <-time.After(time.Second):
		t.Fatal("subscription setup never reached Redis")
	}

	closeDone := make(chan struct{})
	go func() {
		bus.Close()
		close(closeDone)
	}()
	select {
	case <-closeDone:
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel and join unconfirmed subscription setup")
	}
	select {
	case err := <-subscribeDone:
		if err == nil {
			t.Fatal("unconfirmed subscription succeeded during Close")
		}
	case <-time.After(time.Second):
		t.Fatal("Subscribe remained blocked after Close returned")
	}
}
