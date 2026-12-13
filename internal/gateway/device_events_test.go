package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDeviceEventStreamAdmissionAndRelease(t *testing.T) {
	h := newFollowupHandlerWithOptions(nil, HandlerOptions{})
	defer h.Close()
	ctx, finish, _ := h.beginAgentWork()
	defer finish()
	app := newGatewayTestApp(h)
	app.Get("/devices/events", h.GetDeviceEvents)
	check := func(uid string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/devices/events", nil)
		req.Header.Set("X-Test-UID", uid)
		resp, err := app.Test(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("status %d, want %d", resp.StatusCode, want)
		}
	}
	check("", http.StatusUnauthorized)
	var releases []func()
	for i := range maxDeviceStreamsGlobal {
		uid := fmt.Sprintf("user-%d", i/maxDeviceStreamsPerUID)
		release := h.reserveDeviceStream(ctx, uid)
		if release == nil {
			t.Fatalf("stream %d denied early", i)
		}
		releases = append(releases, release)
		if i+1 == maxDeviceStreamsPerUID {
			check(uid, http.StatusTooManyRequests)
		}
	}
	check("another", http.StatusTooManyRequests)
	releases[0]()
	releases[0]() // an early error and a writer exit cannot double-release
	reuse := h.reserveDeviceStream(ctx, "user-0")
	if reuse == nil || h.reserveDeviceStream(ctx, "another") != nil {
		t.Fatal("expected exactly one free slot")
	}
	reuse()
	for _, release := range releases {
		release()
	}
	h.mu.RLock()
	empty := len(h.deviceStreamsByUID) == 0 && h.deviceStreamCount == 0 && h.deviceBusCtx == nil
	h.mu.RUnlock()
	if !empty {
		t.Fatal("device stream accounting leaked after release")
	}
	h.BeginShutdown()
	check("another", http.StatusServiceUnavailable)
}

type countingDeviceBus struct {
	MessageBus
	started, stopped atomic.Int32
}

func (b *countingDeviceBus) SubscribeDeviceEvents(ctx context.Context, ch chan<- struct{}) (func(), error) {
	stop, err := b.MessageBus.SubscribeDeviceEvents(ctx, ch)
	if err != nil {
		return nil, err
	}
	b.started.Add(1)
	return func() {
		stop()
		b.stopped.Add(1)
	}, nil
}

func TestDeviceEventStreamsShareSubscriptionAndFilter(t *testing.T) {
	runForEachBus(t, "device-streams", func(t *testing.T, backend MessageBus) {
		bus := &countingDeviceBus{MessageBus: backend}
		h := newFollowupHandlerWithOptions(nil, HandlerOptions{Bus: bus})
		app := newGatewayTestApp(h)
		app.Get("/devices/events", h.GetDeviceEvents)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() { _ = app.Listener(ln) }()
		defer app.ShutdownWithTimeout(2 * time.Second)
		defer h.Close()

		setOnline := func(online bool) {
			t.Helper()
			for _, uid := range []string{"a", "b"} {
				dev := deviceRecord{OwnerUID: uid, DeviceID: "dev-" + uid, Connected: online}
				if err := h.store.SaveDevice(t.Context(), dev); err != nil {
					t.Fatal(err)
				}
			}
		}
		setOnline(false)
		checkStatus := func(reader *bufio.Scanner, uid, want string) {
			t.Helper()
			for reader.Scan() {
				if data, ok := strings.CutPrefix(reader.Text(), "data: "); ok {
					var item struct {
						DeviceID string `json:"deviceId"`
						Status   string `json:"status"`
					}
					if err := json.Unmarshal([]byte(data), &item); err != nil || item.DeviceID != "dev-"+uid || item.Status != want {
						t.Fatalf("%s expected only its own %s device, received %s", uid, want, data)
					}
					return
				}
			}
			t.Fatalf("missing %s status for %s: %v", want, uid, reader.Err())
		}
		readers := make(map[string]*bufio.Scanner)
		for _, uid := range []string{"a", "b"} {
			req, err := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/devices/events", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Test-UID", uid)
			resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			readers[uid] = bufio.NewScanner(resp.Body)
			checkStatus(readers[uid], uid, "offline")
		}
		deadline := time.Now().Add(2 * time.Second)
		for bus.started.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if bus.started.Load() != 1 {
			t.Fatalf("want one shared subscription, got %d", bus.started.Load())
		}
		setOnline(true)
		if err := backend.PublishDeviceEvent(t.Context()); err != nil {
			t.Fatal(err)
		}
		for uid, reader := range readers {
			checkStatus(reader, uid, "online")
		}
		h.Close()
		if bus.started.Load() != 1 || bus.stopped.Load() != 1 || h.deviceStreamCount != 0 || len(h.deviceStreamsByUID) != 0 {
			t.Fatal("shutdown did not release the single shared subscription and all streams")
		}
	})
}
