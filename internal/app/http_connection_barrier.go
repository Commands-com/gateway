package app

import (
	"net"
	"sync"

	"github.com/valyala/fasthttp"
)

// httpConnectionBarrier owns the lifecycle boundary between fasthttp request
// callbacks and the resources those callbacks use. fasthttp's bounded
// ShutdownWithContext stops waiting when its context expires, but it does not
// close active connections. Fiber still runs OnPostShutdown in that state, so
// closing the store or message bus there would let an incomplete request enter
// a handler (or an active handler continue) after its dependencies were closed.
//
// ConnState covers connections before a complete request header exists as well
// as connections currently running a callback. Hijacked WebSocket connections
// leave this barrier when fasthttp transfers ownership; gateway.Handler owns and
// drains those through BeginShutdown/Close instead.
type httpConnectionBarrier struct {
	mu      sync.Mutex
	cond    *sync.Cond
	conns   map[net.Conn]struct{}
	forcing bool
}

func installHTTPConnectionBarrier(server *fasthttp.Server) *httpConnectionBarrier {
	barrier := &httpConnectionBarrier{conns: make(map[net.Conn]struct{})}
	barrier.cond = sync.NewCond(&barrier.mu)

	previous := server.ConnState
	server.ConnState = func(conn net.Conn, state fasthttp.ConnState) {
		barrier.observe(conn, state)
		if previous != nil {
			previous(conn, state)
		}
	}
	return barrier
}

func (b *httpConnectionBarrier) observe(conn net.Conn, state fasthttp.ConnState) {
	closeNow := false
	b.mu.Lock()
	switch state {
	case fasthttp.StateNew, fasthttp.StateActive, fasthttp.StateIdle:
		b.conns[conn] = struct{}{}
		closeNow = b.forcing
	case fasthttp.StateHijacked, fasthttp.StateClosed:
		delete(b.conns, conn)
		if len(b.conns) == 0 {
			b.cond.Broadcast()
		}
	}
	b.mu.Unlock()

	// Never invoke Close while holding b.mu. A net.Conn implementation is
	// allowed to unblock its serving goroutine synchronously, which can produce
	// the terminal ConnState callback before Close returns.
	if closeNow {
		_ = conn.Close()
	}
}

// forceCloseAndWait permanently closes admission through this barrier, closes
// every non-hijacked connection, and waits until fasthttp reports that each
// serving goroutine has returned. It intentionally has no second timeout:
// dependency closure must never race a callback that is still using those
// dependencies. A handler that ignores transport failure therefore delays
// process shutdown rather than running against closed state.
func (b *httpConnectionBarrier) forceCloseAndWait() {
	b.mu.Lock()
	b.forcing = true
	connections := make([]net.Conn, 0, len(b.conns))
	for conn := range b.conns {
		connections = append(connections, conn)
	}
	b.mu.Unlock()

	for _, conn := range connections {
		_ = conn.Close()
	}

	b.mu.Lock()
	for len(b.conns) != 0 {
		b.cond.Wait()
	}
	b.mu.Unlock()
}
