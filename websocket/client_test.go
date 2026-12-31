package websocket

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// newTestClient returns a bare Client suitable for exercising conn
// bookkeeping directly, without dialing a real server. isDisconnected is set
// so reconnect() performs its compare-and-clear but never spawns a
// connectWithRetry goroutine.
func newTestClient() *Client {
	return &Client{
		done:           make(chan struct{}),
		isDisconnected: true,
	}
}

// dialTestConn spins up a throwaway websocket server and returns a live
// client-side *websocket.Conn, for tests that need a real connection (i.e.
// one that survives a Close() call without panicking).
func dialTestConn(t *testing.T) *websocket.Conn {
	t.Helper()
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		select {}
	}))
	t.Cleanup(srv.Close)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("failed to dial test server: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func TestClearConnIfCurrentClearsMatchingConnection(t *testing.T) {
	c := newTestClient()
	a := dialTestConn(t)
	c.setConn(a)

	if !c.clearConnIfCurrent(a) {
		t.Fatal("expected clearConnIfCurrent(a) to succeed when a is the active connection")
	}
	if got := c.getConn(); got != nil {
		t.Fatalf("expected conn to be nil after clearing, got %v", got)
	}
}

func TestClearConnIfCurrentIgnoresStaleConnection(t *testing.T) {
	c := newTestClient()
	a := dialTestConn(t)
	b := dialTestConn(t)
	c.setConn(a)

	// Simulate a concurrent winner already having replaced a with b.
	c.setConn(b)

	if c.clearConnIfCurrent(a) {
		t.Fatal("expected clearConnIfCurrent(a) to fail once b has replaced a as the active connection")
	}
	if got := c.getConn(); got != b {
		t.Fatalf("stale clearConnIfCurrent(a) must not clobber the newer connection: got %v, want %v", got, b)
	}
}

// TestReconnectIgnoresStaleConnection is the direct regression test for
// fosrl/olm#139: the read pump and sendPing can both react to the same dead
// connection and call reconnect() independently. Once one of them has
// already replaced c.conn with a newer connection, the other's reconnect
// call (carrying the old, now-stale connection) must be a no-op rather than
// tearing down or nulling out the newer connection out from under its own
// read pump.
func TestReconnectIgnoresStaleConnection(t *testing.T) {
	c := newTestClient()
	a := dialTestConn(t)
	b := dialTestConn(t)
	c.setConn(a)

	// A winning concurrent reconnect already replaced a with b.
	c.setConn(b)

	// The stale report for `a` must not touch b, and must not attempt to
	// close `a` a second time or otherwise panic.
	c.reconnect(a)

	if got := c.getConn(); got != b {
		t.Fatalf("stale reconnect(a) must not clobber the newer connection: got %v, want %v", got, b)
	}
}

func TestReconnectClearsCurrentConnection(t *testing.T) {
	c := newTestClient()
	a := dialTestConn(t)
	c.setConn(a)

	c.reconnect(a)

	if got := c.getConn(); got != nil {
		t.Fatalf("expected conn to be cleared after reconnect(a) when a was still current, got %v", got)
	}
}

// TestDialContextReportsTargetsBeforeDialing checks that dialContext reports
// the resolved server IPs via onDialTargets before connecting, and then
// connects to one of exactly those IPs - the contract olm relies on to install
// gateway bypass routes for the control connection.
func TestDialContextReportsTargetsBeforeDialing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}

	c := newTestClient()
	var reported []string
	c.OnDialTargets(func(ips []string) {
		if len(reported) != 0 {
			t.Errorf("onDialTargets called more than once")
		}
		reported = append([]string(nil), ips...)
	})

	conn, err := c.dialContext(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatalf("dialContext: %v", err)
	}
	defer conn.Close()

	if len(reported) != 1 || reported[0] != "127.0.0.1" {
		t.Fatalf("onDialTargets got %v, want [127.0.0.1]", reported)
	}
	remoteHost, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	if remoteHost != reported[0] {
		t.Fatalf("dialed %s, but reported %v", remoteHost, reported)
	}
}

// reconnectTestServer accepts websockets and reports each one. The first hang requests are
// left without an answer, like a dial over a network that is gone.
func reconnectTestServer(t *testing.T, hang int32) (*Client, <-chan struct{}, <-chan struct{}) {
	t.Helper()
	requested := make(chan struct{}, 10)
	accepted := make(chan struct{}, 10)
	stop := make(chan struct{})
	var requests atomic.Int32
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := requests.Add(1)
		requested <- struct{}{}
		if n <= hang {
			<-stop
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		accepted <- struct{}{}
		<-stop
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(stop) })

	c := newTestClient()
	c.isDisconnected = false
	c.config = &Config{}
	c.baseURL = srv.URL
	c.token = "test"
	c.pongWait = time.Minute
	c.reconnectInterval = 10 * time.Millisecond
	t.Cleanup(func() {
		close(c.done)
		if conn := c.getConn(); conn != nil {
			conn.Close()
		}
	})
	return c, requested, accepted
}

func waitFor(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestReconnectReplacesLiveConnection(t *testing.T) {
	c, _, accepted := reconnectTestServer(t, 0)
	go c.connectWithRetry()
	waitFor(t, accepted, "the first connection")
	for c.getConn() == nil {
		time.Sleep(time.Millisecond)
	}

	c.Reconnect()
	waitFor(t, accepted, "the second connection")

	// The old connection's read pump must not start a third one
	select {
	case <-accepted:
		t.Fatal("reconnected twice")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestReconnectAbandonsDialInProgress(t *testing.T) {
	c, requested, accepted := reconnectTestServer(t, 1)
	go c.connectWithRetry()
	waitFor(t, requested, "the first dial")

	c.Reconnect()
	waitFor(t, accepted, "a connection from the second dial")
}

// The lookup of the server's address may be stuck on a DNS server of the old network.
func TestReconnectAbandonsLookupInProgress(t *testing.T) {
	c, _, accepted := reconnectTestServer(t, 0)
	c.reconnectInterval = time.Minute // connecting again must not wait for this
	looking := make(chan struct{}, 10)
	stuck := make(chan struct{})
	t.Cleanup(func() { close(stuck) })
	var lookups atomic.Int32
	c.publicDNS = func() []string {
		looking <- struct{}{}
		if lookups.Add(1) == 1 {
			<-stuck
		}
		return nil
	}
	go c.connectWithRetry()
	waitFor(t, looking, "the first lookup")

	c.Reconnect()
	waitFor(t, accepted, "a connection after the second lookup")
}

func TestReconnectDoesNothingWhileDisconnected(t *testing.T) {
	c, requested, _ := reconnectTestServer(t, 0)
	c.isDisconnected = true
	c.Reconnect()
	select {
	case <-requested:
		t.Fatal("connected while disconnected on purpose, as in low power mode")
	case <-time.After(100 * time.Millisecond):
	}
}
