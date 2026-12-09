package monitor

import (
	"encoding/binary"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

// replyConn answers each probe written to it after delay, behind any replies
// already queued, like a socket that still holds late replies.
type replyConn struct {
	net.Conn
	mu       sync.Mutex
	queue    [][]byte
	arrived  chan struct{}
	deadline time.Time
	delay    time.Duration
}

func newReplyConn(delay time.Duration) *replyConn {
	return &replyConn{arrived: make(chan struct{}, 64), delay: delay}
}

func response(timestamp int64) []byte {
	p := make([]byte, packetSize)
	binary.BigEndian.PutUint32(p[0:4], magicHeader)
	p[4] = packetTypeResponse
	binary.BigEndian.PutUint64(p[5:13], uint64(timestamp))
	return p
}

func (c *replyConn) push(p []byte) {
	c.mu.Lock()
	c.queue = append(c.queue, p)
	c.mu.Unlock()
	c.arrived <- struct{}{}
}

func (c *replyConn) Write(p []byte) (int, error) {
	reply := response(int64(binary.BigEndian.Uint64(p[5:13])))
	time.AfterFunc(c.delay, func() { c.push(reply) })
	return len(p), nil
}

func (c *replyConn) Read(b []byte) (int, error) {
	for {
		c.mu.Lock()
		if len(c.queue) > 0 {
			p := c.queue[0]
			c.queue = c.queue[1:]
			c.mu.Unlock()
			return copy(b, p), nil
		}
		wait := time.Until(c.deadline)
		c.mu.Unlock()
		if wait <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		select {
		case <-c.arrived:
		case <-time.After(wait):
		}
	}
}

func (c *replyConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return nil
}

func (c *replyConn) Close() error { return nil }

func TestPeerConnectionSkipsStaleReply(t *testing.T) {
	conn := newReplyConn(10 * time.Millisecond)
	// A reply to a probe sent 15 seconds ago is still waiting on the socket.
	conn.push(response(time.Now().Add(-15 * time.Second).UnixNano()))

	c, _ := NewClient("site", func(string, string) (net.Conn, error) { return conn, nil })
	connected, rtt := c.TestConnectionWithTimeout(time.Second)
	if !connected {
		t.Fatal("not connected although the probe was answered")
	}
	if rtt > time.Second {
		t.Fatalf("RTT %v taken from the stale reply", rtt)
	}
}

func TestPeerConnectionLateReplyDoesNotCarryOver(t *testing.T) {
	// The first probe's reply arrives after its deadline. The next probe must
	// still measure its own reply rather than reading the late one.
	conn := newReplyConn(700 * time.Millisecond)
	c, _ := NewClient("site", func(string, string) (net.Conn, error) { return conn, nil })
	if connected, _ := c.TestConnectionWithTimeout(c.timeout); connected {
		t.Fatal("connected although the reply came after the deadline")
	}

	conn.delay = 10 * time.Millisecond
	time.Sleep(300 * time.Millisecond) // the late reply is now queued
	connected, rtt := c.TestConnectionWithTimeout(c.timeout)
	if !connected {
		t.Fatal("not connected although the second probe was answered")
	}
	if rtt > 200*time.Millisecond {
		t.Fatalf("RTT %v taken from the first probe's late reply", rtt)
	}
}
