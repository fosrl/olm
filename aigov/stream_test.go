package aigov

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// These tests run the handler behind a real TLS server set up the way the
// block page server is (http.Server.Serve on a tls.Listener offering h2), so
// they check what a recorder cannot: that responses and request bodies stream
// through the proxy instead of being buffered.

// gate lets the client tell the origin it has seen an event. The origin waits
// for that before it sends the next one, so a proxy that buffers the response
// stalls the stream rather than slowing it down.
type gate chan struct{}

func (g gate) wait() bool {
	select {
	case <-g:
		return true
	case <-time.After(3 * time.Second):
		return false
	}
}

// newStreamOrigin serves SSE: three events, each one sent only after the
// client acknowledged the previous one. It also records the protocol it was
// reached with.
func newStreamOrigin(t *testing.T, ack gate, protos chan<- string) *httptest.Server {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		protos <- r.Proto
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		for i := 0; i < 3; i++ {
			fmt.Fprintf(w, "data: %d\n\n", i)
			fl.Flush()
			if i < 2 && !ack.wait() {
				fmt.Fprint(w, "data: stalled\n\n")
				return
			}
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// newFront serves h the way blockpage.Server does and returns a client that
// reaches it over h2 or HTTP/1.1.
func newFront(t *testing.T, h http.Handler, certs []tls.Certificate, h2 bool) *http.Client {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		_ = srv.Serve(tls.NewListener(ln, &tls.Config{
			Certificates: certs,
			NextProtos:   []string{"h2", "http/1.1"},
		}))
	}()
	t.Cleanup(func() { _ = srv.Close() })

	addr := ln.Addr().String()
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	if h2 {
		tr.ForceAttemptHTTP2 = true
	} else {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func TestResponsesStreamThroughTheProxy(t *testing.T) {
	cases := []struct {
		name, ua string
		h2       bool
	}{
		// claude-code is regulated, so its body is read and checked first.
		{"regulated over h2", "claude-cli/2.1.0", true},
		{"regulated over http/1.1", "claude-cli/2.1.0", false},
		// claude-desktop is "allow": passed through untouched.
		{"passed through over h2", "Claude/1.0 Electron/30", true},
		{"passed through over http/1.1", "Claude/1.0 Electron/30", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ack := make(gate)
			protos := make(chan string, 1)
			origin := newStreamOrigin(t, ack, protos)
			_, port, _ := net.SplitHostPort(origin.Listener.Addr().String())

			h := newTestHandler(t, governedPolicy())
			client := newFront(t, h, origin.TLS.Certificates, tc.h2)

			req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com:"+port+"/v1/messages",
				strings.NewReader(`{"stream":true,"messages":[{"role":"user","content":"hi"}]}`))
			req.Header.Set("User-Agent", tc.ua)
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if want := map[bool]int{true: 2, false: 1}[tc.h2]; resp.ProtoMajor != want {
				t.Errorf("client reached the proxy over %s", resp.Proto)
			}
			if p := <-protos; p != "HTTP/2.0" {
				t.Errorf("proxy reached the origin over %s, want HTTP/2.0", p)
			}

			sc := bufio.NewScanner(resp.Body)
			var got []string
			for sc.Scan() {
				line := sc.Text()
				if line == "" {
					continue
				}
				got = append(got, line)
				if line != "data: 2" && line != "data: stalled" {
					ack <- struct{}{}
				}
			}
			if strings.Join(got, ",") != "data: 0,data: 1,data: 2" {
				t.Errorf("events = %q; the proxy held the stream back", got)
			}
		})
	}
}

// Cursor's chat RPCs stream both ways over h2: the request body keeps going
// while responses come back. The guardrails scan that body as it passes.
func TestBidirectionalStreamThroughTheProxy(t *testing.T) {
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		br := bufio.NewReader(r.Body)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			fmt.Fprintf(w, "echo %s", line)
			w.(http.Flusher).Flush()
		}
	}))
	origin.EnableHTTP2 = true
	origin.StartTLS()
	t.Cleanup(origin.Close)
	_, port, _ := net.SplitHostPort(origin.Listener.Addr().String())

	p := governedPolicy()
	p.Apps[0].InspectPaths = []string{"^/v1/messages$"}
	h := newTestHandler(t, p)
	client := newFront(t, h, origin.TLS.Certificates, true)

	pr, pw := io.Pipe()
	req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com:"+port+"/v1/messages", pr)
	req.Header.Set("User-Agent", "claude-cli/2.1.0")
	req.Header.Set("Content-Type", "application/connect+json")

	type result struct {
		resp *http.Response
		err  error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := client.Do(req)
		done <- result{resp, err}
	}()

	// The response headers only arrive once the request has started, which
	// needs the first chunk of the body.
	if _, err := io.WriteString(pw, "one\n"); err != nil {
		t.Fatal(err)
	}
	var res result
	select {
	case res = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("no response while the request body was still open")
	}
	if res.err != nil {
		t.Fatal(res.err)
	}
	defer res.resp.Body.Close()
	br := bufio.NewReader(res.resp.Body)

	for i, msg := range []string{"one", "two", "three"} {
		if i > 0 {
			if _, err := io.WriteString(pw, msg+"\n"); err != nil {
				t.Fatal(err)
			}
		}
		lineCh := make(chan string, 1)
		go func() {
			line, _ := br.ReadString('\n')
			lineCh <- line
		}()
		select {
		case line := <-lineCh:
			if line != "echo "+msg+"\n" {
				t.Fatalf("got %q, want the echo of %q", line, msg)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("no echo of %q: the request body is being held back", msg)
		}
	}
	_ = pw.Close()
}
