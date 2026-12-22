package blockpage

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type testInterceptor struct{ hosts map[string]bool }

func (i *testInterceptor) Serves(host string) bool { return i.hosts[host] }

func (i *testInterceptor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, _ = io.WriteString(w, "intercepted "+r.Proto)
}

func TestInterceptedHostsOverTLS(t *testing.T) {
	srv, ca := testServer(t, "https://pangolin.example.com/blocked/org_1")
	// blocked.example is also on the page list: the block page wins.
	srv.SetInterceptor(&testInterceptor{hosts: map[string]bool{"ai.example": true, "blocked.example": true}})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.Serve(nil, ln)
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(ca.Certificate())
	addr := ln.Addr().String()
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig:   &tls.Config{RootCAs: roots},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	resp, err := client.Get("https://ai.example/v1/messages")
	if err != nil {
		t.Fatalf("GET intercepted host: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.HasPrefix(string(body), "intercepted HTTP/2") {
		t.Errorf("body = %q, want the interceptor over HTTP/2", body)
	}

	resp, err = client.Get("https://blocked.example/")
	if err != nil {
		t.Fatalf("GET blocked host: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound || resp.ProtoMajor != 1 {
		t.Errorf("blocked host: status %d over %s, want the block page redirect over HTTP/1.1", resp.StatusCode, resp.Proto)
	}

	srv.SetInterceptor(nil)
	client.Transport.(*http.Transport).CloseIdleConnections()
	if _, err := client.Get("https://ai.example/"); err == nil {
		t.Error("TLS handshake must fail once the host is no longer intercepted")
	}
}
