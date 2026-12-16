package traffic

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func egressTestURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestSinkBlocksOutOfScopeBeforeForwardingAndAudits(t *testing.T) {
	tr := &Traffic{}
	if err := tr.SetEgressPolicy(EgressEnforce, "example.com, .corp.example, 192.0.2.0/24"); err != nil {
		t.Fatal(err)
	}
	var audits []string
	tr.OnEgressBlock(func(host, method, rawURL string) { audits = append(audits, method+" "+host+" "+rawURL) })
	s := &sink{t: tr}
	denied := &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: egressTestURL(t, "https://evil.example/collect")}}
	s.Request(denied)
	if denied.Response == nil || denied.Response.StatusCode != 403 {
		t.Fatalf("out-of-scope request was not stopped pre-forward: %#v", denied.Response)
	}
	if !strings.Contains(string(denied.Response.Body), "No connection was established") || !strings.Contains(string(denied.Response.Body), "not a target WAF") {
		t.Fatalf("block body is not actionable: %s", denied.Response.Body)
	}
	if len(audits) != 1 || !strings.Contains(audits[0], "evil.example") {
		t.Fatalf("pre-dial refusal not audited exactly once: %v", audits)
	}
	for _, raw := range []string{"https://example.com/ok", "https://a.corp.example/ok", "http://192.0.2.8/ok"} {
		f := &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: egressTestURL(t, raw)}}
		s.Request(f)
		if f.Response != nil {
			t.Fatalf("allowlisted request blocked: %s", raw)
		}
	}
	if len(audits) != 1 {
		t.Fatalf("allowed traffic generated refusal audits: %v", audits)
	}
}

func TestProxyOutOfScopeHTTPNeverReachesListener(t *testing.T) {
	var targetCalls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()       //nolint:errcheck
	defer tr.proxy.Close() //nolint:errcheck
	if err := tr.SetEgressPolicy(EgressEnforce, "example.com"); err != nil {
		t.Fatal(err)
	}
	audited := make(chan string, 1)
	tr.OnEgressBlock(func(host, _, _ string) { audited <- host })
	proxyErr := make(chan error, 1)
	go func() { proxyErr <- tr.Start() }()
	proxyURL, _ := url.Parse(tr.ProxyAddr())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}
	var resp *http.Response
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		resp, err = client.Get(target.URL)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("proxy request failed: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d, want 403", resp.StatusCode)
	}
	if targetCalls.Load() != 0 {
		t.Fatalf("out-of-scope target received %d connections", targetCalls.Load())
	}
	select {
	case host := <-audited:
		if host != "127.0.0.1" {
			t.Fatalf("audit host=%q", host)
		}
	case <-time.After(time.Second):
		t.Fatal("pre-connect refusal was not audited")
	case err := <-proxyErr:
		t.Fatalf("proxy stopped: %v", err)
	}
}

func TestSinkRecordOnlyAndInvalidPolicy(t *testing.T) {
	tr := &Traffic{}
	if err := tr.SetEgressPolicy(EgressOff, ""); err != nil {
		t.Fatal(err)
	}
	s := &sink{t: tr}
	f := &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: egressTestURL(t, "https://any.example/")}}
	s.Request(f)
	if f.Response != nil {
		t.Fatal("default record-only policy blocked traffic")
	}
	if err := tr.SetEgressPolicy(EgressEnforce, "example.com, bad host"); err == nil {
		t.Fatal("invalid policy accepted")
	}
	denied := &mproxy.Flow{Request: &mproxy.Request{Method: "GET", URL: egressTestURL(t, "https://example.com/")}}
	s.Request(denied)
	if denied.Response == nil || denied.Response.StatusCode != 403 {
		t.Fatal("partially invalid policy did not fail closed")
	}
}

func TestProxyRejectsRawConnectTunnelOutsideEgressAllowlist(t *testing.T) {
	var targetCalls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	targetURL, _ := url.Parse(target.URL)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()       //nolint:errcheck
	defer tr.proxy.Close() //nolint:errcheck
	if err := tr.SetEgressPolicy(EgressEnforce, "example.com"); err != nil {
		t.Fatal(err)
	}
	proxyErr := make(chan error, 1)
	go func() { proxyErr <- tr.Start() }()

	proxyAddr := strings.TrimPrefix(tr.ProxyAddr(), "http://")
	var conn net.Conn
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		conn, err = net.DialTimeout("tcp", proxyAddr, 200*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetURL.Host, targetURL.Host)
	reader := bufio.NewReader(conn)
	status, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	if !strings.Contains(status, "403") {
		t.Fatalf("CONNECT status = %q, want 403", status)
	}
	// A 403 must happen before any tunneled request can reach the target.
	_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: " + targetURL.Host + "\r\n\r\n"))
	time.Sleep(100 * time.Millisecond)
	if targetCalls.Load() != 0 {
		t.Fatalf("out-of-scope target received %d connections through raw CONNECT", targetCalls.Load())
	}
	select {
	case err := <-proxyErr:
		t.Fatalf("proxy stopped: %v", err)
	default:
	}
}
