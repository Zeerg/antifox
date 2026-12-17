package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLocalGatewayCatalogIsLoopbackOnly(t *testing.T) {
	gateways := localGatewayCatalog()
	if len(gateways) == 0 {
		t.Fatal("gateway catalog is empty")
	}
	seen := make(map[string]bool, len(gateways))
	for _, gateway := range gateways {
		if !loopbackGatewayURL(gateway.BaseURL) {
			t.Errorf("%s has non-loopback URL %q", gateway.ID, gateway.BaseURL)
		}
		if gateway.ID == "" || seen[gateway.ID] {
			t.Errorf("missing or duplicate gateway ID %q", gateway.ID)
		}
		seen[gateway.ID] = true
		if gateway.Format != "openai" {
			t.Errorf("%s has unsupported format %q", gateway.ID, gateway.Format)
		}
	}
}

func TestLoopbackGatewayURLRejectsRemoteAndCredentials(t *testing.T) {
	for _, raw := range []string{
		"http://example.com/v1",
		"http://192.168.1.10/v1",
		"http://user:pass@127.0.0.1:4000/v1",
		"file:///tmp/models",
		"not a URL",
	} {
		if loopbackGatewayURL(raw) {
			t.Errorf("accepted unsafe gateway URL %q", raw)
		}
	}
	for _, raw := range []string{"http://127.0.0.1:4000/v1", "http://[::1]:4000/v1"} {
		if !loopbackGatewayURL(raw) {
			t.Errorf("rejected loopback gateway URL %q", raw)
		}
	}
}

func TestProbeLocalGateways(t *testing.T) {
	requests := make(chan *http.Request, 3)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Clone(context.Background())
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/models":
			_, _ = w.Write([]byte(`{"data":[{"id":"one"},{"id":"two"}]}`))
		case "/private/models":
			w.WriteHeader(http.StatusUnauthorized)
		case "/broken/models":
			_, _ = w.Write([]byte(`not-json`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	gateways := []localGateway{
		{ID: "models", BaseURL: server.URL},
		{ID: "private", BaseURL: server.URL + "/private"},
		{ID: "broken", BaseURL: server.URL + "/broken"},
		{ID: "remote", BaseURL: "http://192.0.2.1/v1"},
	}
	client := &http.Client{Timeout: time.Second}
	probeLocalGateways(context.Background(), gateways, client)
	close(requests)

	if !gateways[0].Detected || gateways[0].ModelCount != 2 {
		t.Fatalf("models gateway = %+v, want detected with two models", gateways[0])
	}
	if !gateways[1].Detected || gateways[1].ModelCount != 0 {
		t.Fatalf("private gateway = %+v, want detected without models", gateways[1])
	}
	if gateways[2].Detected {
		t.Fatalf("malformed models response marked gateway detected: %+v", gateways[2])
	}
	if gateways[3].Detected {
		t.Fatalf("remote gateway must not be probed: %+v", gateways[3])
	}
	count := 0
	for req := range requests {
		count++
		if req.Header.Get("Authorization") != "" || req.Header.Get("X-Api-Key") != "" {
			t.Error("gateway probe leaked API credentials")
		}
	}
	if count != 3 {
		t.Fatalf("probe request count = %d, want 3 loopback requests", count)
	}
}

func TestProbeLocalGatewayDoesNotFollowRedirects(t *testing.T) {
	redirected := make(chan struct{}, 1)
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirected <- struct{}{}
		_, _ = w.Write([]byte(`{"data":[{"id":"remote"}]}`))
	}))
	defer remote.Close()
	loopback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, remote.URL, http.StatusFound)
	}))
	defer loopback.Close()

	gateways := []localGateway{{ID: "redirect", BaseURL: loopback.URL}}
	probeLocalGateways(context.Background(), gateways, &http.Client{Timeout: time.Second})
	if gateways[0].Detected {
		t.Fatal("redirect response must not count as a models response")
	}
	select {
	case <-redirected:
		t.Fatal("gateway probe followed a redirect to another endpoint")
	default:
	}
}

func TestLocalGatewaysHandler(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/llm/gateways", nil)
	rec := httptest.NewRecorder()
	(&Server{}).localGateways(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var response struct {
		Gateways []localGateway `json:"gateways"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(response.Gateways) != len(localGatewayCatalog()) {
		t.Fatalf("returned %d gateways, want %d", len(response.Gateways), len(localGatewayCatalog()))
	}
}
