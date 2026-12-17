package notify

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestMaskConfigNeverReturnsDeclaredCredentials(t *testing.T) {
	configs := map[string]map[string]any{
		KindDingTalk: {"webhook": "https://example.com/hook?access_token=secret", "secret": "signing-secret"},
		KindFeishu:   {"webhook": "https://example.com/hook/secret", "secret": "signing-secret"},
		KindWeCom:    {"webhook": "https://example.com/hook?key=secret"},
		KindWebhook:  {"url": "https://example.com/?token=secret", "headers": map[string]any{"Authorization": "Bearer secret"}},
		KindTelegram: {"bot_token": "secret-token", "chat_id": "123"},
		KindEmail:    {"host": "smtp.example.com", "password": "secret-password", "port": float64(587)},
	}
	for kind, cfg := range configs {
		masked := MaskConfig(kind, cfg)
		channel, _ := Get(kind)
		for _, key := range channel.SecretKeys() {
			value := fmt.Sprint(masked[key])
			if !strings.HasPrefix(value, MaskedPrefix) {
				t.Errorf("%s credential %s was not masked: %v", kind, key, masked[key])
			}
			for _, plaintext := range []string{"secret-password", "secret-token", "Bearer secret", "access_token=secret", "key=secret", "hook/secret", "signing-secret", "token=secret"} {
				if strings.Contains(value, plaintext) {
					t.Errorf("%s credential %s leaked plaintext %q: %v", kind, key, plaintext, masked[key])
				}
			}
		}
	}
	if got := MaskConfig("unknown", map[string]any{"password": "secret"}); len(got) != 0 {
		t.Fatalf("unknown channel config leaked: %v", got)
	}
}

func TestConfigUpdateMaskMergeAndDestinationGuard(t *testing.T) {
	stored := map[string]any{
		"url": "https://old.example.com/hook", "method": "POST",
		"headers": map[string]any{"Authorization": "Bearer secret"},
	}
	merged, err := PrepareConfigUpdate(KindWebhook, stored, map[string]any{
		"url": MaskedValue("anything"), "headers": MaskedPrefix,
	})
	if err != nil {
		t.Fatal(err)
	}
	if merged["headers"].(map[string]any)["Authorization"] != "Bearer secret" {
		t.Fatalf("masked credential was not preserved: %v", merged)
	}
	_, err = PrepareConfigUpdate(KindWebhook, stored, map[string]any{"url": "https://new.example.com/hook"})
	var destinationErr *ErrDestinationChangedWithoutCredentials
	if !errors.As(err, &destinationErr) {
		t.Fatalf("destination-only update error = %v, want credential guard", err)
	}
	merged, err = PrepareConfigUpdate(KindWebhook, stored, map[string]any{
		"url": "https://new.example.com/hook", "headers": map[string]any{"Authorization": "Bearer new"},
	})
	if err != nil || merged["headers"].(map[string]any)["Authorization"] != "Bearer new" {
		t.Fatalf("explicit credential rotation failed: %v (%v)", merged, err)
	}
	if _, err := PrepareConfigUpdate(KindWebhook, stored, map[string]any{
		"headers": map[string]any{"Authorization": MaskedPrefix},
	}); err == nil {
		t.Fatal("nested mask sentinel was accepted")
	}
}

func TestNotificationTransportDoesNotDelegateSSRFChecksToAmbientProxy(t *testing.T) {
	if notifyTransport.Proxy != nil {
		t.Fatal("notification transport must connect directly so its dial guard sees the destination")
	}
}

func TestSSRFGuardBlocksSensitiveDialTargets(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	t.Setenv(AllowPrivateTargetsEnv, "")
	blocked := []string{
		"127.0.0.1", "127.1.2.3", "169.254.169.254", "::1", "::ffff:127.0.0.1", "0.0.0.0", "224.0.0.1",
		"10.0.0.8", "172.16.1.2", "192.168.1.2", "100.64.0.1", "100.100.100.200", "fd00::1",
	}
	for _, host := range blocked {
		ip := net.ParseIP(host)
		if !isBlockedDialIP(ip) {
			t.Errorf("%s should be blocked", host)
		}
		address := net.JoinHostPort(host, "443")
		if err := blockInternalDial("tcp", address, nil); err == nil {
			t.Errorf("dial control allowed %s", host)
		}
	}
	for _, host := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if isBlockedDialIP(net.ParseIP(host)) {
			t.Errorf("legitimate public target %s was blocked", host)
		}
	}
	t.Setenv(AllowPrivateTargetsEnv, "1")
	for _, host := range []string{"10.0.0.8", "100.64.0.1", "fd00::1"} {
		if isBlockedDialIP(net.ParseIP(host)) {
			t.Errorf("explicit private-target escape hatch did not allow %s", host)
		}
	}
	t.Setenv(AllowPrivateTargetsEnv, "")
	for _, raw := range []string{"file:///etc/passwd", "http://127.0.0.1/admin", "https://169.254.169.254/latest", "https:///missing", "https://user:password@example.com/hook"} {
		if err := validateHTTPURL(raw); err == nil {
			t.Errorf("validateHTTPURL accepted %q", raw)
		}
	}
	t.Setenv(AllowLocalTargetsEnv, "1")
	if err := blockInternalDial("tcp", "127.0.0.1:25", nil); err != nil {
		t.Fatalf("explicit local escape hatch failed: %v", err)
	}
}

func TestTransportErrorsAndRedirectDoNotLeakCredentials(t *testing.T) {
	const secret = "credential-that-must-not-leak"
	target := redactRequestTarget("https://example.com/bot" + secret + "/send?access_token=" + secret)
	if strings.Contains(target, secret) || target != "https://example.com/…" {
		t.Fatalf("request target was not redacted: %q", target)
	}
	original := &url.Error{Op: "Post", URL: "https://example.com/bot" + secret, Err: errors.New("dial failed")}
	redacted := redactTransportError(original)
	if strings.Contains(redacted, secret) || !strings.Contains(redacted, "dial failed") {
		t.Fatalf("transport error redaction = %q", redacted)
	}

	t.Setenv(AllowLocalTargetsEnv, "1")
	hitRedirectTarget := false
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitRedirectTarget = true
	}))
	defer redirectTarget.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL+"/collect", http.StatusFound)
	}))
	defer origin.Close()
	_, err := doJSON(context.Background(), "POST", origin.URL+"/bot"+secret, nil, map[string]any{"x": "y"})
	if err == nil || hitRedirectTarget || strings.Contains(err.Error(), secret) {
		t.Fatalf("cross-host redirect leaked credentials: hit=%v err=%v", hitRedirectTarget, err)
	}
}

func TestRedactChannelErrorMasksReflectedCredentials(t *testing.T) {
	cfg := map[string]any{
		"url":     "https://example.com/hook?token=url-secret",
		"headers": map[string]any{"Authorization": "Bearer header-secret", "X-Short": "abc"},
	}
	err := fmt.Errorf("remote reflected Bearer header-secret and https://example.com/hook?token=url-secret")
	redacted := RedactChannelError(KindWebhook, cfg, err).Error()
	for _, secret := range []string{"header-secret", "url-secret"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("redacted error contains %q: %s", secret, redacted)
		}
	}
	if !strings.Contains(redacted, "[redacted]") {
		t.Fatalf("unexpected redaction result: %s", redacted)
	}
}

func TestHTTPStatusRetryClassificationAndResponseBound(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	for _, tc := range []struct {
		status    int
		permanent bool
	}{{200, false}, {408, false}, {429, false}, {500, false}, {400, true}, {403, true}} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(strings.Repeat("response-body\n", 1000)))
		}))
		_, err := doJSON(context.Background(), "GET", server.URL, nil, nil)
		server.Close()
		if tc.status == 200 {
			if err != nil {
				t.Fatalf("200 response failed: %v", err)
			}
			continue
		}
		if IsPermanent(err) != tc.permanent {
			t.Errorf("HTTP %d permanent=%v err=%v", tc.status, IsPermanent(err), err)
		}
		if len(err.Error()) > 500 {
			t.Errorf("HTTP %d error was not bounded: %d bytes", tc.status, len(err.Error()))
		}
	}
}
