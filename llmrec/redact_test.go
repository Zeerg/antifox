package llmrec

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRedactBoundCredentials(t *testing.T) {
	provider := &recordingProvider{opts: WrapOptions{Secrets: []string{"configured-secret"}}}
	input := `{"api_key":"field-secret","password":"pass-secret","message":"Bearer bearer-secret configured-secret"}`
	got, truncated := provider.redactBoundWithFlag(input, 4096)
	if truncated {
		t.Fatal("short input marked truncated")
	}
	for _, secret := range []string{"field-secret", "pass-secret", "bearer-secret", "configured-secret"} {
		if strings.Contains(got, secret) {
			t.Errorf("secret %q leaked in %q", secret, got)
		}
	}
	if strings.Count(got, "[REDACTED]") != 4 {
		t.Fatalf("redaction count in %q", got)
	}
}

func TestRedactBoundMixedCaseAPIKeys(t *testing.T) {
	provider := &recordingProvider{}
	got := provider.redactBound("keys sk-proj-AbCdEf1234567890XyZ and sk-ant-api03-AbCdEf1234567890", 4096)
	if strings.Contains(got, "AbCdEf1234567890") {
		t.Fatalf("mixed-case API key leaked in %q", got)
	}
}

func TestRedactBoundPartialSecretAtTruncationBoundary(t *testing.T) {
	provider := &recordingProvider{opts: WrapOptions{Secrets: []string{"configured-secret"}}}
	got := provider.redactBound("prefix configured-sec", 4096)
	if strings.Contains(got, "configured-sec") || !strings.HasSuffix(got, "[REDACTED]") {
		t.Fatalf("partial secret was not redacted: %q", got)
	}
}

func TestRedactBoundPreservesUTF8(t *testing.T) {
	provider := &recordingProvider{}
	got, truncated := provider.redactBoundWithFlag(strings.Repeat("a", 20)+"€", 21)
	if !truncated || !utf8.ValidString(got) {
		t.Fatalf("truncated=%v valid=%v value=%q", truncated, utf8.ValidString(got), got)
	}
}

func TestRedactNestedJSONCredentials(t *testing.T) {
	provider := &recordingProvider{}
	input := `{"messages":[{"role":"user","content":"{\"password\":\"hunter2\",\"api_key\":\"plainkey123\",\"tool_result\":\"{\\\"authorization\\\":\\\"Bearer nested-secret\\\"}\"}"}],"headers":{"Cookie":"session=secret-cookie"},"note":"Bearer bearer-secret"}`
	got, truncated := provider.redactBoundWithFlag(input, 8192)
	if truncated {
		t.Fatal("short input marked truncated")
	}
	if !json.Valid([]byte(got)) {
		t.Fatalf("redacted payload is not valid JSON: %s", got)
	}
	for _, secret := range []string{
		"hunter2", "plainkey123", "nested-secret", "secret-cookie", "bearer-secret",
	} {
		if strings.Contains(got, secret) {
			t.Errorf("nested secret %q leaked in %s", secret, got)
		}
	}
	var outer struct {
		Messages []struct {
			Content string `json:"content"`
		} `json:"messages"`
		Headers map[string]string `json:"headers"`
	}
	if err := json.Unmarshal([]byte(got), &outer); err != nil {
		t.Fatal(err)
	}
	if len(outer.Messages) != 1 {
		t.Fatalf("messages missing from %s", got)
	}
	content := outer.Messages[0].Content
	for _, marker := range []string{`"password":"[REDACTED]"`, `"api_key":"[REDACTED]"`} {
		if !strings.Contains(content, marker) {
			t.Errorf("missing redaction marker %s in nested content %q", marker, content)
		}
	}
	var nested map[string]string
	if err := json.Unmarshal([]byte(content), &nested); err != nil {
		t.Fatal(err)
	}
	var toolResult map[string]string
	if err := json.Unmarshal([]byte(nested["tool_result"]), &toolResult); err != nil {
		t.Fatalf("nested tool result is invalid JSON: %q: %v", nested["tool_result"], err)
	}
	if toolResult["authorization"] != "[REDACTED]" {
		t.Errorf("doubly escaped authorization was not redacted: %q", toolResult)
	}
	if outer.Headers["Cookie"] != "[REDACTED]" {
		t.Errorf("Cookie header was not redacted: %v", outer.Headers)
	}
}

func TestRedactURLQueryAndRawHeaders(t *testing.T) {
	provider := &recordingProvider{}
	input := "GET /callback?access_token=query-secret&sig=signature-secret HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\nCookie: session=cookie-secret\r\nX-Api-Key: header-secret\r\n\r\n"
	got := provider.redactBound(input, 4096)
	for _, secret := range []string{"query-secret", "signature-secret", "dXNlcjpwYXNz", "cookie-secret", "header-secret"} {
		if strings.Contains(got, secret) {
			t.Errorf("secret %q leaked in %q", secret, got)
		}
	}
}
