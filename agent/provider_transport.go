package agent

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"antifox/engine/transcript"
	"antifox/llmrec"
)

const errorPrefixLimit = 64 * 1024

var nonFailoverHTTPStatus = regexp.MustCompile(`(?:status(?:\s+code)?|http(?:\s+status)?)\s*[=:]?\s*(?:401|403|5\d\d)\b`)
var transientQuotaLimit = regexp.MustCompile(`(?i)(?:\b(?:rpm|tpm|rpd|qps)\b|quota[_\s-]*metric|rate[_\s-]*limit|too many requests|(?:requests?|tokens?)\s+(?:per|/)\s*(?:second|minute)|(?:per|/)\s*(?:second|minute)\s+(?:requests?|tokens?)|generate[_\s-]*requests[_\s-]*per[_\s-]*(?:minute|second)|tokens?[_\s-]*per[_\s-]*(?:minute|second))`)

// IsQuotaExhaustedMessage recognizes explicit account balance, billing, credit,
// or quota exhaustion while excluding ordinary request/token rate limits.
func IsQuotaExhaustedMessage(message string) bool {
	message = strings.ToLower(message)
	if nonFailoverHTTPStatus.MatchString(message) || transientQuotaLimit.MatchString(message) {
		return false
	}
	markers := []string{
		"insufficient_quota", "quota_exceeded", "quota exceeded", "quota exhausted",
		"exceeded your current quota", "billing_hard_limit_reached",
		"billing hard limit", "billing_not_active", "credit balance", "insufficient credit",
		"insufficient balance", "balance is too low", "payment required", "status 402",
	}
	for _, marker := range markers {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return strings.Contains(message, "resource_exhausted") &&
		!strings.Contains(message, "rate limit") &&
		!strings.Contains(message, "too many requests")
}

// providerTransport captures every HTTP attempt and normalizes only 429s whose
// bodies explicitly report exhausted account quota. Ordinary 429s remain intact
// for the SDK's configured retry/backoff policy.
type providerTransport struct {
	base             http.RoundTripper
	sessionHeaderKey string
}

func (t providerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.sessionHeaderKey != "" {
		if sid := transcript.SessionIDFrom(req.Context()); sid != "" {
			req = req.Clone(req.Context())
			req.Header.Set(t.sessionHeaderKey, sid)
		}
	}
	capture := llmrec.CaptureFrom(req.Context())
	if capture != nil && capture.BodyLimit() > 0 {
		capture.SetRequest(requestBodySnapshot(req, capture.BodyLimit()))
	}
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil {
		capture.TransportError(err)
		return resp, err
	}
	resp.Body = capture.TeeResponse(resp.StatusCode, resp.Body)
	if resp.StatusCode == http.StatusOK {
		return resp, nil
	}

	// The SDK closes discarded retry responses without reading them. Consume a
	// bounded prefix here, then replay it plus the remainder so the SDK sees the
	// original body while failed attempts still appear in the wire trace.
	prefix, readErr := bufferResponsePrefix(resp)
	if resp.StatusCode == http.StatusTooManyRequests && readErr == nil && IsQuotaExhaustedMessage(string(prefix)) {
		resp.StatusCode = http.StatusPaymentRequired
		resp.Status = "402 Payment Required"
	}
	return resp, nil
}

func requestBodySnapshot(req *http.Request, limit int) string {
	if req == nil || req.GetBody == nil || limit <= 0 {
		return ""
	}
	rc, err := req.GetBody()
	if err != nil {
		return ""
	}
	defer rc.Close()
	body, err := io.ReadAll(io.LimitReader(rc, int64(limit)+1))
	if err != nil {
		return ""
	}
	return string(body)
}

type replayBody struct {
	io.Reader
	io.Closer
}

func bufferResponsePrefix(resp *http.Response) ([]byte, error) {
	body := resp.Body
	prefix, err := io.ReadAll(io.LimitReader(body, errorPrefixLimit))
	resp.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(prefix), body), Closer: body}
	return prefix, err
}

// providerHTTPClient preserves the engine's proxy behavior while installing the
// transport even when no session header or raw-body recording is configured.
func providerHTTPClient(proxy, sessionHeaderKey string) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	proxy = strings.TrimSpace(proxy)
	if proxy == "" {
		transport.Proxy = http.ProxyFromEnvironment
	} else {
		proxyURL, err := url.Parse(proxy)
		if err != nil {
			return nil, fmt.Errorf("llm: invalid proxy %q: %w", proxy, err)
		}
		switch proxyURL.Scheme {
		case "http", "https", "socks5":
		default:
			return nil, fmt.Errorf("llm: unsupported proxy scheme %q (use http, https or socks5)", proxyURL.Scheme)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	return &http.Client{Transport: providerTransport{
		base: transport, sessionHeaderKey: strings.TrimSpace(sessionHeaderKey),
	}}, nil
}
