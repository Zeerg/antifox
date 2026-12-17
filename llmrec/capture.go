package llmrec

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
)

type captureContextKey struct{}

// Capture collects bounded wire data for one logical provider call. A zero
// bodyLimit retains only attempt metadata, which feeds always-on usage metering.
type Capture struct {
	mu                sync.Mutex
	bodyLimit         int
	request           strings.Builder
	requestSet        bool
	requestTruncated  bool
	responseBytes     int
	responseTruncated bool
	attempts          []*attempt
}

type attempt struct {
	status    int
	transport string
	body      strings.Builder
	stored    int
	truncated bool
}

// Attempt describes an HTTP round trip without duplicating its response body.
type Attempt struct {
	Status    int    `json:"status"`
	Error     string `json:"error,omitempty"`
	BodyBytes int    `json:"body_bytes"`
	Truncated bool   `json:"truncated,omitempty"`
}

// NewCapture attaches a fresh capture to ctx.
func NewCapture(ctx context.Context, bodyLimit int) (context.Context, *Capture) {
	if bodyLimit < 0 {
		bodyLimit = 0
	}
	c := &Capture{bodyLimit: bodyLimit}
	return context.WithValue(ctx, captureContextKey{}, c), c
}

// CaptureFrom returns nil when no recorder wraps the current provider call.
func CaptureFrom(ctx context.Context) *Capture {
	if ctx == nil {
		return nil
	}
	c, _ := ctx.Value(captureContextKey{}).(*Capture)
	return c
}

// BodyLimit is the maximum request payload and aggregate response payload bytes
// retained by this capture. Attempt headers and normalized records are separate.
func (c *Capture) BodyLimit() int {
	if c == nil {
		return 0
	}
	return c.bodyLimit
}

// SetRequest retains the first outgoing request body. SDK retries resend the
// same request, while the attempt list records each repetition.
func (c *Capture) SetRequest(body string) {
	if c == nil || body == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.requestSet {
		return
	}
	c.requestSet = true
	c.request.WriteString(truncateBytes(body, c.bodyLimit))
	c.requestTruncated = len(body) > c.bodyLimit
}

// TransportError records a failed round trip that produced no HTTP response.
func (c *Capture) TransportError(err error) {
	if c == nil || err == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.attempts = append(c.attempts, &attempt{transport: err.Error()})
}

// TeeResponse opens one attempt and mirrors bytes as the SDK consumes them.
// Successful SSE responses therefore continue streaming without buffering the
// whole response in memory.
func (c *Capture) TeeResponse(status int, rc io.ReadCloser) io.ReadCloser {
	if c == nil || rc == nil {
		return rc
	}
	a := &attempt{status: status}
	c.mu.Lock()
	c.attempts = append(c.attempts, a)
	c.mu.Unlock()
	return &teeBody{rc: rc, c: c, a: a}
}

type teeBody struct {
	rc io.ReadCloser
	c  *Capture
	a  *attempt
}

func (t *teeBody) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if n > 0 {
		t.c.mu.Lock()
		remaining := t.c.bodyLimit - t.c.responseBytes
		if remaining > 0 {
			chunk := p[:n]
			if len(chunk) > remaining {
				chunk = chunk[:remaining]
				t.a.truncated = true
				t.c.responseTruncated = true
			}
			t.a.body.Write(chunk)
			t.a.stored += len(chunk)
			t.c.responseBytes += len(chunk)
		}
		if n > 0 && t.c.responseBytes >= t.c.bodyLimit && t.a.stored < n {
			t.a.truncated = true
			t.c.responseTruncated = true
		}
		t.c.mu.Unlock()
	}
	return n, err
}

func (t *teeBody) Close() error { return t.rc.Close() }

// Attempts returns a stable snapshot in wire order.
func (c *Capture) Attempts() []Attempt {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Attempt, 0, len(c.attempts))
	for _, a := range c.attempts {
		out = append(out, Attempt{Status: a.status, Error: a.transport, BodyBytes: a.stored, Truncated: a.truncated})
	}
	return out
}

// RawRequest returns the retained request payload.
func (c *Capture) RawRequest() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.request.String()
}

// RawResponse returns one body verbatim within the configured bound. Multiple
// attempts receive ASCII separators so failed SDK retries remain distinguishable.
func (c *Capture) RawResponse() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.attempts) == 0 {
		return ""
	}
	if len(c.attempts) == 1 {
		a := c.attempts[0]
		if a.body.Len() > 0 {
			return a.body.String()
		}
		return a.transport
	}
	var b strings.Builder
	for i, a := range c.attempts {
		fmt.Fprintf(&b, "===== attempt %d/%d HTTP %d =====\n", i+1, len(c.attempts), a.status)
		if a.transport != "" {
			b.WriteString(a.transport)
			b.WriteByte('\n')
		}
		body := a.body.String()
		b.WriteString(body)
		if body != "" && !strings.HasSuffix(body, "\n") {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func (c *Capture) truncated() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.requestTruncated || c.responseTruncated
}

func truncateBytes(s string, limit int) string {
	if limit <= 0 {
		return ""
	}
	if len(s) <= limit {
		return s
	}
	return s[:limit]
}
