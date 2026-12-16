// Package llmrec provides always-on LLM metering and opt-in bounded wire traces.
package llmrec

import (
	"context"
	"encoding/json"
	"iter"
	"log"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"antifox/db"
	"antifox/engine/llm"
	"antifox/engine/transcript"
	"antifox/security/audit"
)

const (
	// DefaultBodyLimit bounds each normalized/raw payload. Response bodies share
	// one budget across all HTTP attempts; status metadata remains complete.
	DefaultBodyLimit = 256 * 1024
	MinBodyLimit     = 1024
	MaxBodyLimit     = 4 * 1024 * 1024
	DefaultMaxRows   = 1000
	MinMaxRows       = 1
	MaxMaxRows       = 100000
)

// Store is the persistence boundary used by Recorder. *db.DB implements it.
type Store interface {
	InsertLLMUsage(*db.LLMUsage) error
	InsertLLMRecord(*db.LLMRecord, int) error
}

// Auditor receives content-free model-call behavior events.
type Auditor interface {
	Emit(ctx context.Context, ev *audit.Event)
}

var defaultAuditor struct {
	sync.RWMutex
	auditor Auditor
}

// SetDefaultAuditor wires model-call events for every Recorder, including
// report/enrichment providers created outside the server package.
func SetDefaultAuditor(a Auditor) {
	defaultAuditor.Lock()
	defaultAuditor.auditor = a
	defaultAuditor.Unlock()
}

func currentDefaultAuditor() Auditor {
	defaultAuditor.RLock()
	defer defaultAuditor.RUnlock()
	return defaultAuditor.auditor
}

// Recorder decorates providers below the failover pool. Thus every attempted
// profile receives its own row, including failures that immediately fail over.
type Recorder struct {
	store     Store
	enabled   func() bool
	bodyLimit func() int
	maxRows   func() int
	events    Auditor
}

// WithAudit adds content-free model calls to the behavior timeline.
func (r *Recorder) WithAudit(events Auditor) *Recorder {
	if r != nil {
		r.events = events
	}
	return r
}

// New builds the production recorder. Usage is always on; raw bodies default
// off and all settings are read per call so changes need no provider rebuild.
func New(pg *db.DB) *Recorder {
	if pg == nil {
		return nil
	}
	return &Recorder{
		store:   pg,
		enabled: func() bool { return pg.GetBool("llm_record", false) },
		bodyLimit: func() int {
			return clamp(pg.GetInt("llm_record_body_bytes", DefaultBodyLimit), MinBodyLimit, MaxBodyLimit)
		},
		maxRows: func() int {
			return clamp(pg.GetInt("llm_record_max_rows", DefaultMaxRows), MinMaxRows, MaxMaxRows)
		},
		events: currentDefaultAuditor(),
	}
}

// NewWithStore builds a recorder with static capture limits. It is useful for
// embedders with their own Store and for deterministic transport tests.
func NewWithStore(store Store, captureBodies bool, bodyLimit, maxRows int) *Recorder {
	if store == nil {
		return nil
	}
	if bodyLimit < 0 {
		bodyLimit = 0
	}
	if maxRows < 1 {
		maxRows = 1
	}
	return &Recorder{
		store: store, enabled: func() bool { return captureBodies },
		bodyLimit: func() int { return bodyLimit }, maxRows: func() int { return maxRows },
	}
}

func clamp(v, min, max int) int {
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

// WrapOptions supplies config-level fields absent from CompletionRequest.
type WrapOptions struct {
	Model       string
	ProfileName string
	Secrets     []string
}

type recordingProvider struct {
	inner llm.Provider
	rec   *Recorder
	opts  WrapOptions
}

// Wrap returns inner unchanged when no durable store is configured.
func (r *Recorder) Wrap(inner llm.Provider, opts WrapOptions) llm.Provider {
	if r == nil || r.store == nil || inner == nil {
		return inner
	}
	return &recordingProvider{inner: inner, rec: r, opts: opts}
}

type taskIDContextKey struct{}
type workerContextKey struct{}

// WithTaskID attaches the PostgreSQL task id, which is distinct from the
// exploration id embedded in engine session names.
func WithTaskID(ctx context.Context, taskID string) context.Context {
	if strings.TrimSpace(taskID) == "" {
		return ctx
	}
	return context.WithValue(ctx, taskIDContextKey{}, strings.TrimSpace(taskID))
}

// WithWorker labels auxiliary or chat calls that have no exp<N>-role session.
func WithWorker(ctx context.Context, worker string) context.Context {
	if strings.TrimSpace(worker) == "" {
		return ctx
	}
	return context.WithValue(ctx, workerContextKey{}, strings.TrimSpace(worker))
}

func contextString(ctx context.Context, key any) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(key).(string)
	return v
}

type callState struct {
	ctx              context.Context
	capture          *Capture
	recordBodies     bool
	start            time.Time
	session          string
	taskID           string
	exploration      int64
	worker           string
	requestBody      string
	requestTruncated bool
	bodyLimit        int
	streamTruncated  bool
}

func (p *recordingProvider) begin(ctx context.Context, req llm.CompletionRequest) callState {
	s := callState{start: time.Now(), session: transcript.SessionIDFrom(ctx), recordBodies: p.rec.enabled != nil && p.rec.enabled()}
	s.taskID, s.exploration, s.worker = sessionMetadata(s.session)
	if explicit := contextString(ctx, taskIDContextKey{}); explicit != "" {
		s.taskID = explicit
	}
	if explicit := contextString(ctx, workerContextKey{}); explicit != "" {
		s.worker = explicit
	}
	bodyLimit := 0
	if s.recordBodies {
		bodyLimit = p.rec.bodyLimit()
		s.requestBody, s.requestTruncated = p.redactBoundWithFlag(p.serializeRequest(req), bodyLimit)
	}
	s.bodyLimit = bodyLimit
	s.ctx, s.capture = NewCapture(ctx, bodyLimit)
	return s
}

func sessionMetadata(session string) (taskID string, explorationID int64, worker string) {
	if !strings.HasPrefix(session, "exp") {
		return "", 0, ""
	}
	rest := session[3:]
	i := strings.IndexByte(rest, '-')
	if i < 0 {
		explorationID = parseExplorationID(rest)
		return rest, explorationID, ""
	}
	explorationID = parseExplorationID(rest[:i])
	worker = rest[i+1:]
	if j := strings.IndexByte(worker, '-'); j >= 0 {
		worker = worker[:j]
	}
	return rest[:i], explorationID, worker
}

func parseExplorationID(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func appendBounded(builder *strings.Builder, limit int, delta string) bool {
	if limit <= 0 {
		return len(delta) > 0
	}
	if builder.Len() >= limit {
		return true
	}
	remaining := limit - builder.Len()
	if len(delta) > remaining {
		builder.WriteString(delta[:remaining])
		return true
	}
	builder.WriteString(delta)
	return false
}

func (p *recordingProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	s := p.begin(ctx, req)
	return func(yield func(llm.StreamEvent, error) bool) {
		var (
			text       strings.Builder
			thinking   strings.Builder
			usage      llm.Usage
			stopReason string
			terminal   error
			finished   bool
		)
		finish := func() {
			if finished {
				return
			}
			finished = true
			p.finish(s, text.String(), thinking.String(), usage, stopReason, terminal)
		}
		defer func() {
			if terminal == nil {
				terminal = s.ctx.Err()
			}
			finish()
		}()
		for ev, err := range p.inner.Stream(s.ctx, req) {
			if s.recordBodies {
				switch ev.Type {
				case llm.SETextDelta:
					if appendBounded(&text, s.bodyLimit, ev.Text) {
						s.streamTruncated = true
					}
				case llm.SEThinkingDelta:
					if appendBounded(&thinking, s.bodyLimit, ev.Text) {
						s.streamTruncated = true
					}
				}
			}
			switch ev.Type {
			case llm.SEMessageStart, llm.SEMessageDelta:
				usage.Add(ev.Usage)
			}
			if ev.StopReason != "" {
				stopReason = ev.StopReason
			}
			if err != nil {
				terminal = err
			}
			if !yield(ev, err) {
				return
			}
			if err != nil {
				return
			}
		}
	}
}

func (p *recordingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	s := p.begin(ctx, req)
	msg, stopReason, usage, err := p.inner.Complete(s.ctx, req)
	p.finish(s, msg.Text(), thinkingText(msg), usage, stopReason, err)
	return msg, stopReason, usage, err
}

func thinkingText(msg llm.Message) string {
	var b strings.Builder
	for _, block := range msg.Content {
		if block.Type == llm.BlockThinking {
			b.WriteString(block.Thinking)
		}
	}
	return b.String()
}

func (p *recordingProvider) finish(s callState, text, thinking string, usage llm.Usage, stopReason string, callErr error) {
	latency := time.Since(s.start).Milliseconds()
	status := "ok"
	if callErr != nil {
		status = "error"
	}
	attemptSnapshot := s.capture.Attempts()
	attempts := len(attemptSnapshot)
	usageRow := &db.LLMUsage{
		TaskID: s.taskID, ExplorationID: s.exploration, Worker: s.worker,
		Model: p.opts.Model, ProfileName: p.opts.ProfileName, LatencyMs: latency, Attempts: attempts,
		InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens,
		CacheRead: usage.CacheReadTokens, CacheWrite: usage.CacheWriteTokens, Status: status,
	}
	usageErr := p.rec.store.InsertLLMUsage(usageRow)
	if usageErr != nil {
		log.Printf("[llmrec] usage insert failed: %v", usageErr)
	}
	p.emitModelEvent(s, usageRow, stopReason, usageErr == nil)
	if !s.recordBodies {
		return
	}

	response := map[string]any{
		"text":        text,
		"stop_reason": stopReason,
		"usage": map[string]int{
			"input_tokens": usage.InputTokens, "output_tokens": usage.OutputTokens,
			"cache_read_tokens": usage.CacheReadTokens, "cache_write_tokens": usage.CacheWriteTokens,
		},
	}
	if thinking != "" {
		response["thinking"] = thinking
	}
	responseBody, _ := json.Marshal(response)
	bodyLimit := s.capture.BodyLimit()
	errorMessage := ""
	errorTruncated := false
	if callErr != nil {
		errorMessage, errorTruncated = p.redactBoundWithFlag(callErr.Error(), bodyLimit)
	}
	for i := range attemptSnapshot {
		attemptSnapshot[i].Error = p.redactBound(attemptSnapshot[i].Error, min(bodyLimit, 4096))
	}
	attemptJSON, _ := json.Marshal(attemptSnapshot)
	rawRequest, rawRequestTruncated := p.redactBoundWithFlag(s.capture.RawRequest(), bodyLimit)
	// RawResponse adds short ASCII headers beyond the payload budget so later
	// retry bodies are not displaced by their own attempt metadata.
	rawResponse, rawResponseTruncated := p.redactBoundWithFlag(s.capture.RawResponse(), bodyLimit+256*attempts)
	normalizedResponse, normalizedResponseTruncated := p.redactBoundWithFlag(string(responseBody), bodyLimit)
	record := &db.LLMRecord{
		SessionID: s.session, TaskID: s.taskID, ExplorationID: s.exploration, Worker: s.worker,
		Model: p.opts.Model, ProfileName: p.opts.ProfileName, LatencyMs: latency, Attempts: attempts,
		HTTPAttempts: string(attemptJSON), InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens,
		CacheRead: usage.CacheReadTokens, CacheWrite: usage.CacheWriteTokens, Status: status, Error: errorMessage,
		RequestBody: s.requestBody, ResponseBody: normalizedResponse,
		RawRequest: rawRequest, RawResponse: rawResponse,
		Truncated: s.capture.truncated() || s.streamTruncated || s.requestTruncated || rawRequestTruncated || rawResponseTruncated || normalizedResponseTruncated || errorTruncated,
	}
	if err := p.rec.store.InsertLLMRecord(record, p.rec.maxRows()); err != nil {
		log.Printf("[llmrec] wire record insert failed: %v", err)
	}
}

func (p *recordingProvider) emitModelEvent(s callState, usage *db.LLMUsage, stopReason string, usageRecorded bool) {
	if p.rec.events == nil {
		return
	}
	severity := audit.SeverityInfo
	if usage.Status != "ok" {
		severity = audit.SeverityLow
	}
	p.rec.events.Emit(s.ctx, &audit.Event{
		TaskID: usage.TaskID, Agent: usage.Worker, Type: audit.TypeModelCall, Severity: severity,
		Attributes: map[string]any{
			"llm_usage_id": usage.ID, "usage_recorded": usageRecorded,
			"model": usage.Model, "profile_name": usage.ProfileName,
			"latency_ms": usage.LatencyMs, "attempts": usage.Attempts,
			"input_tokens": usage.InputTokens, "output_tokens": usage.OutputTokens,
			"cache_read_tokens": usage.CacheRead, "cache_write_tokens": usage.CacheWrite,
			"status": usage.Status, "stop_reason": stopReason,
		},
	})
}

func (p *recordingProvider) serializeRequest(req llm.CompletionRequest) string {
	m := map[string]any{
		"system": req.System, "messages": req.Messages, "max_tokens": req.MaxTokens,
	}
	if len(req.Tools) > 0 {
		names := make([]string, len(req.Tools))
		for i, tool := range req.Tools {
			names[i] = tool.Name
		}
		m["tools"] = names
		m["tools_count"] = len(req.Tools)
	}
	if req.Temperature != nil {
		m["temperature"] = *req.Temperature
	}
	if len(req.Stop) > 0 {
		m["stop"] = req.Stop
	}
	if req.Thinking != "" {
		m["thinking"] = req.Thinking
	}
	body, _ := json.Marshal(m)
	return string(body)
}

var (
	sensitiveJSONField = regexp.MustCompile(`(?i)("(?:api[_-]?key|apikey|authorization|proxy[_-]?authorization|access[_-]?token|refresh[_-]?token|id[_-]?token|password|passwd|client[_-]?secret|secret|session[_-]?token)"\s*:\s*)("(?:\\.|[^"\\])*"|[^,\s}\]]+)`)
	bearerCredential   = regexp.MustCompile(`(?i)(bearer\s+)[a-z0-9._~+/=-]+`)
	commonAPIKey       = regexp.MustCompile(`(?i)\b(?:sk-ant-[a-z0-9_-]{8,}|sk-[a-z0-9_-]{8,}|ak-[a-z0-9_-]{8,})\b`)
	urlQuerySecret     = regexp.MustCompile(`(?i)([?&](?:api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|token|secret|password|signature|sig)=)[^&#\s"']+`)
	httpSecretHeader   = regexp.MustCompile(`(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key):[ \t]*[^\r\n]+`)
)

func (p *recordingProvider) redactBound(s string, limit int) string {
	out, _ := p.redactBoundWithFlag(s, limit)
	return out
}

var sensitiveJSONKeys = map[string]bool{
	"authorization": true, "proxy_authorization": true, "cookie": true,
	"set_cookie": true, "password": true, "passwd": true, "secret": true,
	"api_key": true, "apikey": true, "x_api_key": true, "access_key": true,
	"private_key": true, "session_id": true, "credential": true,
	"credentials": true, "dsn": true, "connection_string": true,
	"access_token": true, "refresh_token": true, "id_token": true,
	"session_token": true,
}

func sensitiveJSONKey(key string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(key), "-", "_"))
	if sensitiveJSONKeys[norm] {
		return true
	}
	return strings.HasSuffix(norm, "_token") || strings.HasSuffix(norm, "_secret")
}

// redactJSONText recursively redacts JSON values, including JSON strings that
// contain another JSON document. Provider payloads wrap tool results as escaped
// strings, so a plain regex over the outer bytes cannot see the inner secrets.
func redactJSONText(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 2 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return s, false
	}
	var value any
	if json.Unmarshal([]byte(trimmed), &value) != nil {
		return s, false
	}
	redactJSONValue(value)
	out, err := json.Marshal(value)
	if err != nil {
		return s, false
	}
	return string(out), true
}

func redactJSONValue(value any) {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			if sensitiveJSONKey(key) {
				typed[key] = "[REDACTED]"
				continue
			}
			switch nested := child.(type) {
			case string:
				if redacted, ok := redactJSONText(nested); ok {
					typed[key] = redacted
				}
			default:
				redactJSONValue(child)
			}
		}
	case []any:
		for i, child := range typed {
			switch nested := child.(type) {
			case string:
				if redacted, ok := redactJSONText(nested); ok {
					typed[i] = redacted
				}
			default:
				redactJSONValue(child)
			}
		}
	}
}

func redactNestedPayload(s string) string {
	if redacted, ok := redactJSONText(s); ok {
		return redacted
	}
	// SSE and other line-oriented transports wrap JSON after a short prefix.
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		idx := strings.Index(line, "{")
		if idx < 0 {
			continue
		}
		if redacted, ok := redactJSONText(line[idx:]); ok {
			lines[i] = line[:idx] + redacted
		}
	}
	return strings.Join(lines, "\n")
}

func (p *recordingProvider) redactBoundWithFlag(s string, limit int) (string, bool) {
	for _, secret := range p.opts.Secrets {
		if len(strings.TrimSpace(secret)) < 4 {
			continue
		}
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
		// A body cap can cut through a credential. Redact a trailing partial key
		// as well rather than persisting a useful prefix at the truncation boundary.
		maxPrefix := min(len(secret)-1, len(s))
		for n := maxPrefix; n >= 4; n-- {
			if strings.HasSuffix(s, secret[:n]) {
				s = strings.TrimSuffix(s, secret[:n]) + "[REDACTED]"
				break
			}
		}
	}
	s = redactNestedPayload(s)
	s = sensitiveJSONField.ReplaceAllString(s, `${1}"[REDACTED]"`)
	s = urlQuerySecret.ReplaceAllString(s, `${1}[REDACTED]`)
	s = httpSecretHeader.ReplaceAllString(s, `${1}: [REDACTED]`)
	s = bearerCredential.ReplaceAllString(s, `${1}[REDACTED]`)
	s = commonAPIKey.ReplaceAllString(s, "[REDACTED]")
	s = strings.ToValidUTF8(s, "?")
	truncated := len(s) > limit
	s = truncateBytes(s, limit)
	for !utf8.ValidString(s) && len(s) > 0 {
		s = s[:len(s)-1]
	}
	return s, truncated
}
