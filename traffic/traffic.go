// Package traffic implements the request-recording subsystem (docs §10): an
// embedded go-mitmproxy proxy whose addon writes every target HTTP exchange into
// a human-browsable file tree, with a sidecar SQLite index for paged queries.
// Full capture, plaintext (no redaction), target HTTP only.
package traffic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"antifox/db"
	"antifox/engine/permission"
	actool "antifox/engine/tool"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	_ "modernc.org/sqlite"
)

const indexSchema = `
CREATE TABLE IF NOT EXISTS exchanges (
  id           TEXT PRIMARY KEY,
  ts           INTEGER,
  host         TEXT,
  method       TEXT,
  url_template TEXT,
  url          TEXT,
  status       INTEGER,
  content_type TEXT,
  req_len      INTEGER,
  resp_len     INTEGER,
  path         TEXT
);
CREATE INDEX IF NOT EXISTS idx_ex_host ON exchanges(host);
CREATE INDEX IF NOT EXISTS idx_ex_tmpl ON exchanges(host, url_template);
CREATE INDEX IF NOT EXISTS idx_ex_ts   ON exchanges(ts);
`

const (
	maxInlineBody = 256 * 1024

	// maxIndexBody caps how much of each decoded req/resp body goes into the
	// full-text index. It is independent of blob spilling: a spilled body is
	// indexed from memory before capture completes, so content past the inline
	// threshold remains searchable. The cap bounds index growth on huge assets.
	maxIndexBody = 4 * 1024 * 1024

	// maxBlobRead bounds one agent-facing blob page. BlobRange enforces the same
	// limit so direct callers cannot accidentally allocate an unbounded buffer.
	maxBlobRead = 8 * 1024
)

// bodyFTSSchema is the trigram FTS5 index over DECODED request/response bodies,
// powering "body search" (human keyword search) AND step↔exchange correlation. It is a
// search aux keyed by exchange id (UNINDEXED, stored for retrieval); the exchanges
// table stays the source of truth, so any stale id here is harmless (it just won't
// join a real row). Created separately + guarded so a build lacking FTS5 degrades
// to metadata-only search instead of failing to open the store.
const bodyFTSSchema = `CREATE VIRTUAL TABLE IF NOT EXISTS bodies USING fts5(req, resp, id UNINDEXED, tokenize='trigram')`

// Traffic runs the recording proxy and owns the file tree + index.
type Traffic struct {
	dir   string
	addr  string
	db    *sql.DB
	wmu   sync.Mutex
	seq   atomic.Int64
	proxy *mproxy.Proxy
	// upstream is the global egress proxy every captured target request is forwarded
	// through (hide source IP / jump box). nil = dial targets directly. Hot-swappable
	// at runtime via SetUpstream, so the global-proxy toggle / per-task choice take
	// effect without restarting the MITM.
	upstream atomic.Pointer[url.URL]
	egress   atomic.Pointer[egressPolicy]
	// onEgressBlock records every pre-dial policy refusal.
	onEgressBlock atomic.Pointer[func(host, method, rawURL string)]
	ftsOK         bool // trigram body index available (CREATE succeeded); false ⇒ degrade
	// pass is the set of hosts whose MITM interception failed for a proxy/protocol
	// reason; connections to them are tunneled transparently (fail-open) so the
	// request still reaches the target — unrecorded — instead of being killed.
	pass sync.Map // hostname(string) -> struct{}
}

// Open initializes the traffic tree, blob store and SQLite index under dir.
func Open(dir, addr string) (*Traffic, error) {
	for _, d := range []string{dir, filepath.Join(dir, "_index"), filepath.Join(dir, "_blobs"), filepath.Join(dir, "_ca")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "_index", "index.sqlite"))
	if err != nil {
		return nil, err
	}
	for _, p := range []string{"PRAGMA journal_mode=WAL", "PRAGMA busy_timeout=5000"} {
		if _, err := db.Exec(p); err != nil {
			db.Close()
			return nil, err
		}
	}
	if _, err := db.Exec(indexSchema); err != nil {
		db.Close()
		return nil, err
	}
	t := &Traffic{dir: dir, addr: addr, db: db}
	// Trigram body index (guarded): powers full-text body search + step↔exchange
	// correlation. If FTS5 is unavailable we degrade to metadata-only search rather
	// than refusing to open the store.
	if _, err := db.Exec(bodyFTSSchema); err != nil {
		log.Printf("[traffic] body index (FTS5 trigram) unavailable — degraded to metadata-only search: %v", err)
	} else {
		t.ftsOK = true
		go t.backfillBodies() // backfill existing records' bodies into the index (background, non-blocking)
	}

	p, err := mproxy.NewProxy(&mproxy.Options{
		Addr:        addr,
		SslInsecure: true,
		CaRootPath:  filepath.Join(dir, "_ca"),
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	// Upstream selection. Default (no global proxy set) = dial targets DIRECTLY:
	// returning nil avoids go-mitmproxy's http.ProxyFromEnvironment default, so a
	// VPN/system HTTP_PROXY can't hijack target requests (→ 502). When a global
	// egress proxy IS configured (SetUpstream), every captured request is forwarded
	// through it instead — hiding the platform's source IP.
	p.SetUpstreamProxy(func(*http.Request) (*url.URL, error) { return t.upstream.Load(), nil })
	// CONNECT is the one path go-mitmproxy may raw-tunnel without invoking the
	// addon Request hook. Enforce the egress policy on the CONNECT request itself
	// before a tunnel is established; otherwise non-TLS traffic (curl
	// --proxytunnel, nc, ssh, arbitrary TCP) bypasses the allowlist entirely.
	p.SetAuthProxy(func(res http.ResponseWriter, req *http.Request) (bool, error) {
		if req.Method != http.MethodConnect {
			return true, nil
		}
		pol := t.egress.Load()
		if pol == nil || pol.mode != EgressEnforce {
			return true, nil
		}
		host := req.URL.Hostname()
		if host == "" {
			host = hostOnly(req.Host)
		}
		if pol.matcher.Allowed(host) {
			return true, nil
		}
		res.Header().Set("Content-Type", "application/json")
		res.WriteHeader(http.StatusForbidden)
		_, _ = res.Write([]byte(egressBlockBody(host)))
		if fn := t.onEgressBlock.Load(); fn != nil {
			(*fn)(host, http.MethodConnect, req.URL.String())
		}
		return false, fmt.Errorf("egress blocked for %s", host)
	})
	// Fail-open: MITM every host by default, EXCEPT ones a prior request proved we
	// can't intercept without breaking (see maybePassthrough). Those are tunneled
	// transparently so the request still reaches the target instead of being killed.
	p.SetShouldInterceptRule(func(req *http.Request) bool {
		_, tunnel := t.pass.Load(hostOnly(req.Host))
		return !tunnel
	})
	p.AddAddon(&sink{t: t})
	t.proxy = p
	return t, nil
}

// hostOnly strips an optional :port, so passthrough keys match whether the host
// arrives as "example.com:443" (CONNECT) or "example.com" (request URL).
func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// ProxyAddr returns the address workers should set as HTTP(S)_PROXY.
// t.addr may be ":port" (loopback-only) or a full "host:port".
func (t *Traffic) ProxyAddr() string {
	if strings.HasPrefix(t.addr, ":") {
		return "http://127.0.0.1" + t.addr
	}
	return "http://" + t.addr
}

// SetUpstream points every captured target request at a global egress proxy
// (http/https/socks5), or restores direct dialing when raw is empty. Hot-swappable at
// runtime (atomic); validates the URL + scheme before applying.
func (t *Traffic) SetUpstream(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		t.upstream.Store(nil)
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid proxy %q: %w", raw, err)
	}
	switch u.Scheme {
	case "http", "https", "socks5":
	default:
		return fmt.Errorf("unsupported proxy scheme %q (use http, https or socks5)", u.Scheme)
	}
	t.upstream.Store(u)
	return nil
}

// Upstream returns the current global egress proxy URL, or "" when dialing directly.
func (t *Traffic) Upstream() string {
	if u := t.upstream.Load(); u != nil {
		return u.String()
	}
	return ""
}

// CACertPath returns the PEM CA cert clients must trust to verify HTTPS through
// the MITM proxy (go-mitmproxy writes it here on first start).
func (t *Traffic) CACertPath() string {
	return filepath.Join(t.dir, "_ca", "mitmproxy-ca-cert.pem")
}

// Start runs the proxy (blocking); run in a goroutine.
func (t *Traffic) Start() error { return t.proxy.Start() }

func (t *Traffic) Close() error {
	// Explicit WAL checkpoint on graceful shutdown: WAL is crash-durable on its
	// own (replayed on next open), but an explicit merge prevents unbounded WAL
	// growth and keeps the main db file fully current — external backups/tools
	// read everything without depending on replay.
	_, _ = t.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	return t.db.Close()
}
func (t *Traffic) DB() *sql.DB { return t.db }

// sink is the go-mitmproxy addon that records completed exchanges.
type sink struct {
	mproxy.BaseAddon
	t *Traffic
}

// Request enforces scope before go-mitmproxy can dial the upstream. Setting the
// synthetic response short-circuits the request and produces an auditable 403.
func (s *sink) Request(f *mproxy.Flow) {
	if f == nil || f.Request == nil || f.Request.URL == nil {
		return
	}
	pol := s.t.egress.Load()
	if pol == nil || pol.mode != EgressEnforce {
		return
	}
	host := f.Request.URL.Hostname()
	if host == "" {
		host = f.Request.URL.Host
	}
	if pol.matcher.Allowed(host) {
		return
	}
	f.Response = &mproxy.Response{StatusCode: http.StatusForbidden,
		Header: http.Header{"Content-Type": {"application/json"}}, Body: []byte(egressBlockBody(host))}
	if fn := s.t.onEgressBlock.Load(); fn != nil {
		(*fn)(host, f.Request.Method, f.Request.URL.String())
	}
}

func (s *sink) Response(f *mproxy.Flow) {
	if f.Request == nil || f.Response == nil {
		return
	}
	s.t.record(f)
}

// RequestError fires when a request through an established MITM tunnel fails. If
// the failure looks proxy/protocol-caused (h2 quirks, HEAD-with-body, protocol
// errors) — not a plain target-unreachable error — we flag the host for
// transparent passthrough so future requests to it succeed instead of dying.
func (s *sink) RequestError(f *mproxy.Flow, err error) { s.t.maybePassthrough(f, err) }

// maybePassthrough marks a host to be tunneled transparently on the next
// connection, but only for errors the proxy itself caused — a target that is
// simply down/filtered would fail without us too, and must stay MITM'd+recorded.
func (t *Traffic) maybePassthrough(f *mproxy.Flow, err error) {
	if err == nil || f == nil || f.Request == nil || f.Request.URL == nil || !proxyCausedErr(err) {
		return
	}
	host := f.Request.URL.Hostname()
	if host == "" {
		return
	}
	if _, loaded := t.pass.LoadOrStore(host, struct{}{}); !loaded {
		log.Printf("[traffic] MITM with %s errored — switching to passthrough (this host now goes direct and is no longer recorded; requests still flow): %v", host, err)
	}
}

// proxyCausedErr reports whether err indicates the interception layer (not the
// target) is at fault — HTTP/2 handling, HEAD-with-body, or a protocol violation.
func proxyCausedErr(err error) bool {
	s := strings.ToLower(err.Error())
	for _, p := range []string{"head request", "http2", "http/2", "protocol error", "protocol_error", "malformed"} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

func (t *Traffic) record(f *mproxy.Flow) {
	host := f.Request.URL.Hostname()
	method := f.Request.Method
	tmpl := db.TemplatePath(f.Request.URL.EscapedPath())
	n := t.seq.Add(1)
	now := time.Now()
	id := fmt.Sprintf("%d-%04d", now.Unix(), n%10000)

	// dir mirrors the URL path as a browsable file tree:
	//   <host>/<seg1>/<seg2>/.../<METHOD>/<id>/{request.http,response.http,meta.json}
	// e.g. http://h/api/v1/login → traffic/h/api/v1/login/GET/<id>/
	parts := []string{t.dir, sanitize(host)}
	for _, seg := range strings.Split(strings.Trim(tmpl, "/"), "/") {
		if seg != "" {
			parts = append(parts, sanitize(seg))
		}
	}
	parts = append(parts, method, id)
	exDir := filepath.Join(parts...)
	if err := os.MkdirAll(exDir, 0o755); err != nil {
		return
	}

	reqBody := t.bodyOrBlob(f.Request.Body)
	respBody := t.bodyOrBlob(f.Response.Body)
	ct := f.Response.Header.Get("Content-Type")

	reqTxt := fmt.Sprintf("%s %s %s\n%s\n%s", method, f.Request.URL.RequestURI(), f.Request.Proto, headerLines(f.Request.Header), reqBody)
	respTxt := fmt.Sprintf("HTTP %d\n%s\n%s", f.Response.StatusCode, headerLines(f.Response.Header), respBody)
	_ = os.WriteFile(filepath.Join(exDir, "request.http"), []byte(reqTxt), 0o644)
	_ = os.WriteFile(filepath.Join(exDir, "response.http"), []byte(respTxt), 0o644)
	meta := fmt.Sprintf(`{"id":%q,"host":%q,"method":%q,"url":%q,"template":%q,"status":%d,"content_type":%q}`,
		id, host, method, f.Request.URL.String(), tmpl, f.Response.StatusCode, ct)
	_ = os.WriteFile(filepath.Join(exDir, "meta.json"), []byte(meta), 0o644)

	rel, _ := filepath.Rel(t.dir, exDir)
	t.wmu.Lock()
	_, _ = t.db.Exec(`INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		id, now.Unix(), host, method, tmpl, f.Request.URL.String(), f.Response.StatusCode, ct,
		len(f.Request.Body), len(f.Response.Body), rel)
	t.wmu.Unlock()

	// Full-text body index (decoded + capped). Stored bodies stay raw-on-wire; the
	// index holds decoded text so "body search" and step correlation work on readable
	// content. Separate so a disabled/absent FTS never blocks capture.
	if t.ftsOK {
		t.indexBody(id, decodedForIndex(f.Request.Body, f.Request.DecodedBody), decodedForIndex(f.Response.Body, f.Response.DecodedBody))
	}
}

// decodedForIndex decodes a flow body via its own Content-Encoding codec and caps
// it for the index. Falls back to the raw bytes on decode failure.
func decodedForIndex(raw []byte, dec func() ([]byte, error)) string {
	b := raw
	if d, err := dec(); err == nil && d != nil {
		b = d
	}
	return capStr(string(b), maxIndexBody)
}

// indexBody inserts one exchange's decoded bodies into the trigram FTS index.
func (t *Traffic) indexBody(id, req, resp string) {
	if req == "" && resp == "" {
		return
	}
	t.wmu.Lock()
	_, _ = t.db.Exec(`INSERT INTO bodies(id, req, resp) VALUES(?,?,?)`, id, req, resp)
	t.wmu.Unlock()
}

// bodyOrBlob returns the body inline if small, else stores it content-addressed
// and returns a human-readable pointer.
func (t *Traffic) bodyOrBlob(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	if len(body) <= maxInlineBody {
		return string(body)
	}
	sum := sha256.Sum256(body)
	h := hex.EncodeToString(sum[:])
	blobDir := filepath.Join(t.dir, "_blobs", "sha256", h[:2], h[2:4])
	_ = os.MkdirAll(blobDir, 0o755)
	blobPath := filepath.Join(blobDir, h+".bin")
	if _, err := os.Stat(blobPath); os.IsNotExist(err) {
		_ = os.WriteFile(blobPath, body, 0o644)
	}
	return fmt.Sprintf("@blob sha256:%s (len=%d)", h, len(body))
}

var blobHashRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// blobPath locates a content-addressed body after validating the hash as pure
// hex. Current captures use two bucket levels; the one-level layout is accepted
// for compatibility with other ARTEX-family stores.
func (t *Traffic) blobPath(hash string) (string, error) {
	hash = strings.ToLower(strings.TrimSpace(hash))
	if !blobHashRE.MatchString(hash) {
		return "", errors.New("invalid blob hash: expected 64 hexadecimal characters")
	}
	for _, path := range []string{
		filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash[2:4], hash+".bin"),
		filepath.Join(t.dir, "_blobs", "sha256", hash[:2], hash+".bin"),
	} {
		if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() {
			return path, nil
		}
	}
	return "", fmt.Errorf("blob %s not found", hash)
}

// BlobRange reads at most maxBlobRead bytes from a stored body and reports its
// total size. Offsets are byte-based, matching the content hash and the cursors
// returned by traffic_blob. An offset at or past EOF returns an empty page.
func (t *Traffic) BlobRange(hash string, offset, length int64) (data []byte, total int64, err error) {
	if offset < 0 {
		return nil, 0, errors.New("blob offset must be non-negative")
	}
	if length < 0 {
		return nil, 0, errors.New("blob length must be non-negative")
	}
	if length == 0 || length > maxBlobRead {
		length = maxBlobRead
	}
	path, err := t.blobPath(hash)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, fmt.Errorf("open blob: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, 0, fmt.Errorf("stat blob: %w", err)
	}
	total = st.Size()
	if offset >= total {
		return nil, total, nil
	}
	// Subtract instead of adding offset+length so a huge offset cannot overflow.
	if length > total-offset {
		length = total - offset
	}
	buf := make([]byte, length)
	n, err := f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, total, fmt.Errorf("read blob at offset %d: %w", offset, err)
	}
	if n != len(buf) {
		// Content-addressed blobs are immutable. A short read after a successful
		// stat means the file changed underneath us; fail rather than returning a
		// non-advancing cursor or silently truncating evidence.
		return nil, total, fmt.Errorf("read blob at offset %d: got %d of %d bytes", offset, n, len(buf))
	}
	return buf[:n], total, nil
}

func headerLines(h map[string][]string) string {
	var b strings.Builder
	for k, vs := range h {
		for _, v := range vs {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func sanitize(s string) string {
	r := strings.NewReplacer("/", "_", "\\", "_", ":", "_", "?", "_", "*", "_", "\"", "_", "<", "_", ">", "_", "|", "_")
	out := r.Replace(s)
	if out == "" || out == "_" {
		return "root"
	}
	if len(out) > 120 {
		out = out[:120]
	}
	return out
}

// ExchangeMeta is one row of the index (returned by Search).
type ExchangeMeta struct {
	ID          string `json:"id"`
	TS          int64  `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URLTemplate string `json:"url_template"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	RespLen     int    `json:"resp_len"`
	Path        string `json:"path"`
}

// Search returns paged exchange metadata (never bodies).
func (t *Traffic) Search(host string, page, size int) ([]ExchangeMeta, error) {
	if size <= 0 || size > 500 {
		size = 100
	}
	q := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges`
	args := []any{}
	if host != "" {
		q += ` WHERE host=?`
		args = append(args, host)
	}
	q += ` ORDER BY ts DESC LIMIT ? OFFSET ?`
	args = append(args, size, page*size)
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExchangeMeta
	for rows.Next() {
		var m ExchangeMeta
		if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Page returns one page of exchange metadata filtered by an optional host
// substring, exact method, and a free-text query q that fuzzy-matches across all
// indexed metadata columns (host/url/method/content-type/status), together with
// the total number of rows matching that filter (for the UI's pagination).
// Newest first. Bodies are never included.
// TrafficFilter advanced filter criteria. path/status/resp_len use index
// columns; Body uses the FTS trigram body index (decoded request+response
// content, ≥3 chars).
type TrafficFilter struct {
	Path      string // path keyword (path/url LIKE)
	StatusMin int    // status-code range lower bound (0 = no limit)
	StatusMax int    // status-code range upper bound
	RespMin   int    // response-length lower bound (bytes, 0 = no limit)
	RespMax   int    // response-length upper bound (bytes, 0 = no limit)
	Body      string // body keyword (decoded request/response full text, FTS trigram, ≥3 chars)
	// Time window (unix seconds, 0 = no limit). Task filtering uses it to narrow
	// "this task's asset host set" by the task's ACTIVITY TIME WINDOW — traffic
	// has no task_id, and host-only scoping would pull in other tests on the same
	// host (e.g. the first run); with the time window overlaid, two tests on the
	// same host at different times separate cleanly.
	TsMin int64
	TsMax int64
}

// fts5Quote wraps a user keyword as a literal FTS5 phrase ("…") with embedded
// double-quotes doubled, so special characters are matched literally (via trigram)
// instead of being parsed as FTS query syntax.
func fts5Quote(kw string) string {
	return `"` + strings.ReplaceAll(kw, `"`, `""`) + `"`
}

// bodyCond returns an SQL fragment + arg restricting to exchanges whose decoded
// request/response body matches the trigram keyword. ok=false when body search is
// unavailable (FTS disabled) or the keyword is shorter than the 3-char trigram
// minimum. Callers AND-join it into their WHERE.
func (t *Traffic) bodyCond(keyword string) (cond, arg string, ok bool) {
	kw := strings.TrimSpace(keyword)
	if !t.ftsOK || len([]rune(kw)) < 3 {
		return "", "", false
	}
	return "id IN (SELECT id FROM bodies WHERE bodies MATCH ?)", fts5Quote(kw), true
}

// BodyMatchSnippets returns id→highlighted snippet for the given page's exchange
// ids, showing WHERE the body keyword matched. Markers \x01/\x02 wrap the hit for
// the UI to render; empty map when body search isn't applicable.
func (t *Traffic) BodyMatchSnippets(ids []string, keyword string) map[string]string {
	out := map[string]string{}
	kw := strings.TrimSpace(keyword)
	if !t.ftsOK || len([]rune(kw)) < 3 || len(ids) == 0 {
		return out
	}
	ph := make([]string, len(ids))
	args := make([]any, 0, len(ids)+1)
	for i, id := range ids {
		ph[i] = "?"
		args = append(args, id)
	}
	args = append(args, fts5Quote(kw))
	// snippet(tbl, -1, open, close, ellipsis, maxTokens): -1 picks the best-matching
	// column (req or resp), so the excerpt comes from wherever the hit is.
	q := `SELECT id, snippet(bodies, -1, char(1), char(2), '…', 12) FROM bodies WHERE id IN (` +
		strings.Join(ph, ",") + `) AND bodies MATCH ?`
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, snip string
		if rows.Scan(&id, &snip) == nil {
			out[id] = snip
		}
	}
	return out
}

// backfillBodies populates the trigram index for already-recorded exchanges.
// NEWEST first, so the traffic a user is actively working with becomes searchable
// within seconds while the long historical tail fills in behind it. Append-only and
// resumable across restarts (already-indexed ids are skipped), batched in
// transactions to stay fast and keep the write lock held only briefly per batch.
func (t *Traffic) backfillBodies() {
	if !t.ftsOK {
		return
	}
	rows, err := t.db.Query(`SELECT id, path FROM exchanges WHERE id NOT IN (SELECT id FROM bodies) ORDER BY ts DESC`)
	if err != nil {
		return
	}
	type row struct{ id, path string }
	var todo []row
	for rows.Next() {
		var r row
		if rows.Scan(&r.id, &r.path) == nil {
			todo = append(todo, r)
		}
	}
	rows.Close()
	if len(todo) == 0 {
		return
	}
	log.Printf("[traffic] body-index backfill starting: %d entries (newest first)", len(todo))
	const batch = 1000
	type ent struct{ id, req, resp string }
	done := 0
	for i := 0; i < len(todo); i += batch {
		end := i + batch
		if end > len(todo) {
			end = len(todo)
		}
		// Read + decode OUTSIDE the write lock — disk I/O (the slow part) must not
		// block live capture. Only the batched insert holds the lock, briefly.
		ents := make([]ent, 0, end-i)
		for _, r := range todo[i:end] {
			rb, _ := os.ReadFile(filepath.Join(t.dir, r.path, "request.http"))
			pb, _ := os.ReadFile(filepath.Join(t.dir, r.path, "response.http"))
			// Insert even when a body is empty, so the id is marked done and not
			// re-scanned next restart.
			ents = append(ents, ent{r.id, decodedBodyText(string(rb), maxIndexBody), decodedBodyText(string(pb), maxIndexBody)})
		}
		t.wmu.Lock()
		if tx, err := t.db.Begin(); err == nil {
			for _, e := range ents {
				_, _ = tx.Exec(`INSERT INTO bodies(id, req, resp) VALUES(?,?,?)`, e.id, e.req, e.resp)
			}
			_ = tx.Commit()
		}
		t.wmu.Unlock()
		done = end
		if done%20000 < batch {
			log.Printf("[traffic] body-index backfill progress: %d / %d", done, len(todo))
		}
	}
	log.Printf("[traffic] body-index backfill done: %d entries", done)
}

// conds compiles advanced filters into SQL condition fragments + args (order corresponds 1:1 to ? placeholders).
func (f TrafficFilter) conds() (parts []string, args []any) {
	if p := strings.TrimSpace(f.Path); p != "" {
		parts = append(parts, "(path LIKE ? OR url LIKE ?)")
		args = append(args, "%"+p+"%", "%"+p+"%")
	}
	if f.StatusMin > 0 && f.StatusMax >= f.StatusMin {
		parts = append(parts, "status BETWEEN ? AND ?")
		args = append(args, f.StatusMin, f.StatusMax)
	}
	if f.RespMin > 0 {
		parts = append(parts, "resp_len >= ?")
		args = append(args, f.RespMin)
	}
	if f.RespMax > 0 {
		parts = append(parts, "resp_len <= ?")
		args = append(args, f.RespMax)
	}
	if f.TsMin > 0 {
		parts = append(parts, "ts >= ?")
		args = append(args, f.TsMin)
	}
	if f.TsMax > 0 {
		parts = append(parts, "ts <= ?")
		args = append(args, f.TsMax)
	}
	return
}

func (t *Traffic) Page(host, method, q string, filter TrafficFilter, page, size int) (rows []ExchangeMeta, total int, err error) {
	if size <= 0 || size > 500 {
		size = 100
	}
	if page < 0 {
		page = 0
	}
	where := ""
	var args []any
	add := func(cond string, vs ...any) {
		if where == "" {
			where = " WHERE "
		} else {
			where += " AND "
		}
		where += cond
		args = append(args, vs...)
	}
	if h := strings.TrimSpace(host); h != "" {
		add("host LIKE ?", "%"+h+"%")
	}
	if m := strings.TrimSpace(method); m != "" {
		add("method=?", strings.ToUpper(m))
	}
	if s := strings.TrimSpace(q); s != "" {
		like := "%" + s + "%"
		// Fuzzy match across every indexed column (bodies aren't indexed).
		add("(host LIKE ? OR url LIKE ? OR url_template LIKE ? OR method LIKE ? OR content_type LIKE ? OR CAST(status AS TEXT) LIKE ?)",
			like, like, like, like, like, like)
	}
	if fp, fa := filter.conds(); len(fp) > 0 {
		for _, part := range fp {
			add(part)
		}
		args = append(args, fa...)
	}
	if cond, arg, ok := t.bodyCond(filter.Body); ok {
		add(cond, arg)
	}
	if err = t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	sel := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges` +
		where + ` ORDER BY ts DESC LIMIT ? OFFSET ?`
	qargs := append(append([]any{}, args...), size, page*size)
	rs, err := t.db.Query(sel, qargs...)
	if err != nil {
		return nil, 0, err
	}
	defer rs.Close()
	for rs.Next() {
		var m ExchangeMeta
		if err := rs.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			return nil, 0, err
		}
		rows = append(rows, m)
	}
	return rows, total, rs.Err()
}

// MetaByIDs batch-fetches metadata by exchange id (for a finding's "linked
// traffic" display; packet bodies are fetched separately on demand). Fully
// parameterized (? placeholders), input order preserved.
func (t *Traffic) MetaByIDs(ids []string) ([]ExchangeMeta, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	ph := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		ph[i] = "?"
		args[i] = id
	}
	rs, err := t.db.Query(`SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges WHERE id IN (`+strings.Join(ph, ",")+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	byID := map[string]ExchangeMeta{}
	for rs.Next() {
		var m ExchangeMeta
		if err := rs.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			return nil, err
		}
		byID[m.ID] = m
	}
	if err := rs.Err(); err != nil {
		return nil, err
	}
	out := make([]ExchangeMeta, 0, len(ids))
	for _, id := range ids {
		if m, ok := byID[id]; ok {
			out = append(out, m)
		}
	}
	return out, nil
}

// PageHosts is Page restricted to a set of hostnames (a task's asset hosts), so
// the task-agnostic MITM store can be scoped to one task/engagement. An empty
// hosts slice matches nothing (a task with no known hosts has no traffic).
// Newest first; bodies never included.
func (t *Traffic) PageHosts(hosts []string, method, q string, filter TrafficFilter, page, size int) (rows []ExchangeMeta, total int, err error) {
	if len(hosts) == 0 {
		return nil, 0, nil
	}
	if size <= 0 || size > 500 {
		size = 100
	}
	if page < 0 {
		page = 0
	}
	ph := make([]string, len(hosts))
	var args []any
	for i, h := range hosts {
		ph[i] = "?"
		args = append(args, strings.ToLower(strings.TrimSpace(h)))
	}
	where := " WHERE lower(host) IN (" + strings.Join(ph, ",") + ")"
	if m := strings.TrimSpace(method); m != "" {
		where += " AND method=?"
		args = append(args, strings.ToUpper(m))
	}
	if s := strings.TrimSpace(q); s != "" {
		like := "%" + s + "%"
		where += " AND (host LIKE ? OR url LIKE ? OR url_template LIKE ? OR method LIKE ? OR content_type LIKE ? OR CAST(status AS TEXT) LIKE ?)"
		args = append(args, like, like, like, like, like, like)
	}
	if fp, fa := filter.conds(); len(fp) > 0 {
		for _, part := range fp {
			where += " AND " + part
		}
		args = append(args, fa...)
	}
	if cond, arg, ok := t.bodyCond(filter.Body); ok {
		where += " AND " + cond
		args = append(args, arg)
	}
	if err = t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	sel := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges` +
		where + ` ORDER BY ts DESC LIMIT ? OFFSET ?`
	qargs := append(append([]any{}, args...), size, page*size)
	rs, err := t.db.Query(sel, qargs...)
	if err != nil {
		return nil, 0, err
	}
	defer rs.Close()
	for rs.Next() {
		var m ExchangeMeta
		if err := rs.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			return nil, 0, err
		}
		rows = append(rows, m)
	}
	return rows, total, rs.Err()
}

// StatusCounts returns exchange counts grouped by status-code class (2/3/4/5 =
// 2xx/3xx/4xx/5xx) over the WHOLE store (not a 50-row page), so the dashboard's
// status distribution is accurate. hosts empty ⇒ all exchanges (global); non-empty
// ⇒ restricted to that host set (a task's asset hosts).
// tsMin/tsMax (unix seconds, 0 = no limit) scope the counts to a task's activity window so the
// task stat card matches the paged, window-scoped view.
func (t *Traffic) StatusCounts(hosts []string, tsMin, tsMax int64) (map[int]int, error) {
	var conds []string
	var args []any
	if len(hosts) > 0 {
		ph := make([]string, len(hosts))
		for i, h := range hosts {
			ph[i] = "?"
			args = append(args, strings.ToLower(strings.TrimSpace(h)))
		}
		conds = append(conds, "lower(host) IN ("+strings.Join(ph, ",")+")")
	}
	if tsMin > 0 {
		conds = append(conds, "ts >= ?")
		args = append(args, tsMin)
	}
	if tsMax > 0 {
		conds = append(conds, "ts <= ?")
		args = append(args, tsMax)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	rows, err := t.db.Query(`SELECT status/100 AS bucket, COUNT(*) FROM exchanges`+where+` GROUP BY bucket`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]int{}
	for rows.Next() {
		var b, n int
		if err := rows.Scan(&b, &n); err != nil {
			return nil, err
		}
		out[b] = n
	}
	return out, rows.Err()
}

// Get returns the full request/response of one exchange (reads from the tree).
// Bodies are stored exactly as they crossed the wire (faithful capture); if the
// server used Content-Encoding (gzip/br/deflate/zstd) the stored body is the
// compressed bytes, which render as garbage. We decode for VIEWING here — keeping
// the original headers intact (so the real server behavior shows) but turning the
// body into readable text, like Burp does. Benefits detail view, screenshot mode, report
// enrichment and the traffic_get tool in one place.
func (t *Traffic) Get(id string) (req, resp string, err error) {
	var rel string
	if err = t.db.QueryRow(`SELECT path FROM exchanges WHERE id=?`, id).Scan(&rel); err != nil {
		return "", "", err
	}
	rb, _ := os.ReadFile(filepath.Join(t.dir, rel, "request.http"))
	pb, _ := os.ReadFile(filepath.Join(t.dir, rel, "response.http"))
	return decodeForView(string(rb)), decodeForView(string(pb)), nil
}

// decodeForView splits a stored "<head>\n\n<body>" exchange, and if the head
// declares a Content-Encoding, decompresses the body for human display. On any
// failure (no blank-line boundary, unsupported/truncated encoding, or a @blob
// pointer instead of inline bytes) it returns the text unchanged — never losing
// data. Decoding reuses go-mitmproxy's codec (gzip/br/deflate/zstd) so we don't
// re-implement or pull extra deps.
func decodeForView(raw string) string {
	head, body, ok := splitExchange(raw)
	if !ok {
		return raw
	}
	return head + "\n\n" + decodeBody(head, body)
}

// splitExchange splits a stored "<head>\n\n<body>" exchange. ok=false when there
// is no blank-line boundary, the body is empty, or it is a large-body "@blob …"
// pointer rather than inline bytes (nothing to decode or index in those cases).
func splitExchange(raw string) (head, body string, ok bool) {
	i := strings.Index(raw, "\n\n")
	if i < 0 {
		return "", "", false
	}
	head, body = raw[:i], raw[i+2:]
	if body == "" || strings.HasPrefix(body, "@blob ") {
		return head, body, false
	}
	return head, body, true
}

// decodeBody decompresses body per head's Content-Encoding (gzip/br/deflate/zstd),
// reusing go-mitmproxy's codec so we add no deps. Returns body unchanged on no /
// unknown encoding or decode failure — never losing data.
func decodeBody(head, body string) string {
	enc := ""
	for _, line := range strings.Split(head, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Content-Encoding") {
			enc = strings.TrimSpace(v)
			break
		}
	}
	if enc == "" || strings.EqualFold(enc, "identity") {
		return body
	}
	h := http.Header{}
	h.Set("Content-Encoding", enc)
	r := &mproxy.Response{Header: h, Body: []byte(body)}
	if dec, err := r.DecodedBody(); err == nil && dec != nil {
		return string(dec)
	}
	return body
}

// decodedBodyText returns just the decoded body portion of a stored exchange file,
// capped and sanitized to valid UTF-8 — the text fed into the full-text body index.
// Empty when there is no inline body (blob/none).
func decodedBodyText(raw string, max int) string {
	head, body, ok := splitExchange(raw)
	if !ok {
		return ""
	}
	return capStr(decodeBody(head, body), max)
}

// capStr truncates s to at most max bytes, keeping the result valid UTF-8 so the
// trigram tokenizer never chokes on a split multibyte rune.
func capStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "")
}

// ResolveStepExchange maps a reproduction step back to the real recorded exchange it
// cites. A confirmed vuln step corresponds to a real request the agent sent (through
// the MITM proxy) that got a real response — so a matching exchange should exist. The
// step's "request" may be a verbatim HTTP packet OR the command the agent ran (curl /
// shell); parseStepRequest handles both. Strategy: start from a broad method+path
// pool, then PROGRESSIVELY narrow by each available discriminator (request body/query,
// then distinctive tokens from the response) — applying a narrowing ONLY while it
// keeps ≥1 candidate, so an over-specific or paraphrased field never drops the match
// to zero. Finally prefer the SUCCESSFUL exchange (the step's stated status, else a
// 2xx — vuln steps usually return 200), newest. Abstains only when nothing but the
// bare endpoint matched (still genuinely ambiguous) or the endpoint isn't recorded.
func (t *Traffic) ResolveStepExchange(reqText, respText string) (string, bool) {
	method, path, query, bodyToken := parseStepRequest(reqText)
	if method == "" || path == "" {
		return "", false
	}
	where := `method=? AND url LIKE ? ESCAPE '\'`
	args := []any{strings.ToUpper(method), likeContains(path)}
	narrowed := false
	// tryNarrow appends a condition only if it still leaves at least one candidate.
	tryNarrow := func(cond string, arg any) {
		w, a := where+" AND "+cond, append(append([]any{}, args...), arg)
		if len(t.queryIDs(w, a)) >= 1 {
			where, args, narrowed = w, a, true
		}
	}
	if t.ftsOK && bodyToken != "" {
		tryNarrow("id IN (SELECT id FROM bodies WHERE bodies MATCH ?)", fts5Quote(bodyToken))
	}
	if query != "" {
		// Escape LIKE metacharacters — URL-encoded payloads are full of % (%27,%20…).
		tryNarrow(`url LIKE ? ESCAPE '\'`, likeContains(query))
	}
	if t.ftsOK {
		for _, disc := range respDiscriminators(respText) {
			if len(t.queryIDs(where, args)) <= 1 {
				break
			}
			tryNarrow("id IN (SELECT id FROM bodies WHERE bodies MATCH ?)", fts5Quote(disc))
		}
	}
	return t.pickBest(where, args, expectedStatus(respText), narrowed)
}

// pickBest resolves the final candidate set CONFIDENTLY: a single candidate, or —
// when content discriminators narrowed to several that differ only by outcome (e.g.
// a 200 exec and a later 404 of the same request) — the one with a UNIQUE matching
// status (the step's stated status, else the sole 2xx). It abstains when nothing but
// the bare endpoint matched, or the status doesn't single one out — never guessing
// among equals (a wrong evidence link is worse than none).
func (t *Traffic) pickBest(where string, args []any, wantStatus int, narrowed bool) (string, bool) {
	rows, err := t.db.Query(`SELECT id, status FROM exchanges WHERE `+where+` ORDER BY ts DESC LIMIT 50`, args...)
	if err != nil {
		return "", false
	}
	defer rows.Close()
	type cand struct {
		id     string
		status int
	}
	var cands []cand
	for rows.Next() {
		var c cand
		if rows.Scan(&c.id, &c.status) == nil {
			cands = append(cands, c)
		}
	}
	switch {
	case len(cands) == 0:
		return "", false
	case len(cands) == 1:
		return cands[0].id, true
	case !narrowed:
		return "", false // only the endpoint matched, still many → too ambiguous
	}
	// ≥2 content-matched candidates: resolve only on a UNIQUE status match.
	uniq := func(pred func(int) bool) (string, bool) {
		var hit string
		n := 0
		for _, c := range cands {
			if pred(c.status) {
				hit, n = c.id, n+1
			}
		}
		return hit, n == 1
	}
	if wantStatus > 0 {
		if id, ok := uniq(func(s int) bool { return s == wantStatus }); ok {
			return id, true
		}
	}
	if id, ok := uniq(func(s int) bool { return s >= 200 && s < 300 }); ok {
		return id, true
	}
	return "", false // still ambiguous → abstain
}

// expectedStatus extracts the HTTP status a step's response states (e.g. "HTTP/1.1
// 200 OK" / "HTTP 200"), or 0 when none is given.
func expectedStatus(respText string) int {
	if m := reStatusLine.FindStringSubmatch(respText); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

var reStatusLine = regexp.MustCompile(`(?i)HTTP[/0-9.]*\s+([1-5]\d\d)\b`)

// likeContains builds a `%…%` LIKE pattern with the inner value's LIKE metacharacters
// (\ % _) escaped — use with `ESCAPE '\'` so URL-encoded payloads match literally.
func likeContains(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s) + "%"
}

// respDiscriminators returns candidate strings from a step's response, in priority
// order, to disambiguate same-request exchanges: distinctive long tokens first (they
// survive "…" paraphrasing), then the verbatim leading slice.
func respDiscriminators(resp string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range reLongToken.FindAllString(resp, -1) {
		if len(out) >= 5 {
			break
		}
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	if p := bodyPhrase(resp); p != "" {
		out = append(out, p)
	}
	return out
}

var reLongToken = regexp.MustCompile(`[A-Za-z0-9]{8,}`)

// queryIDs returns up to 10 exchange ids matching where (newest first).
func (t *Traffic) queryIDs(where string, args []any) []string {
	rows, err := t.db.Query(`SELECT id FROM exchanges WHERE `+where+` ORDER BY ts DESC LIMIT 10`, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	return ids
}

// StepRef is one reproduction step's verbatim request/response text, to be resolved
// to the real recorded exchange that cites it.
type StepRef struct {
	Request  string
	Response string
}

// ResolveSteps maps an ORDERED list of reproduction steps to real recorded exchanges,
// constrained to the task's traffic time window [sinceUnix, untilUnix] (Unix seconds).
// Steps resolve in order — each step's exchange must come at-or-after the previous
// step's (agents list steps chronologically), which disambiguates repeated identical
// requests: of many identical requests to one endpoint, step 1 is the earliest, step 2 the
// next after it, and so on. Per step: narrow method+path to the window, then refine by
// body/query/response discriminators (each applied only while ≥1 candidate remains —
// an over-specific or paraphrased field never drops the match to zero), then pick the
// EARLIEST candidate at-or-after the previous step's timestamp. Returns one exchange
// id per step ("" when unresolved).
func (t *Traffic) ResolveSteps(sinceUnix, untilUnix int64, steps []StepRef) []string {
	out := make([]string, len(steps))
	cursor := int64(0) // previous step's exchange ts (chronological lower bound)
	for i, st := range steps {
		method, path, query, bodyToken := parseStepRequest(st.Request)
		if method == "" || path == "" {
			continue
		}
		if id, ts, ok := t.resolveStepInWindow(sinceUnix, untilUnix, cursor, method, path, query, bodyToken, st.Response); ok {
			out[i] = id
			cursor = ts
		}
	}
	return out
}

// resolveStepInWindow finds the earliest exchange matching one step, at-or-after
// cursor, inside the task's time window. Returns (id, ts, ok).
func (t *Traffic) resolveStepInWindow(sinceUnix, untilUnix, cursor int64, method, path, query, bodyToken, respText string) (string, int64, bool) {
	where := `method=? AND url LIKE ? ESCAPE '\' AND ts BETWEEN ? AND ? AND ts >= ?`
	args := []any{strings.ToUpper(method), likeContains(path), sinceUnix, untilUnix, cursor}
	// tryNarrow applies a discriminator only if it still leaves ≥1 candidate, so a
	// paraphrased/over-specific field can't zero out a match that should succeed.
	tryNarrow := func(cond string, arg any) {
		w, a := where+" AND "+cond, append(append([]any{}, args...), arg)
		if len(t.queryIDs(w, a)) >= 1 {
			where, args = w, a
		}
	}
	if t.ftsOK && bodyToken != "" {
		tryNarrow("id IN (SELECT id FROM bodies WHERE bodies MATCH ?)", fts5Quote(bodyToken))
	}
	if query != "" {
		tryNarrow(`url LIKE ? ESCAPE '\'`, likeContains(query))
	}
	if t.ftsOK {
		for _, disc := range respDiscriminators(respText) {
			if len(t.queryIDs(where, args)) <= 1 {
				break
			}
			tryNarrow("id IN (SELECT id FROM bodies WHERE bodies MATCH ?)", fts5Quote(disc))
		}
	}
	var id string
	var ts int64
	if err := t.db.QueryRow(`SELECT id, ts FROM exchanges WHERE `+where+` ORDER BY ts ASC LIMIT 1`, args...).Scan(&id, &ts); err != nil {
		return "", 0, false
	}
	return id, ts, true
}

// Reproduction-step request parsing: a step's "request" is either a verbatim HTTP
// packet or the command the agent ran (curl/shell). Both forms are resolved to the
// real recorded exchange via these patterns.
var (
	reHTTPReqLine = regexp.MustCompile(`^([A-Z]+)\s+(\S+)\s+HTTP/\S+\s*$`)
	reURLInText   = regexp.MustCompile("https?://[^\\s\"'`;)<>]+")
	reCurlMethod  = regexp.MustCompile(`(?:-X|--request)\s+([A-Za-z]+)`)
	reBodyFlag    = regexp.MustCompile(`(?:^|\s)(?:-F|--form|-d|--data|--data-raw|--data-binary)(?:\s|=)`)
	reUploadName  = regexp.MustCompile(`filename=["']?([^"'\s;,]+)`)
	reCurlData    = regexp.MustCompile(`(?:-d|--data(?:-raw|-binary)?)[ =]\s*["']?([^"'\n]+)`)
)

// parseStepRequest extracts method, url PATH (query stripped), the url QUERY, and a
// body discriminator token from a step's request text — whether it's a raw HTTP
// request packet ("METHOD /path?q PROTO\n…\n\n<body>") or a curl/shell command the
// agent executed. query (for GET-style requests) and the body token (upload filename
// / POST data / leading body slice) disambiguate same-endpoint requests; both may be
// empty when nothing distinctive is present.
func parseStepRequest(text string) (method, path, query, bodyToken string) {
	// 1) Raw HTTP request packet.
	if m := reHTTPReqLine.FindStringSubmatch(firstNonEmptyLine(text)); m != nil {
		method = strings.ToUpper(m[1])
		path, query = splitQuery(m[2])
		if i := strings.Index(text, "\n\n"); i >= 0 {
			body := text[i+2:]
			// Prefer the upload filename (strongest discriminator, and avoids a whole-body
			// FTS miss when the agent paraphrased the multipart boundary as a placeholder).
			if m := reUploadName.FindStringSubmatch(body); m != nil {
				bodyToken = m[1]
			} else {
				bodyToken = bodyPhrase(body)
			}
		}
		return
	}
	// 2) curl / shell command citing a target URL.
	u := reURLInText.FindString(text)
	if u == "" {
		return "", "", "", ""
	}
	if parsed, err := url.Parse(u); err == nil && parsed.Path != "" {
		path, query = parsed.Path, parsed.RawQuery
	} else {
		path, query = splitQuery(u)
	}
	if m := reCurlMethod.FindStringSubmatch(text); m != nil {
		method = strings.ToUpper(m[1])
	} else if reBodyFlag.MatchString(text) {
		method = "POST"
	} else {
		method = "GET"
	}
	// Body discriminator only for body-bearing methods (GET/HEAD have none indexed).
	if method != "GET" && method != "HEAD" {
		if m := reUploadName.FindStringSubmatch(text); m != nil {
			bodyToken = m[1]
		} else if m := reCurlData.FindStringSubmatch(text); m != nil {
			bodyToken = bodyPhrase(m[1])
		}
	}
	return
}

func firstNonEmptyLine(s string) string {
	for _, ln := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(ln); t != "" {
			return t
		}
	}
	return ""
}

func splitQuery(target string) (path, query string) {
	if i := strings.IndexByte(target, '?'); i >= 0 {
		return target[:i], target[i+1:]
	}
	return target, ""
}

// bodyPhrase returns a verbatim leading slice of the body to use as the trigram
// disambiguator (empty when too short for trigram). Capped so the FTS phrase stays
// cheap while still covering the discriminating value (usually early in the body).
func bodyPhrase(body string) string {
	b := strings.TrimSpace(body)
	r := []rune(b)
	if len(r) < 3 {
		return ""
	}
	if len(r) > 400 {
		r = r[:400]
	}
	return string(r)
}

// Count returns total recorded exchanges.
func (t *Traffic) Count() (int, error) {
	var n int
	err := t.db.QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&n)
	return n, err
}

// query returns one page of exchange metadata filtered by host, URL substring,
// and/or decoded body text. Default page size is intentionally small (3) to keep
// tool results lightweight and capped at 10; page is 0-based (page*limit offset).
func (t *Traffic) query(host, contains, bodyContains string, page, limit int) ([]ExchangeMeta, error) {
	if limit <= 0 {
		limit = 3
	}
	if limit > 10 {
		limit = 10
	}
	if page < 0 {
		page = 0
	}
	q := `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges WHERE 1=1`
	args := []any{}
	if host != "" {
		q += ` AND host=?`
		args = append(args, host)
	}
	if contains != "" {
		q += ` AND (url LIKE ? OR url_template LIKE ?)`
		args = append(args, "%"+contains+"%", "%"+contains+"%")
	}
	if keyword := strings.TrimSpace(bodyContains); keyword != "" {
		if !t.ftsOK {
			return nil, errors.New("body_contains is unavailable because the decoded-body full-text index is disabled")
		}
		if utf8.RuneCountInString(keyword) < 3 {
			return nil, errors.New("body_contains must contain at least 3 characters")
		}
		cond, arg, _ := t.bodyCond(keyword)
		q += ` AND ` + cond
		args = append(args, arg)
	}
	q += ` ORDER BY ts DESC LIMIT ? OFFSET ?`
	args = append(args, limit, page*limit)
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ExchangeMeta
	for rows.Next() {
		var m ExchangeMeta
		if err := rows.Scan(&m.ID, &m.TS, &m.Host, &m.Method, &m.URLTemplate, &m.URL, &m.Status, &m.ContentType, &m.RespLen, &m.Path); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Tools exposes traffic lookup to work agents so they query already-captured
// traffic instead of re-curling the same resource (token + dedup win).
func (t *Traffic) Tools() []actool.CoreTool {
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	ro := func(json.RawMessage) bool { return true }

	search := actool.Build(actool.Spec{
		Name:        "traffic_search",
		Description: "Query target traffic captured by the recording proxy (host is required; optional URL substring and decoded-body filters). body_contains searches request/response bodies with substring full-text matching and requires at least 3 characters. Returns only an ultra-light index (id/method/url/status/resp_len) — no response content. Default 3 results, max 10 per page; use page to paginate (page=0 first); use traffic_get(id) for an entry's request/response and traffic_blob(hash) for spilled bodies. Reach for this first when revisiting accessed resources or hunting endpoints — avoids re-curling the same URL.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"host":          map[string]any{"type": "string", "description": "filter by host (required, e.g. '192.168.1.100:8082')"},
				"contains":      map[string]any{"type": "string", "description": "URL substring filter (optional, e.g. 'api' / 'login')"},
				"body_contains": map[string]any{"type": "string", "description": "decoded request/response body substring (optional, at least 3 characters)"},
				"limit":         map[string]any{"type": "integer", "description": "results per page, default 3, max 10"},
				"page":          map[string]any{"type": "integer", "description": "page number starting at 0, default 0 (ts-descending pagination)"},
			},
			"required": []any{"host"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Host, Contains string
				BodyContains   string `json:"body_contains"`
				Limit          int
				Page           int
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Host) == "" {
				return actool.Errorf("host is required: specify the host to query (e.g. '192.168.1.100:8082') to avoid a full-table scan."), nil
			}
			rows, err := t.query(a.Host, a.Contains, a.BodyContains, a.Page, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(rows) == 0 {
				return actool.Text("No matching traffic."), nil
			}
			// slim to the minimal index: keep only locating fields + status/length, no response content.
			type liteRow struct {
				ID      string `json:"id"`
				Method  string `json:"method"`
				URL     string `json:"url"`
				Status  int    `json:"status"`
				RespLen int    `json:"resp_len"`
			}
			lite := make([]liteRow, 0, len(rows))
			for _, r := range rows {
				lite = append(lite, liteRow{ID: r.ID, Method: r.Method, URL: r.URL, Status: r.Status, RespLen: r.RespLen})
			}
			b, _ := json.Marshal(lite)
			return actool.Text(string(b)), nil
		},
	})

	get := actool.Build(actool.Spec{
		Name:        "traffic_get",
		Description: "Fetch one captured exchange's request/response verbatim by id (truncated when too large). Pair with traffic_search to avoid repeated curls. Large bodies include an @blob sha256 reference for traffic_blob.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"id": map[string]any{"type": "string", "description": "id returned by traffic_search"}},
			"required":   []any{"id"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct{ ID string }
			_ = json.Unmarshal(in, &a)
			req, resp, err := t.Get(a.ID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("=== REQUEST ===\n" + clip(req, 2500) + "\n\n=== RESPONSE ===\n" + clip(resp, 4000)), nil
		},
	})

	blob := actool.Build(actool.Spec{
		Name:        "traffic_blob",
		Description: "Read a spilled request/response body in bounded byte pages. Pass the 64-character hash from an @blob sha256 reference in traffic_get. Each call returns at most 8192 bytes plus total size, next_offset and has_more cursors; continue at next_offset until has_more is false. UTF-8 text is returned directly; binary or invalid UTF-8 pages are hex-encoded.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"hash":   map[string]any{"type": "string", "description": "64-character SHA-256 from the @blob reference"},
				"offset": map[string]any{"type": "integer", "description": "zero-based byte offset, default 0; must be non-negative"},
				"length": map[string]any{"type": "integer", "description": "bytes to read, default and maximum 8192"},
			},
			"required": []any{"hash"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Hash   string `json:"hash"`
				Offset int64  `json:"offset"`
				Length int64  `json:"length"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid traffic_blob input: %v", err)), nil
			}
			data, total, err := t.BlobRange(a.Hash, a.Offset, a.Length)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			nextOffset := a.Offset + int64(len(data))
			page := struct {
				Hash       string `json:"hash"`
				Offset     int64  `json:"offset"`
				Length     int    `json:"length"`
				Total      int64  `json:"total"`
				NextOffset int64  `json:"next_offset"`
				HasMore    bool   `json:"has_more"`
				Encoding   string `json:"encoding"`
				Data       string `json:"data"`
			}{
				Hash:       strings.ToLower(strings.TrimSpace(a.Hash)),
				Offset:     a.Offset,
				Length:     len(data),
				Total:      total,
				NextOffset: nextOffset,
				HasMore:    nextOffset < total,
				Encoding:   "utf-8",
			}
			if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
				page.Encoding = "hex"
				page.Data = hex.EncodeToString(data)
			} else {
				page.Data = string(data)
			}
			encoded, err := json.Marshal(page)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("encode blob page: %v", err)), nil
			}
			return actool.Text(string(encoded)), nil
		},
	})
	return []actool.CoreTool{search, get, blob}
}

// SeedToolMetas returns the traffic tools built on a ZERO receiver, for seeding the
// tools catalog (metadata only — Name/Description/InputSchema). The handlers close
// over the nil receiver but are never invoked on this instance, so it is safe.
func SeedToolMetas() []actool.CoreTool { return (&Traffic{}).Tools() }

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + fmt.Sprintf("\n... [truncated, %d bytes total; full content in the traffic file tree] ...", len(s))
}
