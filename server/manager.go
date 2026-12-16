package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"antifox/agent"
	"antifox/config"
	pgdb "antifox/db"
	actool "antifox/engine/tool"
	"antifox/enrich"
	"antifox/guard"
	"antifox/intercept"
	"antifox/llmrec"
	"antifox/resetdata"
	"antifox/security/audit"
	"antifox/security/policy"
	"antifox/traffic"
)

// Task is one engagement: a description + goal + its own exploration store,
// sharing the process-wide asset store. ID is the PG task id as a string; ExpID
// is the exploration the task owns.
type Task struct {
	ID           string `json:"id"`
	ExpID        int64  `json:"exploration_id"`
	Name         string `json:"name"` // short task name/goal; empty = falls back to #id·description
	Description  string `json:"description"`
	Goal         string `json:"goal"`
	CreatedAt    int64  `json:"created_at"`
	CompletedAt  int64  `json:"completed_at,omitempty"` // unix seconds when it went terminal; 0 = not finished
	Paused       bool   `json:"paused"`
	ParentRef    string `json:"parent_ref,omitempty"`     // parent task id (orchestration spawn record)
	LLMProfileID *int64 `json:"llm_profile_id,omitempty"` // LLM profile for this task's planner/worker; nil = global active profile
	Status       string `json:"status"`                   // persisted lifecycle status (done/failed/timeout are terminal; empty/other is derived from runtime state)
	// task-level timeout (see the task-timeout design doc). DeadlineAt/FirstRunAt are unix seconds, 0 = unset/never ran.
	TimeoutSeconds  int                    `json:"timeout_seconds"`
	FirstRunAt      int64                  `json:"first_run_at,omitempty"`
	DeadlineAt      int64                  `json:"deadline_at,omitempty"`
	Egress          string                 `json:"egress,omitempty"` // egress proxy: '' = follow global | 'direct' = direct | 'proxy' = global proxy
	Store           *pgdb.ExplorationStore `json:"-"`
	Guard           *guard.Guard           `json:"-"`
	notify          chan struct{}
	heartbeatConfig chan struct{}
	guardOnce       sync.Once
	pauseMu         sync.RWMutex
	// planHeartbeatSeconds=0 disables timer-driven planner LLM calls. Access is
	// synchronized because API reconfiguration races the planner loop and JSON DTOs.
	heartbeatMu          sync.RWMutex
	planHeartbeatSeconds int
	// coverageRequired mirrors tasks.coverage_required for DTOs; the DB is the
	// source of truth for completion gating.
	CoverageRequired bool
	// Truthful lifecycle / proof-contract fields mirrored from the persisted task
	// row. The DB is the source of truth; these keep raw task JSON and DTOs
	// consistent without a reload.
	StartedAt         *time.Time `json:"started_at,omitempty"`
	HeartbeatAt       *time.Time `json:"heartbeat_at,omitempty"`
	RunToken          string     `json:"-"`
	LifecycleReason   string     `json:"lifecycle_reason,omitempty"`
	TaskMode          string     `json:"task_mode,omitempty"`
	MaxPlannerRounds  int        `json:"max_planner_rounds"`
	PlannerRoundsUsed int        `json:"planner_rounds_used"`
	CompletionID      string     `json:"completion_id,omitempty"`
	CompletionResult  string     `json:"completion_result,omitempty"`

	// pendingTriggers accumulates concrete graph deltas until the next planning
	// round consumes them. Debouncing coalesces bursts without losing event detail.
	trigMu          sync.Mutex
	pendingTriggers []agent.TriggerEvent
}

func (t *Task) setPaused(paused bool) {
	t.pauseMu.Lock()
	t.Paused = paused
	t.pauseMu.Unlock()
}

func (t *Task) isPaused() bool {
	t.pauseMu.RLock()
	defer t.pauseMu.RUnlock()
	return t.Paused
}

func (t *Task) heartbeatSeconds() int {
	t.heartbeatMu.RLock()
	defer t.heartbeatMu.RUnlock()
	return t.planHeartbeatSeconds
}

func (t *Task) setHeartbeatSeconds(seconds int) {
	if seconds < 0 {
		seconds = 0
	}
	if seconds > 0 && seconds < pgdb.MinPlanHeartbeatSeconds {
		seconds = pgdb.MinPlanHeartbeatSeconds
	}
	t.heartbeatMu.Lock()
	t.planHeartbeatSeconds = seconds
	t.heartbeatMu.Unlock()
}

// MarshalJSON keeps the heartbeat field consistent with live reconfiguration
// while retaining the existing task DTO shape.
func (t *Task) MarshalJSON() ([]byte, error) {
	type taskAlias Task
	return json.Marshal(&struct {
		*taskAlias
		Paused               bool `json:"paused"`
		PlanHeartbeatSeconds int  `json:"plan_heartbeat_seconds"`
	}{
		taskAlias:            (*taskAlias)(t),
		Paused:               t.isPaused(),
		PlanHeartbeatSeconds: t.heartbeatSeconds(),
	})
}

// Manager owns the PostgreSQL data source (asset graph + every task's exploration
// graph + config) and the in-memory set of task handles.
type Manager struct {
	dir         string
	pg          *pgdb.DB
	assets      *pgdb.AssetStore
	traffic     *traffic.Traffic       // process-wide recording proxy (may be nil)
	enrich      *enrich.Engine         // engine-side asset auto-completion (DNS/HTTP)
	interceptor *intercept.Interceptor // user-configured tool-call interception rules
	risk        *guard.RiskEvaluator
	audit       *audit.Recorder
	taint       *policy.Taint

	mu        sync.RWMutex
	tasks     map[string]*Task
	active    string
	trafficOn bool // traffic-capture switch (default off; settings.traffic_capture)
	// web-search switch and backend (default off; settings.web_search_*). brave-free needs braveKey; tavily needs tavilyKey.
	// webSearchProxy is an independent egress proxy (http/https/socks5), unrelated to the traffic-recording MITM proxy.
	webSearchOn      bool
	webSearchBackend string
	braveKey         string
	tavilyKey        string
	webSearchProxy   string
}

// Settings keys the UI toggles at runtime.
const (
	settingTrafficCapture   = "traffic_capture"
	settingWebSearchOn      = "web_search_enabled"
	settingWebSearchBackend = "web_search_backend"
	settingBraveKey         = "brave_search_api_key"
	settingTavilyKey        = "tavily_search_api_key"
	settingWebSearchProxy   = "web_search_proxy"
	settingWorkers          = "workers"
	settingLLMPoolEnabled   = "llm_pool_enabled" // LLM failover (rotation) master switch, default off
	settingGlobalProxy      = "global_proxy"     // global egress proxy (http/https/socks5): agent target traffic exits through it as MITM upstream; empty = direct
	// defaultWebSearchBackend is used when web search is on but no backend was picked.
	defaultWebSearchBackend = "ddgs"
	// defaultWorkers is the concurrent work-agent count when the setting is unset.
	defaultWorkers = 3
)

// Workers returns the configured concurrent work-agent count (default 3). Read
// per-task at engine.Run, so a change applies to tasks started afterwards.
func (m *Manager) Workers() int {
	v, ok, err := m.pg.GetSetting(settingWorkers)
	if err != nil || !ok {
		return defaultWorkers
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return defaultWorkers
	}
	return n
}

// SetWorkers persists the concurrent work-agent count. Values <=0 are rejected.
func (m *Manager) SetWorkers(n int) error {
	if n <= 0 {
		return fmt.Errorf("workers must be >0")
	}
	return m.pg.SetSetting(settingWorkers, strconv.Itoa(n))
}

// Enrich returns the asset auto-completion engine (may be nil if init failed).
func (m *Manager) Enrich() *enrich.Engine { return m.enrich }

// NewManager connects to PostgreSQL and, if proxyAddr is non-empty, starts the
// traffic-recording proxy. PostgreSQL is required (it is the single data source).
func NewManager(dir, proxyAddr string) (*Manager, error) {
	// Resolve the data dir to an ABSOLUTE path up front. Every data path derives
	// from it — notably the MITM CA cert, whose path is injected into worker shells
	// (SSL_CERT_FILE/CURL_CA_BUNDLE) and read by WebFetch. A relative path (the
	// default is "./data" under `go run`) only resolves when the current working
	// directory happens to match, so curl/WebFetch in a different CWD fail to load
	// the CA → TLS to the proxy breaks (curl 000 / EOF). Absolute makes it CWD-proof.
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	dsn, source, err := pgdb.DSN()
	if err != nil {
		return nil, err
	}
	log.Printf("[pg] database config source: %s", source)
	pg, err := pgdb.Open(dsn)
	if err != nil {
		return nil, err
	}
	// Before the traffic store opens and tasks load: the reset deletes their files and rows.
	skillDir, err := filepath.Abs(config.SkillDir(filepath.Join(dir, "skills")))
	if err != nil {
		return nil, err
	}
	keyringPath := notificationKeyringPath(dir)
	resetdata.ApplyPending(pg, dir, skillDir, keyringPath)
	m := &Manager{dir: dir, pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}, interceptor: intercept.New(pg), taint: policy.NewTaint(0, 0)}
	keys, err := openNotificationKeyring(keyringPath, pg.HasSealedNotificationChannels)
	if err != nil {
		pg.Close()
		return nil, err
	}
	pg.SetNotificationKeyring(keys)
	if err := pg.ResealNotificationChannels(context.Background()); err != nil {
		log.Printf("[notify] credential reseal deferred: %v", err)
	}
	m.audit = audit.NewRecorder(pg, 1024)
	llmrec.SetDefaultAuditor(m.audit)
	m.risk = guard.NewRiskEvaluator(pg).WithTaint(m.taint).WithAudit(m.audit)
	// Load trusted reverse-proxy networks (default: loopback only). A proxy not on
	// loopback must be declared via the auth.trusted_proxies setting, else its
	// forwarded X-Forwarded-For is not honored — prevents private-network clients
	// from spoofing sources to bypass login lockouts.
	if v, _, _ := pg.GetSetting("auth.trusted_proxies"); strings.TrimSpace(v) != "" {
		SetTrustedProxies(v)
	}
	if proxyAddr != "" {
		tr, err := traffic.Open(filepath.Join(dir, "traffic"), proxyAddr)
		if err != nil {
			log.Printf("[traffic] disabled: %v", err)
		} else {
			m.traffic = tr
			m.applyGlobalProxy() // restore the persisted global egress proxy (as MITM upstream)
			tr.OnEgressBlock(m.recordEgressBlock)
			if err := m.applyRuntimePolicy(); err != nil {
				log.Printf("[security] runtime policy loaded in fail-closed egress mode: %v", err)
			}
			go func() {
				log.Printf("[traffic] recording proxy on %s (set HTTP_PROXY=%s + trust _ca CA)", proxyAddr, tr.ProxyAddr())
				if err := tr.Start(); err != nil {
					log.Printf("[traffic] proxy stopped: %v", err)
				}
			}()
		}
	}
	// Asset auto-completion engine (§5): HTTP probes routed through the recording
	// proxy (via m.ProxyAddr, which honors the traffic-capture toggle).
	m.trafficOn = pg.GetBool(settingTrafficCapture, false)
	// Load persisted web-search config (default: off, ddgs).
	m.webSearchOn = pg.GetBool(settingWebSearchOn, false)
	if v, ok, _ := pg.GetSetting(settingWebSearchBackend); ok && v != "" {
		m.webSearchBackend = v
	} else {
		m.webSearchBackend = defaultWebSearchBackend
	}
	if v, ok, _ := pg.GetSetting(settingBraveKey); ok {
		m.braveKey = v
	}
	if v, ok, _ := pg.GetSetting(settingTavilyKey); ok {
		m.tavilyKey = v
	}
	if v, ok, _ := pg.GetSetting(settingWebSearchProxy); ok {
		m.webSearchProxy = v
	}
	m.enrich = enrich.New(m.assets, m.ProxyAddr, 4)
	// Reconcile the seeded browser MCP with the persisted capture state, so a
	// restart with capture already on keeps Playwright routed through the proxy.
	m.syncBrowserMCPProxy()
	// Make the seeded filesystem MCP portable: migrate the broken /tmp/antifox-fs
	// default to a persistent <dataDir>/fs-sandbox and ensure the dir exists.
	m.ensureFilesystemMCPSandbox()
	return m, nil
}

// TrafficEnabled reports whether traffic capture is on (default off). When off,
// no proxy/traffic tools/prompt are injected into agents (nothing is recorded).
func (m *Manager) TrafficEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.trafficOn
}

// LLMPoolEnabled reports whether LLM failover (rotation) is on (default off). Read from
// PG each call — it changes rarely and is never on a hot path.
func (m *Manager) LLMPoolEnabled() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolEnabled, false)
}

// SetLLMPoolEnabled persists the failover toggle. Callers rebuild the agents
// (applyLLM) afterwards so the active provider is (un)wrapped with the pool.
func (m *Manager) SetLLMPoolEnabled(on bool) error {
	return m.pg.SetBool(settingLLMPoolEnabled, on)
}

// SetTrafficEnabled persists and applies the traffic-capture toggle. Callers must
// rebuild the agents (applyLLM) afterwards so the new proxy/tools/prompt take hold.
func (m *Manager) SetTrafficEnabled(on bool) error {
	if err := m.pg.SetBool(settingTrafficCapture, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.trafficOn = on
	m.mu.Unlock()
	// Inject (on) or strip (off) the recording proxy + CA on the browser MCP so
	// Playwright routes through the MITM. Must run after the flag flip above, since
	// ProxyAddr/ProxyCACert honor it. putSettings rebuilds agents next (applyLLM),
	// which re-spawns the MCP with the new args/env.
	m.syncBrowserMCPProxy()
	return nil
}

// WebSearch returns the current web-search config: whether it is enabled, the
// backend ("ddgs" | "brave-free" | "tavily"), the Brave API key, the Tavily API
// key (each empty unless set), and the dedicated egress proxy (empty = direct).
func (m *Manager) WebSearch() (on bool, backend, braveKey, tavilyKey, proxy string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	backend = m.webSearchBackend
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	return m.webSearchOn, backend, m.braveKey, m.tavilyKey, m.webSearchProxy
}

// WebSearchOpts returns the config as the agent-package struct the server pushes
// into each agent. Disabled when off, or when a keyed backend is selected without
// its key (so a half-configured backend never silently drops the tool at session build).
func (m *Manager) WebSearchOpts() agent.WebSearchOpts {
	on, backend, braveKey, tavilyKey, proxy := m.WebSearch()
	if on && backend == "brave-free" && strings.TrimSpace(braveKey) == "" {
		on = false
	}
	if on && backend == "tavily" && strings.TrimSpace(tavilyKey) == "" {
		on = false
	}
	return agent.WebSearchOpts{Enabled: on, Backend: backend, BraveKey: braveKey, TavilyKey: tavilyKey, Proxy: proxy}
}

// SetWebSearch persists and applies the web-search settings. braveKey, tavilyKey, and
// proxy are each left untouched when nil (so toggling the switch doesn't wipe a saved
// key/proxy; pass a pointer to "" to clear). Callers must rebuild agents (applyLLM)
// afterwards so the settings take effect.
func (m *Manager) SetWebSearch(on bool, backend string, braveKey, tavilyKey, proxy *string) error {
	backend = strings.TrimSpace(backend)
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	if err := m.pg.SetBool(settingWebSearchOn, on); err != nil {
		return err
	}
	if err := m.pg.SetSetting(settingWebSearchBackend, backend); err != nil {
		return err
	}
	m.mu.Lock()
	m.webSearchOn = on
	m.webSearchBackend = backend
	m.mu.Unlock()
	if braveKey != nil {
		if err := m.pg.SetSetting(settingBraveKey, *braveKey); err != nil {
			return err
		}
		m.mu.Lock()
		m.braveKey = *braveKey
		m.mu.Unlock()
	}
	if tavilyKey != nil {
		if err := m.pg.SetSetting(settingTavilyKey, *tavilyKey); err != nil {
			return err
		}
		m.mu.Lock()
		m.tavilyKey = *tavilyKey
		m.mu.Unlock()
	}
	if proxy != nil {
		p := strings.TrimSpace(*proxy)
		if err := m.pg.SetSetting(settingWebSearchProxy, p); err != nil {
			return err
		}
		m.mu.Lock()
		m.webSearchProxy = p
		m.mu.Unlock()
	}
	return nil
}

// browserMCPName is the seeded Playwright MCP whose proxy args + CA env are kept
// in sync with the traffic-capture toggle.
const browserMCPName = "browser"

// syncBrowserMCPProxy reconciles the seeded browser MCP's proxy args + CA env with
// the current traffic-capture state: capture on → route Playwright through the
// recording proxy (--proxy-server) and trust its MITM CA (NODE_EXTRA_CA_CERTS);
// capture off → strip both. Idempotent, and a no-op if the user deleted/renamed the
// MCP. Must be called WITHOUT m.mu held (ProxyAddr/ProxyCACert take the lock).
func (m *Manager) syncBrowserMCPProxy() {
	servers, err := m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] browser proxy sync: failed to read MCP list: %v", err)
		return
	}
	var srv *pgdb.MCPServer
	for _, s := range servers {
		if s.Name == browserMCPName {
			srv = s
			break
		}
	}
	if srv == nil {
		return // user removed/renamed it — leave it alone
	}

	proxy := m.ProxyAddr()  // "" when capture off
	cert := m.ProxyCACert() // "" when capture off

	args := stripProxyArgs(decodeStrSlice(srv.Args))
	env := decodeStrMap(srv.Env)
	delete(env, "NODE_EXTRA_CA_CERTS")
	if proxy != "" {
		args = append(args, "--proxy-server", proxy)
		if cert != "" {
			env["NODE_EXTRA_CA_CERTS"] = cert
		}
	}
	srv.Args = encodeJSON(args)
	srv.Env = encodeJSON(env)
	if _, err := m.pg.SaveMCP(srv); err != nil {
		log.Printf("[mcp] browser proxy sync failed: %v", err)
		return
	}
	if proxy != "" {
		log.Printf("[mcp] browser MCP attached capture proxy %s (CA %s)", proxy, cert)
	} else {
		log.Printf("[mcp] browser MCP capture-proxy config removed")
	}
}

const filesystemMCPName = "filesystem"

// ensureFilesystemMCPSandbox makes the seeded filesystem MCP portable across
// deploys. The seed default path (/tmp/antifox-fs) is ephemeral and usually absent,
// so @modelcontextprotocol/server-filesystem exits at once with "connection
// closed". This migrates that exact broken default to a persistent
// <dataDir>/fs-sandbox, and MkdirAll's whatever path is configured so it always
// exists (fresh deploy / post-reboot). Idempotent; a no-op if the user removed the
// MCP. Self-heals existing DBs on every startup. Call WITHOUT m.mu held.
func (m *Manager) ensureFilesystemMCPSandbox() {
	servers, err := m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] filesystem sandbox sync: failed to read MCP list: %v", err)
		return
	}
	var srv *pgdb.MCPServer
	for _, s := range servers {
		if s.Name == filesystemMCPName {
			srv = s
			break
		}
	}
	if srv == nil {
		return // user removed/renamed it — leave it alone
	}
	args := decodeStrSlice(srv.Args)
	if len(args) == 0 {
		return
	}
	dir := args[len(args)-1] // server-filesystem takes the sandbox root as its last arg
	want := filepath.Join(m.dir, "fs-sandbox")
	// Migrate the broken seed default (/tmp/antifox-fs) AND any stale foreign
	// fs-sandbox path baked into a restored DB from another host (e.g. a dev
	// machine's /tmp/<data>/fs-sandbox landing on this VPS via pg_restore) to
	// THIS host's <dataDir>/fs-sandbox. A genuinely custom path (base != fs-sandbox)
	// is left untouched.
	if dir != want && (dir == "/tmp/antifox-fs" || filepath.Base(dir) == "fs-sandbox") {
		dir = want
		args[len(args)-1] = dir
		srv.Args = encodeJSON(args)
		if _, err := m.pg.SaveMCP(srv); err != nil {
			log.Printf("[mcp] filesystem sandbox path migration failed: %v", err)
		} else {
			log.Printf("[mcp] filesystem sandbox path → %s", dir)
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Printf("[mcp] filesystem sandbox dir creation failed %s: %v", dir, err)
	}
}

// stripProxyArgs removes any --proxy-server/--proxy-bypass flags (both "--flag val"
// and "--flag=val" forms) so they can be re-added cleanly from current state,
// without mutating the input slice.
func stripProxyArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--proxy-server" || a == "--proxy-bypass" {
			i++ // skip the following value too
			continue
		}
		if strings.HasPrefix(a, "--proxy-server=") || strings.HasPrefix(a, "--proxy-bypass=") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func decodeStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func decodeStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func encodeJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// HostTools are runtime host-provided tools added to EVERY agent's base list (via
// ToolAugment); the tools table then filters them per-agent binding. Currently the
// traffic tools, gated by the global capture switch: empty when capture is off, so
// no agent gets traffic_search/traffic_get regardless of binding.
func (m *Manager) HostTools() []actool.CoreTool {
	if m.traffic == nil || !m.TrafficEnabled() {
		return nil
	}
	return m.traffic.Tools()
}

func (m *Manager) Assets() *pgdb.AssetStore  { return m.assets }
func (m *Manager) PG() *pgdb.DB              { return m.pg }
func (m *Manager) Traffic() *traffic.Traffic { return m.traffic }

func (m *Manager) newGuard(ic *intercept.Interceptor) *guard.Guard {
	return guard.NewWithInterceptor(ic).WithRisk(m.risk).WithTaint(m.taint).WithAudit(m.audit).
		WithEgressPolicyFunc(func() (bool, string, error) {
			pol, err := m.pg.LoadRuntimePolicy()
			return pol.EgressMode == traffic.EgressEnforce, pol.EgressAllow, err
		})
}

func (m *Manager) applyRuntimePolicy() error {
	pol, err := m.pg.LoadRuntimePolicy()
	if err != nil {
		if m.traffic != nil {
			_ = m.traffic.SetEgressPolicy(traffic.EgressEnforce, "")
		}
		return err
	}
	if m.traffic != nil {
		return m.traffic.SetEgressPolicy(pol.EgressMode, pol.EgressAllow)
	}
	return nil
}

func (m *Manager) recordEgressBlock(host, method, rawURL string) {
	digest := sha256.Sum256([]byte(rawURL))
	signals, _ := json.Marshal([]map[string]any{{"id": "egress_scope", "title": "destination outside authorized egress allowlist",
		"level": "high", "weight": 1, "evidence": host}})
	if _, err := m.pg.RecordPolicyDecision(pgdb.PolicyDecision{ToolName: "egress", RiskLevel: "high", Confidence: 1,
		Decision: policy.ActionBlock, Reason: fmt.Sprintf("%s %s refused before connection: outside authorized egress allowlist", method, host),
		Signals: signals, InputDigest: hex.EncodeToString(digest[:]), PolicyVersion: policy.DefaultPolicyVersion}); err != nil {
		log.Printf("[security] failed to audit egress refusal for %s: %v", host, err)
	}
	if m.audit != nil {
		attrs := map[string]any{
			"source": "egress_proxy", "tool": "egress", "host": host, "method": method,
			"decision": policy.ActionBlock, "reason": "outside authorized egress allowlist",
			"url_digest": hex.EncodeToString(digest[:]), "risk_level": "high",
		}
		m.audit.Emit(context.Background(), &audit.Event{Type: audit.TypeToolBlocked, Severity: audit.SeverityHigh, Attributes: attrs})
		m.audit.Emit(context.Background(), &audit.Event{Type: audit.TypePolicyVerdict, Severity: audit.SeverityHigh, Attributes: attrs})
	}
}

// ProxyAddr returns the recording proxy address agents route through — empty when
// traffic capture is off, so no proxy is injected (agent runs direct, no recording).
func (m *Manager) ProxyAddr() string {
	if m.traffic == nil {
		return ""
	}
	if !m.TrafficEnabled() {
		pol, err := m.pg.LoadRuntimePolicy()
		if err != nil {
			// A policy-store failure must not silently turn an enforced
			// deployment into direct, unrecorded egress. Keep routing through
			// the proxy; its deny-all policy was installed by
			// applyRuntimePolicy and will fail closed.
			return m.traffic.ProxyAddr()
		}
		if pol.EgressMode != traffic.EgressEnforce {
			return ""
		}
	}
	// Enforcement forces proxy routing even when recording is disabled.
	return m.traffic.ProxyAddr()
}

// GlobalProxy returns the configured global egress proxy URL ("" = direct).
func (m *Manager) GlobalProxy() string {
	v, _, _ := m.pg.GetSetting(settingGlobalProxy)
	return strings.TrimSpace(v)
}

// SetGlobalProxy validates + persists the global egress proxy and hot-applies it as the
// MITM upstream, so all captured target traffic forwards through it (hides source IP).
// Empty = direct. Takes effect immediately (atomic swap); no restart needed.
func (m *Manager) SetGlobalProxy(raw string) error {
	raw = strings.TrimSpace(raw)
	if m.traffic != nil {
		if err := m.traffic.SetUpstream(raw); err != nil { // validates scheme/URL before persisting
			return err
		}
	}
	return m.pg.SetSetting(settingGlobalProxy, raw)
}

// applyGlobalProxy restores the persisted global egress proxy as the MITM upstream on
// startup. No-op when unset or when traffic capture is unavailable.
func (m *Manager) applyGlobalProxy() {
	if m.traffic == nil {
		return
	}
	raw := m.GlobalProxy()
	if raw == "" {
		return
	}
	if err := m.traffic.SetUpstream(raw); err != nil {
		log.Printf("[traffic] invalid global egress proxy, ignoring: %v", err)
		return
	}
	log.Printf("[traffic] global egress proxy enabled: target traffic exits via %s", raw)
}

// ProxyCACert returns the recording proxy's CA cert path (empty when no proxy or
// traffic capture is off), which WebFetch trusts to verify HTTPS through the MITM.
func (m *Manager) ProxyCACert() string {
	if m.ProxyAddr() == "" {
		return ""
	}
	return m.traffic.CACertPath()
}

func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.traffic != nil {
		m.traffic.Close()
	}
	if m.audit != nil {
		m.audit.Close()
	}
	return m.pg.Close()
}

// isTerminalStatus reports whether a task status is terminal (done/failed/timeout).
// Package-local shim over db.IsTerminal so all server files share one definition.
func isTerminalStatus(status string) bool { return pgdb.IsTerminal(status) }

// unixOrZero returns t's unix seconds, or 0 when the time is nil.
func unixOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.Unix()
}

func (m *Manager) taskFromPG(pt *pgdb.Task, store *pgdb.ExplorationStore) *Task {
	t := &Task{
		ID: strconv.FormatInt(pt.ID, 10), ExpID: pt.ExplorationID,
		Name:        pt.Name,
		Description: pt.Description, Goal: pt.Goal, CreatedAt: pt.CreatedAt.Unix(), Paused: pt.Paused,
		CompletedAt: unixOrZero(pt.CompletedAt), Status: pt.Status, ParentRef: pt.ParentRef,
		LLMProfileID:   pt.LLMProfileID,
		TimeoutSeconds: pt.TimeoutSeconds, FirstRunAt: unixOrZero(pt.FirstRunAt), DeadlineAt: unixOrZero(pt.DeadlineAt),
		Egress: pt.Egress,
		Store:  store, Guard: m.newGuard(m.interceptor), notify: make(chan struct{}, 1), heartbeatConfig: make(chan struct{}, 1),
		CoverageRequired:  pt.CoverageRequired,
		StartedAt:         pt.StartedAt,
		HeartbeatAt:       pt.HeartbeatAt,
		RunToken:          pt.RunToken,
		LifecycleReason:   pt.LifecycleReason,
		TaskMode:          pt.TaskMode,
		MaxPlannerRounds:  pt.MaxPlannerRounds,
		PlannerRoundsUsed: pt.PlannerRoundsUsed,
		CompletionID:      pt.CompletionID,
		CompletionResult:  pt.CompletionResult,
	}
	if t.TaskMode == "" {
		t.TaskMode = pgdb.TaskModePentest
	}
	t.setHeartbeatSeconds(pt.PlanHeartbeatSeconds)
	return t
}

// SyncTaskHandleFromPG refreshes a live task handle's persisted lifecycle and
// proof-contract fields from the tasks row. It returns the handle unchanged if
// the row cannot be loaded.
func (m *Manager) SyncTaskHandleFromPG(id string) *Task {
	if m == nil || m.pg == nil {
		return nil
	}
	t, ok := m.Task(id)
	if !ok || t == nil {
		return nil
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return t
	}
	pt, err := m.pg.GetTask(n)
	if err != nil || pt == nil {
		return t
	}
	m.mu.Lock()
	if cur := m.tasks[id]; cur != nil {
		cur.Status = pt.Status
		cur.CompletedAt = unixOrZero(pt.CompletedAt)
		cur.setPaused(pt.Paused)
		cur.StartedAt = pt.StartedAt
		cur.HeartbeatAt = pt.HeartbeatAt
		cur.RunToken = pt.RunToken
		cur.LifecycleReason = pt.LifecycleReason
		cur.TaskMode = pt.TaskMode
		if cur.TaskMode == "" {
			cur.TaskMode = pgdb.TaskModePentest
		}
		cur.MaxPlannerRounds = pt.MaxPlannerRounds
		cur.PlannerRoundsUsed = pt.PlannerRoundsUsed
		cur.CompletionID = pt.CompletionID
		cur.CompletionResult = pt.CompletionResult
	}
	m.mu.Unlock()
	return t
}

// CreateTask creates a task + its exploration and makes it active.
// timeoutSeconds is the task-level wall-clock budget (0 = unlimited).
func (m *Manager) CreateTask(name, description, goal, egress string, llmProfileID *int64, timeoutSeconds int) (*Task, error) {
	pt, err := m.pg.CreateTask(name, description, goal, egress, llmProfileID, timeoutSeconds)
	if err != nil {
		return nil, err
	}
	t := m.taskFromPG(pt, m.pg.Exploration(pt.ExplorationID))
	m.mu.Lock()
	m.tasks[t.ID] = t
	m.active = t.ID
	m.mu.Unlock()
	m.applyTaskEgress(t.ID) // the new task becomes active → set the MITM upstream from its egress choice
	return t, nil
}

// SetPlanHeartbeatSeconds updates the persisted heartbeat and live task handle,
// then nudges the planner loop to rearm its timer without an extra LLM round.
func (m *Manager) SetPlanHeartbeatSeconds(id string, seconds int) error {
	numericID, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return fmt.Errorf("parse task id %q: %w", id, err)
	}
	if err := m.pg.SetPlanHeartbeatSeconds(numericID, seconds); err != nil {
		return fmt.Errorf("set planner heartbeat for task %s: %w", id, err)
	}
	m.mu.Lock()
	task := m.tasks[id]
	if task != nil {
		task.setHeartbeatSeconds(seconds)
	}
	m.mu.Unlock()
	if task != nil && task.heartbeatConfig != nil {
		select {
		case task.heartbeatConfig <- struct{}{}:
		default:
		}
	}
	return nil
}

// applyTaskEgress sets the MITM upstream per a task's egress choice, resolved against the
// global proxy: 'direct' = force direct; ” (follow) / 'proxy' = the global proxy if set.
// Called when a task is created or activated so its target traffic routes per the choice.
// No-op without traffic capture. The MITM has a single shared upstream, so the active
// task's choice wins — intended for sequential task runs, not concurrent tasks on
// different egress.
func (m *Manager) applyTaskEgress(id string) {
	if m.traffic == nil {
		return
	}
	target := m.GlobalProxy() // default: follow global
	if n, err := strconv.ParseInt(id, 10, 64); err == nil {
		if tk, _ := m.pg.GetTask(n); tk != nil && strings.TrimSpace(tk.Egress) == "direct" {
			target = "" // this task opts out → direct
		}
	}
	_ = m.traffic.SetUpstream(target)
}

// LoadExisting rebuilds in-memory task handles from the PG task registry.
func (m *Manager) LoadExisting() []*Task {
	pts, err := m.pg.ListTasks()
	if err != nil {
		log.Printf("[manager] reload: %v", err)
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var loaded []*Task
	for _, pt := range pts {
		id := strconv.FormatInt(pt.ID, 10)
		if _, ok := m.tasks[id]; ok {
			continue
		}
		t := m.taskFromPG(pt, m.pg.Exploration(pt.ExplorationID))
		m.tasks[id] = t
		loaded = append(loaded, t)
	}
	if m.active == "" {
		var newest *Task
		for _, t := range m.tasks {
			if newest == nil || t.CreatedAt > newest.CreatedAt {
				newest = t
			}
		}
		if newest != nil {
			m.active = newest.ID
		}
	}
	if len(loaded) > 0 {
		log.Printf("[manager] reloaded %d task(s) from PG", len(loaded))
	}
	return loaded
}

// SetTaskPaused persists a task's paused state.
func (m *Manager) SetTaskPaused(id string, paused bool) error {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	return m.pg.SetPaused(n, paused)
}

// TaskStatus returns a task's current in-memory status (empty if unknown).
func (m *Manager) TaskStatus(id string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if t := m.tasks[id]; t != nil {
		return t.Status
	}
	return ""
}

// StampTaskFirstRun stamps first_run_at + deadline_at on the first real run (idempotent
// in DB) and mirrors deadline_at on the live handle. Returns the deadline unix (0 = unlimited).
func (m *Manager) StampTaskFirstRun(id string) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	m.mu.RLock()
	timeout := 0
	if t := m.tasks[id]; t != nil {
		timeout = t.TimeoutSeconds
	}
	m.mu.RUnlock()
	dl, err := m.pg.StampFirstRun(n, timeout)
	if err != nil {
		return 0, err
	}
	var dlUnix int64
	if dl != nil {
		dlUnix = dl.Unix()
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		if t.FirstRunAt == 0 {
			t.FirstRunAt = time.Now().Unix()
		}
		t.DeadlineAt = dlUnix
	}
	m.mu.Unlock()
	return dlUnix, nil
}

// SetTaskStatusGuarded sets a TERMINAL status only if the task isn't already terminal
// (resolves the completed↔timeout race — first terminal writer wins). Reflects the
// won status on the live handle. won=false means another terminal already stuck.
func (m *Manager) SetTaskStatusGuarded(id, status string) (won bool, err error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	won, err = m.pg.SetTerminalStatusGuarded(n, status)
	if err != nil || !won {
		return won, err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.Status = status
		if t.CompletedAt == 0 {
			t.CompletedAt = time.Now().Unix()
		}
	}
	m.mu.Unlock()
	m.emitTaskStopped(id, status)
	return true, nil
}

// SetTaskStatus persists a task's lifecycle status (e.g. "done") and reflects it
// on the in-memory handle so the derived DTO status shows it without a reload.
func (m *Manager) SetTaskStatus(id, status string) error {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.SetStatus(n, status); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.Status = status
		// mirror the DB's completed_at stamp on the live handle so the DTO shows the
		// finish time without a reload (terminal → stamp once; else clear).
		if pgdb.IsTerminal(status) {
			if t.CompletedAt == 0 {
				t.CompletedAt = time.Now().Unix()
			}
		} else {
			t.CompletedAt = 0
		}
	}
	m.mu.Unlock()
	if pgdb.IsTerminal(status) {
		m.emitTaskStopped(id, status)
	}
	return nil
}

// TaskByExploration returns the live task handle owning an exploration id.
func (m *Manager) TaskByExploration(expID int64) *Task {
	if m == nil || expID <= 0 {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, t := range m.tasks {
		if t != nil && t.ExpID == expID {
			return t
		}
	}
	return nil
}

// BeginTaskRun installs a fresh run token and marks the task running. The
// in-memory Task handle is updated to match the persisted lifecycle row.
func (m *Manager) BeginTaskRun(id, token string) (bool, error) {
	if m == nil || m.pg == nil || token == "" {
		return false, nil
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	ok, err := m.pg.BeginTaskExecution(n, token)
	if err != nil || !ok {
		return ok, err
	}
	now := time.Now()
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.Status = "running"
		t.CompletedAt = 0
		t.RunToken = token
		t.LifecycleReason = ""
		if t.StartedAt == nil {
			started := now
			t.StartedAt = &started
		}
		hb := now
		t.HeartbeatAt = &hb
	}
	m.mu.Unlock()
	return true, nil
}

// HeartbeatTaskRun refreshes the task heartbeat only for the current token.
func (m *Manager) HeartbeatTaskRun(id, token string) (bool, error) {
	if m == nil || m.pg == nil || token == "" {
		return false, nil
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	return m.pg.HeartbeatTask(n, token)
}

// TransitionTaskRun applies a token-fenced lifecycle transition and mirrors the
// resulting status on the live Task handle. An empty token is a valid fence for
// legacy rows whose persisted run_token is empty; the DB CAS still requires an
// exact match, so it can never overwrite a newer run.
func (m *Manager) TransitionTaskRun(id string, from []string, to, reason, token string) (bool, error) {
	if m == nil || m.pg == nil {
		return false, nil
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	ok, err := m.pg.TransitionTaskStatus(n, from, to, reason, token)
	if err != nil || !ok {
		return ok, err
	}
	now := time.Now()
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.Status = to
		t.LifecycleReason = reason
		if to == "running" {
			if t.StartedAt == nil {
				started := now
				t.StartedAt = &started
			}
			hb := now
			t.HeartbeatAt = &hb
		}
		if pgdb.IsTerminal(to) {
			if t.CompletedAt == 0 {
				t.CompletedAt = now.Unix()
			}
		} else {
			t.CompletedAt = 0
		}
	}
	m.mu.Unlock()
	if pgdb.IsTerminal(to) {
		m.emitTaskStopped(id, to)
	}
	return true, nil
}

// SetTaskProofContract validates and persists a task's execution mode and
// planner-round budget, then mirrors it on the live handle.
func (m *Manager) SetTaskProofContract(id, mode string, maxRounds int) (bool, error) {
	if m == nil || m.pg == nil {
		return false, nil
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	ok, err := m.pg.SetTaskProofContract(n, mode, maxRounds)
	if err != nil || !ok {
		return ok, err
	}
	limit := maxRounds
	if mode != pgdb.TaskModeProof {
		limit = 0
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.TaskMode = mode
		t.MaxPlannerRounds = limit
	}
	m.mu.Unlock()
	return true, nil
}

// MarkTaskInterrupted transitions a running task owned by token to interrupted.
func (m *Manager) MarkTaskInterrupted(id, token, reason string) (bool, error) {
	if m == nil || m.pg == nil || token == "" {
		return false, nil
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	ok, err := m.pg.MarkTaskInterrupted(n, token, reason)
	if err != nil || !ok {
		return ok, err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.Status = "interrupted"
		t.LifecycleReason = reason
		t.CompletedAt = 0
	}
	m.mu.Unlock()
	return true, nil
}

// ReactivateTask brings a stopped/finished task back to a runnable state ("continue run")
// on both PG and the in-memory handle. Caller then kicks the engine (Rerun).
func (m *Manager) ReactivateTask(id string) error {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.ReactivateTask(n); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.Status = "running"
		t.CompletedAt = 0
		t.FirstRunAt = 0
		t.DeadlineAt = 0
		t.setPaused(false)
	}
	m.mu.Unlock()
	return nil
}

// UpdateTask edits a task's user-editable fields on PG + the in-memory handle.
func (m *Manager) UpdateTask(id, name, description, goal, egress string, timeoutSeconds int, llmProfileID *int64) error {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.UpdateTask(n, name, description, goal, egress, timeoutSeconds, llmProfileID); err != nil {
		return err
	}
	m.mu.Lock()
	active := m.active == id
	if t := m.tasks[id]; t != nil {
		t.Name, t.Description, t.Goal = name, description, goal
		t.TimeoutSeconds = timeoutSeconds
		t.LLMProfileID = llmProfileID
		t.Egress = egress
	}
	m.mu.Unlock()
	if active {
		m.applyTaskEgress(id) // the current task's egress choice was edited → apply immediately
	}
	return nil
}

// DeleteTask removes a task (and its exploration subgraph) from PG + memory.
func (m *Manager) DeleteTask(id string) error {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.DeleteTask(n); err != nil {
		return err
	}
	m.mu.Lock()
	delete(m.tasks, id)
	if m.active == id {
		m.active = ""
		for _, t := range m.tasks {
			m.active = t.ID
			break
		}
	}
	m.mu.Unlock()
	return nil
}

func (m *Manager) Task(id string) (*Task, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tasks[id]
	return t, ok
}

// ActiveTask returns the currently active task (or nil).
func (m *Manager) ActiveTask() *Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.active == "" {
		return nil
	}
	return m.tasks[m.active]
}

// SetActive switches the active task. Returns false if the id is unknown.
func (m *Manager) SetActive(id string) bool {
	m.mu.Lock()
	_, ok := m.tasks[id]
	if ok {
		m.active = id
	}
	m.mu.Unlock()
	if !ok {
		return false
	}
	m.applyTaskEgress(id) // current task switched → set the MITM upstream from its egress choice
	return true
}

func (m *Manager) ResolveTask(id string) *Task {
	if id == "" || id == "active" {
		return m.ActiveTask()
	}
	t, _ := m.Task(id)
	return t
}

func (m *Manager) List() []*Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out
}

// Notify signals that the asset/exploration graph changed (debounced consumer
// wakes the planner). Non-blocking.
func (t *Task) Notify() {
	select {
	case t.notify <- struct{}{}:
	default:
	}
}

// NotifyDone records the completed intent and wakes the planner. Rendering the
// trigger later adds the intent's state, output conclusion, and yielded fact ids.
func (t *Task) NotifyDone(intentID int64) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: agent.TriggerDone, IntentID: intentID})
		t.trigMu.Unlock()
	}
	t.Notify()
}

// NotifyFinding wakes the planner as soon as a finding is durably recorded,
// without waiting for the producing worker to finish.
func (t *Task) NotifyFinding(intentID int64, summary string) {
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: agent.TriggerFinding, IntentID: intentID, Detail: summary})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyHint records strategic human input as a concrete planning delta.
func (t *Task) NotifyHint(texts []string) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: agent.TriggerHint, Hints: append([]string(nil), texts...)})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoal records newly added goals as a concrete planning delta.
func (t *Task) NotifyGoal(texts []string) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: agent.TriggerGoal, Goals: append([]string(nil), texts...)})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyCancelled records a cancelled intent and its reason.
func (t *Task) NotifyCancelled(intentID int64, summary, reason string) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: agent.TriggerCancelled, IntentID: intentID, Summary: summary, Detail: reason})
		t.trigMu.Unlock()
	}
	t.Notify()
}

// drainTriggers returns and clears all deltas accumulated since the last round.
func (t *Task) drainTriggers() []agent.TriggerEvent {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	events := t.pendingTriggers
	t.pendingTriggers = nil
	return events
}

// restoreTriggers puts drained deltas back at the front of the queue when a
// planning round fails before consuming them. The next round then sees the
// same graph deltas instead of silently losing them.
func (t *Task) restoreTriggers(events []agent.TriggerEvent) {
	if len(events) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(append([]agent.TriggerEvent(nil), events...), t.pendingTriggers...)
	t.trigMu.Unlock()
}
