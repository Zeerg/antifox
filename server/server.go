package server

import (
	"context"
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
	"time"

	"antifox/agent"
	"antifox/db"
	"antifox/engine/harness"
	"antifox/engine/llm"
	"antifox/engine/memory"
	actool "antifox/engine/tool"
	"antifox/engine/transcript"
	"antifox/llmpool"
	"antifox/llmrec"
	"antifox/report"
	"antifox/traffic"
)

// Server exposes the AntiFox backend over a JSON HTTP API for the shadcn/ui
// frontend.
type Server struct {
	m      *Manager
	engine *Engine
	ctx    context.Context

	skillDir string // root directory for skill subdirectories
	dataDir  string // data root; report .docx files are written under dataDir/reports
	jwtKey   []byte // HS256 signing key loaded from / generated into dataDir/jwt.key

	completionChange func(taskID int64) // optional completion review/verify wake hook (nil = engine re-evaluation)

	loginLimiter *loginLimiter // login-failure rate-limit/lockout (per IP + account)

	// reportJobs tracks async .docx report generation per task (in-memory; reports
	// are regenerable so a restart simply drops job state). Guarded by reportMu.
	reportMu   sync.Mutex
	reportJobs map[string]*reportJob

	// enrichJobs tracks async per-finding AI enrichment ("AI analysis"), keyed by
	// exploration node id. Enrichment can be a multi-minute LLM generation for stored
	// findings; running it as a background job (on s.ctx, not the request ctx) means a
	// page switch / disconnect can't abort it, re-clicks dedup to the same job, and the
	// UI can poll status + resume the spinner on return. Result persists to PG. Guarded
	// by enrichMu; in-memory (a restart drops job state, PG keeps finished results).
	enrichMu   sync.Mutex
	enrichJobs map[int64]*enrichJob

	// evidenceExchanges defaults to the manager's traffic store; tests may supply
	// an isolated capture source without starting a recording proxy.
	evidenceExchanges exchangeGetter

	// policyChangeMu serializes candidate evaluation with runtime/intercept writes,
	// so concurrent admin requests cannot gate one policy and save another.
	policyChangeMu sync.Mutex
	cfgMu          sync.Mutex
	mainAgent      *agent.MainAgent // nil when no LLM provider is configured
	chatAgent      *agent.ChatAgent // conversational runner for the chat page; nil w/o LLM
	llmCfg         agent.Config     // current LLM config (key not exposed)
	llmOn          bool

	// chatBusy guards the per-task main-agent run: the chat handler launches the
	// agent on the server's background ctx (not the request ctx) and returns
	// immediately, so a page reload / proxy timeout can't abort a live run. This
	// map serializes turns per task — one main-agent run at a time per task, so
	// concurrent messages don't corrupt the shared exp<id>-main transcript.
	chatMu   sync.Mutex
	chatBusy map[string]bool
	// chatCancel holds the cancel func for each in-flight conversation run (keyed by
	// convBusyKey), so a manual stop can abort JUST that session's agent run. Set/
	// cleared alongside chatBusy under chatMu. Aborting a run does NOT touch the P3
	// trigger queue — the drain goroutine simply proceeds to the next queued fire.
	chatCancel map[string]context.CancelFunc
	// chatLock serializes main-agent turns PER TASK. A new steering message preempts
	// (cancels) the in-flight turn, then waits on this lock for it to release before
	// taking over — so human steering is never rejected, just interleaved cleanly.
	chatLock map[string]*sync.Mutex

	// triggerQ serializes P3 trigger fires PER AGENT: multiple fires for the same
	// custom agent queue up (FIFO) and run one at a time — the next conversation
	// only starts after the previous one finishes. triggerRun marks that a drain
	// goroutine is already active for that agent key so we don't spawn two. Distinct
	// agents still run concurrently. Queue is in-memory (matches chatBusy); a restart
	// drops pending fires — the scheduler re-fires on its next tick from watermarks.
	queueMu    sync.Mutex
	triggerQ   map[string][]triggeredRun
	triggerRun map[string]bool

	// profAgents caches the dedicated planner/worker built for a specific (non-active)
	// LLM profile, keyed by profile id, so tasks pinned to that profile share one
	// provider (and its rate limiter). Built lazily on first use; invalidated when any
	// profile is saved/activated/deleted so edits take effect. The active-profile path
	// stays on the global engine planner/worker (applyLLM).
	profMu         sync.Mutex
	profAgents     map[int64]*profBundle
	profChatAgents map[int64]*agent.ChatAgent // per-profile ChatAgent cache (chat page)
	// provCache holds a bare llm.Provider per profile id, so every agent/failover-member
	// pointing at the same profile shares one provider + rate limiter. Guarded by its OWN
	// mutex (NOT profMu): agentsForProfile holds profMu and calls providerForProfile via
	// poolForBinding, so a shared lock would self-deadlock. Invalidated alongside profAgents.
	provMu    sync.Mutex
	provCache map[int64]llm.Provider

	// llmHealth is the process-wide LLM circuit-breaker registry backing the failover
	// pool. Outlives any single Pool instance so rebuilding the pool never forgets which
	// backends are broken; mirrors cooling-off windows to PG so they survive a restart.
	llmHealth *llmpool.Registry
}

// profBundle is a planner/worker pair built from one LLM profile.
type profBundle struct {
	pl *agent.Planner
	wk *agent.Worker
}

// triggeredRun is one queued P3 trigger fire awaiting its turn for an agent.
// taskID + mergeable let the drainer coalesce several event triggers (finding/goal)
// from the SAME task into one conversation before it starts (interval fires don't merge).
type triggeredRun struct {
	agentKey  string
	title     string
	message   string
	taskID    int64 // source task for finding/goal triggers; 0 for interval/none
	mergeable bool  // true for finding/goal event triggers (merge by taskID)
}

func New(ctx context.Context, m *Manager, skillDir string, dataDir string) *Server {
	key, err := loadOrCreateJWTKey(dataDir)
	if err != nil {
		log.Fatalf("[auth] JWT key: %v", err)
	}
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, skillDir: skillDir, dataDir: dataDir, jwtKey: key, chatBusy: map[string]bool{},
		chatCancel: map[string]context.CancelFunc{}, chatLock: map[string]*sync.Mutex{}, triggerQ: map[string][]triggeredRun{}, triggerRun: map[string]bool{},
		profAgents: map[int64]*profBundle{}, profChatAgents: map[int64]*agent.ChatAgent{}, reportJobs: map[string]*reportJob{},
		enrichJobs: map[int64]*enrichJob{}, provCache: map[int64]llm.Provider{}}
	s.loginLimiter = newLoginLimiter()
	s.llmHealth = newLLMHealthRegistry(m.pg) // process-wide LLM circuit breaker (restores cooling windows)
	s.wireInterceptReviewer()
	s.applyRetryPolicy() // apply optional breaker overrides; zero values preserve historical defaults
	// multi-user RBAC: first boot migrates the old single-user password into the built-in admin + seeds roles/permissions (idempotent).
	s.bootstrapRBAC()
	// built-in skill library: materializes the default skills embedded in the binary into skillDir (writes only when missing).
	// the single binary is self-contained — cloud/on-prem deployments get the full skill set at first boot without dev-machine files.
	materializeEmbeddedSkills(skillDir)
	// report-generation skill: materializes the built-in skeleton/prompts as editable files (only when missing — never overwrites user edits).
	if err := report.SeedSkillFiles(skillDir); err != nil {
		log.Printf("[report] seed skill files: %v", err)
	}
	s.seedDemoReportTemplate() // seeds a demo template at first boot (marker file ensures it happens once)
	// per-task LLM: a task pinned to a specific profile runs on that profile's
	// dedicated planner/worker; unpinned tasks fall back to the global active pair.
	s.engine.SetAgentResolver(func(t *Task) (*agent.Planner, *agent.Worker) {
		if t.LLMProfileID == nil {
			return nil, nil
		}
		return s.agentsForProfile(*t.LLMProfileID)
	})
	// Wire DB-stored prompt templates into the agents (docs §3.3 / §5a). With no
	// override row, agents keep their built-in defaults — behavior is unchanged.
	if m.pg != nil {
		agent.PromptOverride = func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil {
				return "", false
			}
			t, err := m.pg.CurrentPrompt(a.ID)
			if err != nil || t == "" {
				return "", false
			}
			return t, true
		}
		// Wire DB-stored wrap-up (settlement) prompts. Empty column → built-in default.
		agent.WrapupOverride = func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupPrompt == "" {
				return "", false
			}
			return a.WrapupPrompt, true
		}
		// Wire DB-stored wrap-up turn budgets. 0 / missing → built-in per-agent default.
		agent.WrapupMaxTurnsOverride = func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.WrapupMaxTurns, true
		}
		// Wire DB-stored TASK-TIMEOUT wrap-up prompt/turns (worker/planner). Empty/0 → default.
		agent.WrapupTaskTimeoutOverride = func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupPrompt == "" {
				return "", false
			}
			return a.TaskTimeoutWrapupPrompt, true
		}
		agent.WrapupTaskTimeoutTurnsOverride = func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.TaskTimeoutWrapupMaxTurns, true
		}
		wireAgentAugment(m.pg, s.skillDir, s.hostTools) // visible skills/MCP + traffic/orchestration host tools assembled into agent toolsets
		domainReg := buildDomainReg(m.Assets())
		wireTools(m.pg, domainReg)    // built-in tool table: per-agent filtering + description/schema overrides + default injection
		seedPrompts(m.pg)             // seeds built-in agents' default prompt bodies into agent_prompts (only when empty)
		s.seedOrchestrationTools()    // P2 cross-task orchestration tools seeded into the tools table (agent-bindable)
		s.seedPythonInterpreter()     // custom script tool: detects the python interpreter at boot and stores it (only when unset)
		go newScheduler(s).Run(s.ctx) // P3 trigger scheduler (cron/finding/goal events), custom agents only
		if os.Getenv("ANTIFOX_NOTIFY_BACKGROUND_DISABLED") == "" {
			go newNotifier(s).Run(s.ctx)
		}
		// Fill the tool cache for any enabled MCP that has none yet (notably the
		// seeded browser MCP on first run). Async so it never blocks startup.
		go s.discoverEmptyMCPsOnStartup()
		logSink.SetDB(ctx, m.pg) // restore last 100 log rows and enable async persistence
	}
	// precedence: persisted DB config > env.
	if cfg, ok := s.loadLLMConfig(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] saved LLM config init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from DB: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else if cfg, ok := agent.FromEnv(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] env provider init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from env: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else {
		log.Printf("[engine] no LLM provider configured — engine idle until set via /api/llm or env")
	}
	// reload tasks persisted on disk so the task list survives a restart, and
	// restore persisted paused state (so a task paused before restart stays paused).
	for _, t := range m.LoadExisting() {
		if t.isPaused() {
			s.engine.Pause(t.ID)
		}
		// Task-level timeout: start a deadline coordinator for every non-terminal task
		// with a timeout — independent of the planner/worker loop — so inactive tasks
		// still get wrapped up at their deadline after a restart (a past deadline
		// triggers the wrap-up sequence immediately).
		if !isTerminalStatus(t.Status) {
			s.engine.startDeadlineCoordinator(ctx, t)
		}
	}
	// resume the active task's engine; other tasks resume when opened (setActive).
	// (a restored-paused task's loops still start but idle until resumed.)
	if t := m.ActiveTask(); t != nil {
		s.engine.Run(ctx, t)
	}
	// Journal-aware durable recovery: only expired leases are interrupted and
	// requeued, orphaned running intents without a live lease are recovered, live
	// leases owned by another instance are left alone, and paused or terminal
	// tasks are never activated. A single periodic loop handles runs left by
	// crashed workers after boot.
	if m.pg != nil {
		if _, err := s.engine.RecoverExpiredRuns(ctx, time.Now()); err != nil {
			log.Printf("[engine] boot run recovery failed: %v", err)
		}
		s.engine.startRecoveryLoop(ctx)
	}
	return s
}

// Engine exposes the exploration engine (used by main for graceful shutdown).
func (s *Server) Engine() *Engine {
	if s == nil {
		return nil
	}
	return s.engine
}

// Shutdown gracefully stops the engine's active runs and waits for drain.
func (s *Server) Shutdown(ctx context.Context) {
	if s != nil && s.engine != nil {
		s.engine.Shutdown(ctx)
	}
}

// agentMaxTurns returns the configured max_turns for an agent key (0 = unlimited,
// also the fallback when no DB or no row).
func (s *Server) agentMaxTurns(key string) int {
	if s.m.pg == nil {
		return 0
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 0
	}
	return a.MaxTurns
}

// agentRunSeconds returns the configured wall-clock run budget (seconds) for an
// agent key (0 = unlimited; 600 fallback when no DB or no row, matching schema).
func (s *Server) agentRunSeconds(key string) int {
	if s.m.pg == nil {
		return 600
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 600
	}
	return a.RunSecs
}

// loadLLMConfig reads the active LLM profile from PG (llm_profiles).
func (s *Server) loadLLMConfig() (agent.Config, bool) {
	p, err := s.m.pg.ActiveProfile()
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.SessionHeaderKey = p.SessionHeaderKey
	cfg.Recorder = llmrec.New(s.m.pg).WithAudit(s.m.audit)
	cfg.ProfileName = p.Name
	if cfg.APIKey == "" {
		return cfg, false
	}
	return cfg, true
}

// saveLLMConfig persists the LLM config as the active "default" profile in PG.
func (s *Server) saveLLMConfig(cfg agent.Config) {
	format := cfg.Provider()
	if format != "anthropic" {
		format = "openai"
	}
	var id int64
	if profs, _ := s.m.pg.ListProfiles(); profs != nil {
		for _, p := range profs {
			if p.Name == "default" {
				id = p.ID
				break
			}
		}
	}
	newID, err := s.m.pg.SaveProfile(&db.LLMProfile{
		ID: id, Name: "default", Format: format, Model: cfg.Model, BaseURL: cfg.BaseURL, Proxy: cfg.Proxy,
		APIKey: cfg.APIKey, RatePerSecond: cfg.RatePerSecond, RatePerMinute: cfg.RatePerMinute,
		ContextWindowK: cfg.ContextWindowK, ReasoningEffort: cfg.ReasoningEffort, IsDefault: true,
		SessionHeaderKey: cfg.SessionHeaderKey,
	})
	if err == nil {
		_ = s.m.pg.SetActiveProfile(newID)
	}
}

// reapplyActiveProfile hot-reloads the engine from the active DB profile so that
// saving or activating a profile takes effect without a restart. Best-effort:
// logs on failure and leaves the running engine untouched.
func (s *Server) reapplyActiveProfile() {
	cfg, ok := s.loadLLMConfig()
	if !ok {
		return
	}
	if err := s.applyLLM(cfg); err != nil {
		log.Printf("[engine] reapply active profile failed: %v", err)
		return
	}
	log.Printf("[engine] LLM reapplied from active profile: %s / %s", cfg.Provider(), cfg.Model)
}

// webSearchFor gates the global web-search opts (backend/key) by an agent's own
// web_search flag: the backend/key come from the global config, each agent decides on/off.
func (s *Server) webSearchFor(key string) agent.WebSearchOpts {
	o := s.m.WebSearchOpts()
	if a, err := s.m.pg.GetAgentByKey(key); err != nil || a == nil || !a.WebSearch {
		o.Enabled = false
	}
	return o
}

// buildPlannerWorker builds a planner+worker pair on an already-constructed provider
// + cfg, with all engine callbacks / proxy / web-search / memory wiring. Shared by the
// global apply path (applyLLM) and the per-profile path (agentsForProfile), so a task
// pinned to a specific profile behaves identically to the active one — just a different LLM.
// roleProvider resolves the provider + config a role runs on: its bound LLM profile
// (agents.llm_profile_id) if set — enabling planner-strong / worker-weak tiering — else the
// passed global fallback (already pool-wrapped). A bound profile ALSO fails over via
// poolForBinding, so binding a role never removes its failover safety net.
func (s *Server) roleProvider(role string, fbProv llm.Provider, fbCfg agent.Config) (llm.Provider, agent.Config) {
	if s.m == nil || s.m.pg == nil {
		return fbProv, fbCfg
	}
	a, err := s.m.pg.GetAgentByKey(role)
	if err != nil || a == nil || a.LLMProfileID <= 0 {
		return fbProv, fbCfg
	}
	prov, cfg, ok := s.providerForProfile(a.LLMProfileID)
	if !ok {
		return fbProv, fbCfg // bound profile invalid/keyless → fall back rather than break
	}
	return s.poolForBinding(a.LLMProfileID, prov, cfg), cfg
}

func (s *Server) buildPlannerWorker(prov llm.Provider, cfg agent.Config) (*agent.Planner, *agent.Worker) {
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts")) // raw LLM conversation logs
	// per-role LLM tiering: planner/worker each run on their bound profile if set
	// (planner-strong / worker-weak, for cost control), else the passed global
	// active provider. Unbound
	// roles inherit prov/cfg exactly, so the default (no bindings) is byte-for-byte the
	// old single-provider behavior.
	wkProv, wkCfg := s.roleProvider("worker", prov, cfg)
	plProv, plCfg := s.roleProvider("planner", prov, cfg)
	// traffic host tools flow through ToolAugment for every agent and are filtered by
	// the tools-table binding (default = worker), so worker behavior is unchanged.
	wk := agent.NewWorker(wkProv, wkCfg.Model, s.m.dir, tx, wkCfg.CompactionWindow(), s.agentMaxTurns("worker"))
	wk.SetDeliverableSnapshotter(workspaceDeliverableSnapshotter(s.m.dir))
	wk.SetRunTimeout(time.Duration(s.agentRunSeconds("worker")) * time.Second)
	wk.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	wk.SetTrafficResolver(s.resolveFindingTraffic) // record-time: resolve finding steps → traffic exchange ids
	wk.SetFindingNotifier(func(taskID, intentID int64, summary string) {
		if task, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok {
			task.NotifyFinding(intentID, summary)
		}
	})
	wk.SetMemory(memory.NewStore(filepath.Join(s.m.dir, "memory")))
	wk.SetWebSearch(s.webSearchFor("worker"))
	pl := agent.NewPlanner(plProv, plCfg.Model, s.m.dir, tx, plCfg.CompactionWindow(), s.agentMaxTurns("planner"))
	pl.SetCompactor(agent.NewCompactor(plProv, plCfg.Model))
	pl.SetKillWork(s.engine.KillWork)               // planner kill_work → terminate a running work
	pl.SetSteerWork(s.engine.SteerWork)             // planner steer_work → inject mid-run course-correction
	pl.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert()) // WebFetch through the recording proxy
	pl.SetWebSearch(s.webSearchFor("planner"))
	return pl, wk
}

// applyLLM (re)builds the planner/worker/main-agent from cfg and installs them on
// the running engine as the GLOBAL active pair. Safe to call at runtime (UI configures LLM).
func (s *Server) applyLLM(cfg agent.Config) error {
	if cfg.Recorder == nil && s.m != nil && s.m.pg != nil {
		cfg.Recorder = llmrec.New(s.m.pg).WithAudit(s.m.audit)
		if cfg.ProfileName == "" {
			if profile, _ := s.m.pg.ActiveProfile(); profile != nil {
				cfg.ProfileName = profile.Name
			}
		}
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		return err
	}
	// Wrap the globally-active provider in the failover chain (no-op when the pool is
	// off or has <2 usable members), so a 402/quota-exhaustion/bad-network on the active profile
	// fails over to the next configured profile instead of stalling every agent.
	// planner/worker/mainAgent/chatAgent all get the pooled provider below.
	if s.m != nil && s.m.pg != nil {
		if ap, _ := s.m.pg.ActiveProfile(); ap != nil {
			prov = s.poolForActive(ap.ID, prov, cfg)
		}
	}
	pl, wk := s.buildPlannerWorker(prov, cfg)
	s.engine.UseLLM(pl, wk)

	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	win := cfg.CompactionWindow()
	maProv, maCfg := s.roleProvider("mainagent", prov, cfg) // the main agent may bind its own model (per-role assignment)
	s.cfgMu.Lock()
	s.mainAgent = agent.NewMainAgent(maProv, maCfg.Model, s.m.dir, tx, maCfg.CompactionWindow(), s.agentMaxTurns("mainagent"))
	s.mainAgent.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert()) // WebFetch through the recording proxy
	s.mainAgent.SetWebSearch(s.webSearchFor("mainagent"))
	s.mainAgent.SetHintNotifier(func(taskID int64, texts []string) {
		if task, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok {
			task.NotifyHint(texts)
		}
	})
	// chat agent serves MANY custom agents by key → it holds the GLOBAL opts
	// (backend/key) and gates Enabled per-conversation-agent at Chat time. Conversations always use the active profile.
	s.chatAgent = agent.NewChatAgent(prov, cfg.Model, s.m.dir, tx, win) // chat page runner
	s.chatAgent.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	s.chatAgent.SetWebSearch(s.m.WebSearchOpts())
	s.chatAgent.SetGuard(s.chatGuard())
	s.llmCfg = cfg
	s.llmOn = true
	s.cfgMu.Unlock()

	// wake the active task so a task created while idle starts exploring.
	if t := s.m.ActiveTask(); t != nil {
		t.Notify()
	}
	return nil
}

// loadProfileConfig builds an agent.Config from a specific profile id (with its key).
// ok=false when the profile is missing or has no api key.
func (s *Server) loadProfileConfig(id int64) (agent.Config, bool) {
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.SessionHeaderKey = p.SessionHeaderKey
	cfg.Recorder = llmrec.New(s.m.pg).WithAudit(s.m.audit)
	cfg.ProfileName = p.Name
	if cfg.APIKey == "" {
		return cfg, false
	}
	return cfg, true
}

// agentsForProfile returns the dedicated planner/worker for a specific LLM profile,
// built + cached on first use (tasks on the same profile share one provider + limiter).
// nil,nil when the profile is invalid → the caller falls back to the global active pair.
func (s *Server) agentsForProfile(id int64) (*agent.Planner, *agent.Worker) {
	s.profMu.Lock()
	defer s.profMu.Unlock()
	if b := s.profAgents[id]; b != nil {
		return b.pl, b.wk
	}
	cfg, ok := s.loadProfileConfig(id)
	if !ok {
		return nil, nil
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		log.Printf("[engine] build provider for LLM profile %d failed: %v", id, err)
		return nil, nil
	}
	prov = s.poolForBinding(id, prov, cfg) // a pinned task also fails over when the pool is on
	pl, wk := s.buildPlannerWorker(prov, cfg)
	s.profAgents[id] = &profBundle{pl: pl, wk: wk}
	log.Printf("[engine] built dedicated planner/worker for LLM profile %d (%s / %s)", id, cfg.Provider(), cfg.Model)
	return pl, wk
}

// chatAgentForProfile returns a ChatAgent built from a specific LLM profile, cached
// per profile id. Returns nil if the profile is missing or has no API key.
func (s *Server) chatAgentForProfile(id int64) *agent.ChatAgent {
	s.profMu.Lock()
	defer s.profMu.Unlock()
	if ca := s.profChatAgents[id]; ca != nil {
		return ca
	}
	cfg, ok := s.loadProfileConfig(id)
	if !ok {
		return nil
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		log.Printf("[chat] build provider for LLM profile %d failed: %v", id, err)
		return nil
	}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	win := cfg.CompactionWindow()
	ca := agent.NewChatAgent(prov, cfg.Model, s.m.dir, tx, win)
	ca.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	ca.SetWebSearch(s.m.WebSearchOpts())
	ca.SetGuard(s.chatGuard())
	s.profChatAgents[id] = ca
	return ca
}

// invalidateProfileAgents drops the per-profile agent cache so a profile save/activate/
// delete rebuilds pinned tasks' planner/worker on their next round.
func (s *Server) invalidateProfileAgents() {
	s.profMu.Lock()
	s.profAgents = map[int64]*profBundle{}
	s.profChatAgents = map[int64]*agent.ChatAgent{}
	s.profMu.Unlock()
	s.provMu.Lock()
	s.provCache = map[int64]llm.Provider{} // bare providers too — a re-keyed/edited profile must rebuild
	s.provMu.Unlock()
}

// providerForProfile returns a bare llm.Provider for a profile id, built + cached on
// first use (so every agent + failover-member on the same profile shares one provider
// and rate limiter). Returns the resolved config too. ok=false when the profile is
// missing / keyless / can't build. Guarded by provMu (see the field comment) so it is
// safe to call while holding profMu (agentsForProfile → poolForBinding does exactly that).
func (s *Server) providerForProfile(id int64) (llm.Provider, agent.Config, bool) {
	cfg, ok := s.loadProfileConfig(id)
	if !ok {
		return nil, agent.Config{}, false
	}
	s.provMu.Lock()
	defer s.provMu.Unlock()
	if p := s.provCache[id]; p != nil {
		return p, cfg, true
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		log.Printf("[llmpool] build provider for profile %d failed: %v", id, err)
		return nil, agent.Config{}, false
	}
	s.provCache[id] = prov
	return prov, cfg, true
}

func (s *Server) mainAgentRef() *agent.MainAgent {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.mainAgent
}

func (s *Server) chatAgentRef() *agent.ChatAgent {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.chatAgent
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Auth routes — exempt from JWT check (handled in requireAuth)
	mux.HandleFunc("GET /api/auth/status", s.authStatus)
	mux.HandleFunc("POST /api/auth/init", s.authInit)
	mux.HandleFunc("POST /api/auth/login", s.authLogin)
	mux.HandleFunc("POST /api/auth/change-password", s.authChangePassword)

	// platform permissions (multi-user RBAC)
	mux.HandleFunc("GET /api/rbac/me", s.rbacMe)
	mux.HandleFunc("GET /api/rbac/metadata", s.rbacMetadata)
	mux.HandleFunc("GET /api/rbac/users", s.rbacListUsers)
	mux.HandleFunc("POST /api/rbac/users", s.rbacCreateUser)
	mux.HandleFunc("PUT /api/rbac/users/{id}", s.rbacUpdateUser)
	mux.HandleFunc("DELETE /api/rbac/users/{id}", s.rbacDeleteUser)
	mux.HandleFunc("GET /api/rbac/roles", s.rbacListRoles)
	mux.HandleFunc("POST /api/rbac/roles", s.rbacCreateRole)
	mux.HandleFunc("PUT /api/rbac/roles/{id}", s.rbacUpdateRole)
	mux.HandleFunc("DELETE /api/rbac/roles/{id}", s.rbacDeleteRole)

	// audit log
	mux.HandleFunc("GET /api/audit/logs", s.auditLogs)

	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/stats", s.stats)
	mux.HandleFunc("GET /api/logs", s.getLogs)
	mux.HandleFunc("GET /api/logs/history", s.getLogsHistory)
	mux.HandleFunc("GET /api/logs/stream", s.streamLogs)

	// one-click update (pulls the new release from GitHub, verifies, stages; the restart/swap is left to the guardian script/systemd).
	// apply/rollback are high-risk ops — RBAC restricts them to admin (see the admin-only prefix table in rbac_enforce.go).
	mux.HandleFunc("GET /api/update/check", s.updateCheck)
	mux.HandleFunc("POST /api/update/apply", s.updateApply)
	mux.HandleFunc("POST /api/update/rollback", s.updateRollback)
	mux.HandleFunc("GET /api/update/stream", s.updateStream)

	mux.HandleFunc("GET /api/tasks", s.listTasks)
	mux.HandleFunc("POST /api/tasks", s.createTask)
	mux.HandleFunc("GET /api/tasks/{id}", s.getTask)
	mux.HandleFunc("GET /api/tasks/{id}/scope", s.taskScopeList)
	mux.HandleFunc("POST /api/tasks/{id}/scope", s.taskScopeAdd)
	mux.HandleFunc("POST /api/tasks/{id}/control", s.control)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/control", s.controlIntent)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/messages", s.sendWorkerMessage)
	// Evidence-gated completion API (operator review/verification over authenticated identity).
	s.RegisterCompletionAPI(mux, completionActorFromAccess)
	mux.HandleFunc("PATCH /api/tasks/{id}", s.editTask)
	mux.HandleFunc("GET /api/tasks/{id}/intercept-rules", s.taskInterceptListRules)
	mux.HandleFunc("POST /api/tasks/{id}/intercept-rules", s.taskInterceptCreateRule)
	mux.HandleFunc("PUT /api/tasks/{id}/intercept-rules/{rid}", s.taskInterceptUpdateRule)
	mux.HandleFunc("DELETE /api/tasks/{id}/intercept-rules/{rid}", s.taskInterceptDeleteRule)
	mux.HandleFunc("POST /api/active", s.setActive)

	mux.HandleFunc("GET /api/llm", s.getLLM)
	mux.HandleFunc("POST /api/llm", s.setLLM)
	mux.HandleFunc("POST /api/llm/test", s.testLLM)
	mux.HandleFunc("GET /api/llm/gateways", s.localGateways)

	// asset system
	mux.HandleFunc("GET /api/assets", s.listAssets)
	mux.HandleFunc("GET /api/assets/counts", s.assetCounts)
	mux.HandleFunc("POST /api/assets", s.insertAssets)
	mux.HandleFunc("DELETE /api/assets", s.deleteAssets)
	mux.HandleFunc("GET /api/assets/intercept/rules", s.assetInterceptListRules)
	mux.HandleFunc("POST /api/assets/intercept/rules", s.assetInterceptCreateRule)
	mux.HandleFunc("PUT /api/assets/intercept/rules/{id}", s.assetInterceptUpdateRule)
	mux.HandleFunc("DELETE /api/assets/intercept/rules/{id}", s.assetInterceptDeleteRule)

	// company system
	mux.HandleFunc("GET /api/companies", s.listCompanies)
	mux.HandleFunc("POST /api/companies", s.createCompany)
	mux.HandleFunc("GET /api/companies/{id}", s.getCompany)
	mux.HandleFunc("DELETE /api/companies/{id}", s.deleteCompany)
	mux.HandleFunc("POST /api/companies/{id}/scope", s.addCompanyScope)
	mux.HandleFunc("POST /api/companies/reattribute", s.reattribute)

	mux.HandleFunc("GET /api/exploration/frontier", s.frontier)
	mux.HandleFunc("GET /api/exploration/findings", s.findings)
	mux.HandleFunc("GET /api/exploration/intents", s.intents)
	mux.HandleFunc("GET /api/exploration/graph", s.explorationGraph)
	mux.HandleFunc("GET /api/exploration/activity", s.activity)
	mux.HandleFunc("GET /api/exploration/activity/stream", s.streamActivity)
	mux.HandleFunc("GET /api/exploration/activity/{seq}", s.activityDetail)
	mux.HandleFunc("GET /api/exploration/tokens", s.tokenStats)
	mux.HandleFunc("GET /api/tokens/daily", s.tokenDailyStats)
	mux.HandleFunc("GET /api/tokens/conversations", s.conversationTokens)

	mux.HandleFunc("GET /api/audit", s.getAudit)
	mux.HandleFunc("POST /api/gc", s.gc)
	mux.HandleFunc("GET /api/traffic", s.getTraffic)
	mux.HandleFunc("GET /api/traffic/exchange", s.getTrafficExchange)
	mux.HandleFunc("GET /api/traffic/meta", s.getTrafficMeta)
	mux.HandleFunc("GET /api/settings", s.getSettings)
	mux.HandleFunc("PUT /api/settings", s.putSettings)
	mux.HandleFunc("POST /api/settings/web-search/test", s.testWebSearch)
	mux.HandleFunc("POST /api/settings/global-proxy/test", s.testGlobalProxy)
	mux.HandleFunc("GET /api/settings/reset-data", s.getResetData)
	mux.HandleFunc("POST /api/settings/reset-data", s.requestResetData)
	mux.HandleFunc("GET /api/report", s.getReport)
	mux.HandleFunc("POST /api/report/generate", s.generateReport)
	mux.HandleFunc("GET /api/report/status", s.reportStatus)
	mux.HandleFunc("GET /api/report/download", s.downloadReport)
	// report management: settings (company/logo/testers/CVSS) + logo upload/preview + generated-report list
	mux.HandleFunc("GET /api/report-settings", s.getReportSettings)
	mux.HandleFunc("PUT /api/report-settings", s.putReportSettings)
	mux.HandleFunc("POST /api/report-assets/logo", s.uploadReportLogo)
	mux.HandleFunc("GET /api/report-assets/{file}", s.serveReportAsset)
	mux.HandleFunc("GET /api/reports", s.listReports)
	mux.HandleFunc("GET /api/reports/{id}/download", s.downloadReportByID)
	mux.HandleFunc("DELETE /api/reports/{id}", s.deleteReportByID)
	mux.HandleFunc("GET /api/report-templates", s.listReportTemplates)
	mux.HandleFunc("POST /api/report-templates", s.createReportTemplate)
	mux.HandleFunc("PUT /api/report-templates/{id}", s.updateReportTemplate)
	mux.HandleFunc("DELETE /api/report-templates/{id}", s.deleteReportTemplate)
	// knowledge base (two-layer RAG: global + task). Literal segments are more specific than the /{id} wildcard — Go 1.22 mux picks by specificity, no conflict.
	mux.HandleFunc("GET /api/knowledge", s.listKnowledge)
	mux.HandleFunc("POST /api/knowledge", s.createKnowledge)
	mux.HandleFunc("POST /api/knowledge/upload", s.uploadKnowledge)
	mux.HandleFunc("GET /api/knowledge/categories", s.knowledgeCategories)
	mux.HandleFunc("POST /api/knowledge/search", s.searchKnowledge)
	mux.HandleFunc("GET /api/knowledge/logs", s.knowledgeLogs)
	mux.HandleFunc("GET /api/knowledge/config", s.getKnowledgeConfig)
	mux.HandleFunc("PUT /api/knowledge/config", s.saveKnowledgeConfig)
	mux.HandleFunc("POST /api/knowledge/config/test", s.testKnowledgeEmbedder)
	mux.HandleFunc("POST /api/knowledge/reindex", s.reindexKnowledge)
	mux.HandleFunc("GET /api/knowledge/{id}", s.getKnowledge)
	mux.HandleFunc("PUT /api/knowledge/{id}", s.updateKnowledge)
	mux.HandleFunc("DELETE /api/knowledge/{id}", s.deleteKnowledge)
	// retroactive finding extraction: extracts vulns from task-conversation transcripts and creates missing finding nodes (exploration graph/findings page/report all get filled)
	mux.HandleFunc("POST /api/tasks/{id}/extract-findings", s.extractFindings)
	// finding enrichment (management-layer overlay, keyed by exploration node id)
	mux.HandleFunc("GET /api/findings/{id}", s.findingDetail)
	mux.HandleFunc("POST /api/findings/{id}/enrich", s.findingEnrich)
	mux.HandleFunc("GET /api/findings/{id}/enrich/status", s.findingEnrichStatus)
	mux.HandleFunc("PUT /api/findings/{id}", s.findingUpdate)
	// finding evidence screenshots (shared by findings page / report / MD)
	mux.HandleFunc("POST /api/findings/{id}/evidence", s.uploadFindingEvidence)
	mux.HandleFunc("GET /api/findings/{id}/evidence", s.listFindingEvidence)
	mux.HandleFunc("GET /api/findings/{id}/evidence/{file}", s.serveFindingEvidence)
	mux.HandleFunc("PUT /api/findings/{id}/evidence/{eid}", s.updateFindingEvidence)
	mux.HandleFunc("DELETE /api/findings/{id}/evidence/{eid}", s.deleteFindingEvidence)
	// finding↔traffic links (manual; the engine's auto-recording reuses db.LinkFindingTraffic)
	mux.HandleFunc("POST /api/findings/{id}/traffic", s.linkFindingTraffic)
	mux.HandleFunc("GET /api/findings/{id}/traffic", s.listFindingTraffic)
	mux.HandleFunc("DELETE /api/findings/{id}/traffic/{eid}", s.unlinkFindingTraffic)
	// Immutable evidence snapshots, version history, and comparable retests.
	mux.HandleFunc("POST /api/findings/{id}/snapshots", s.bindFindingEvidenceSnapshot)
	mux.HandleFunc("GET /api/findings/{id}/snapshots", s.listFindingEvidenceSnapshots)
	mux.HandleFunc("POST /api/findings/{id}/retest", s.retestFinding)
	mux.HandleFunc("POST /api/chat", s.chat)
	mux.HandleFunc("POST /api/tasks/{id}/chat/stop", s.stopChat)

	// --- admin API (PostgreSQL data source) ---
	mux.HandleFunc("DELETE /api/tasks/{id}", s.pgDeleteTask)
	// Agents
	// conversations (chat page)
	mux.HandleFunc("GET /api/conversations", s.pgListConversations)
	mux.HandleFunc("POST /api/conversations", s.pgCreateConversation)
	mux.HandleFunc("PATCH /api/conversations/{id}", s.pgRenameConversation)
	mux.HandleFunc("PATCH /api/conversations/{id}/profile", s.pgUpdateConversation)
	mux.HandleFunc("DELETE /api/conversations/{id}", s.pgDeleteConversation)
	mux.HandleFunc("GET /api/conversations/{id}/messages", s.pgConversationMessages)
	mux.HandleFunc("POST /api/conversations/{id}/messages", s.pgSendConversationMessage)
	mux.HandleFunc("POST /api/conversations/{id}/stop", s.pgStopConversation)
	mux.HandleFunc("GET /api/conversations/{id}/messages/{seq}", s.pgConversationMsgDetail)

	mux.HandleFunc("GET /api/agents", s.pgListAgents)
	mux.HandleFunc("POST /api/agents", s.pgCreateAgent)
	mux.HandleFunc("GET /api/agents/{key}", s.pgGetAgent)
	mux.HandleFunc("PATCH /api/agents/{key}", s.pgUpdateAgent)
	mux.HandleFunc("DELETE /api/agents/{key}", s.pgDeleteAgent)
	mux.HandleFunc("PUT /api/agents/{key}/config", s.pgSaveAgentConfig)
	mux.HandleFunc("PUT /api/agents/{key}/prompt", s.pgSavePrompt)
	mux.HandleFunc("POST /api/agents/{key}/prompt/reset", s.pgResetPrompt)
	mux.HandleFunc("PUT /api/agents/{key}/wrapup", s.pgSaveWrapup)
	mux.HandleFunc("POST /api/agents/{key}/wrapup/reset", s.pgResetWrapup)
	mux.HandleFunc("PUT /api/agents/{key}/wrapup/task-timeout", s.pgSaveTaskTimeoutWrapup)
	mux.HandleFunc("POST /api/agents/{key}/wrapup/task-timeout/reset", s.pgResetTaskTimeoutWrapup)
	mux.HandleFunc("GET /api/agents/{key}/triggers", s.pgListTriggers)
	mux.HandleFunc("POST /api/agents/{key}/triggers", s.pgCreateTrigger)
	mux.HandleFunc("PATCH /api/triggers/{id}", s.pgUpdateTrigger)
	mux.HandleFunc("DELETE /api/triggers/{id}", s.pgDeleteTrigger)
	mux.HandleFunc("GET /api/agents/{key}/prompts", s.pgListPromptVersions)
	mux.HandleFunc("GET /api/agents/{key}/variables", s.pgPromptVars)
	mux.HandleFunc("POST /api/agents/{key}/prompt/preview", s.pgPreviewPrompt)
	mux.HandleFunc("GET /api/agents/{key}/visibility", s.pgGetAgentVisibility)
	mux.HandleFunc("PUT /api/agents/{key}/visibility", s.pgSetAgentVisibility)
	// built-in tool catalog (descriptions/param defaults editable, per-agent binding; key and handler stay in code)
	mux.HandleFunc("GET /api/tools", s.pgListTools)
	mux.HandleFunc("PUT /api/tools/{key}", s.pgUpdateTool)
	mux.HandleFunc("POST /api/tools/custom", s.pgCreateCustomTool)
	mux.HandleFunc("POST /api/tools/custom/test", s.pgTestCustomTool)
	mux.HandleFunc("PUT /api/tools/custom/{key}", s.pgUpdateCustomTool)
	mux.HandleFunc("DELETE /api/tools/custom/{key}", s.pgDeleteCustomTool)
	mux.HandleFunc("POST /api/settings/python/detect", s.pgDetectPython)
	mux.HandleFunc("POST /api/tools/{key}/reset", s.pgResetTool)
	// MCP CRUD
	mux.HandleFunc("GET /api/mcp", s.pgListMCP)
	mux.HandleFunc("POST /api/mcp", s.pgSaveMCP)
	mux.HandleFunc("GET /api/mcp/stats", s.mcpStats)
	mux.HandleFunc("DELETE /api/mcp/{id}", s.pgDeleteMCP)
	mux.HandleFunc("GET /api/mcp/{id}/tools", s.pgMCPTools)
	mux.HandleFunc("POST /api/mcp/{id}/health", s.healthCheckMCP)
	mux.HandleFunc("POST /api/mcp/{id}/refresh", s.pgRefreshMCP)
	// asset sync — ScopeSentry data source
	mux.HandleFunc("GET /api/sync/scopesentry/status", s.syncSSStatus)
	mux.HandleFunc("POST /api/sync/scopesentry/datasource", s.syncSSDatasource)
	mux.HandleFunc("GET /api/sync/scopesentry/projects", s.syncSSProjects)
	mux.HandleFunc("GET /api/sync/scopesentry/tasks", s.syncSSTasks)
	mux.HandleFunc("POST /api/sync/scopesentry/sync", s.syncSSRun)
	// Skill CRUD (filesystem)
	mux.HandleFunc("GET /api/skills", s.fsListSkills)
	mux.HandleFunc("GET /api/skills/stats", s.fsSkillStats)
	mux.HandleFunc("POST /api/skills", s.fsCreateSkill)
	mux.HandleFunc("POST /api/skills/upload", s.fsUploadSkill)
	mux.HandleFunc("DELETE /api/skills/{name}", s.fsDeleteSkill)
	mux.HandleFunc("PUT /api/skills/{name}/meta", s.fsUpdateSkillMeta)
	mux.HandleFunc("POST /api/skills/{name}/dirs", s.fsCreateDir)
	mux.HandleFunc("GET /api/skills/{name}/files", s.fsListFiles)
	// {file...} captures path segments including slashes (e.g. scripts/extract.py)
	mux.HandleFunc("GET /api/skills/{name}/files/{file...}", s.fsReadFile)
	mux.HandleFunc("PUT /api/skills/{name}/files/{file...}", s.fsWriteFile)
	mux.HandleFunc("DELETE /api/skills/{name}/files/{file...}", s.fsDeletePath)
	// MCP resource-side visibility (the more specific skill routes match first)
	mux.HandleFunc("GET /api/visibility/{kind}/{id}", s.pgResourceVisibility)
	mux.HandleFunc("POST /api/visibility/toggle", s.pgToggleVisibility)
	// skill visibility (by name — more specific, wins over the wildcard route above)
	mux.HandleFunc("GET /api/visibility/skill/{name}", s.pgSkillVisibility)
	mux.HandleFunc("POST /api/visibility/skill/toggle", s.pgToggleSkillVisibility)
	// LLM multi-profile
	mux.HandleFunc("GET /api/llm/usage", s.adminOnly(s.getLLMUsage))
	mux.HandleFunc("GET /api/llm/records", s.adminOnly(s.getLLMRecords))
	mux.HandleFunc("GET /api/llm/profiles", s.pgListProfiles)
	mux.HandleFunc("POST /api/llm/profiles", s.pgSaveProfile)
	mux.HandleFunc("DELETE /api/llm/profiles/{id}", s.pgDeleteProfile)
	mux.HandleFunc("POST /api/llm/profiles/active", s.pgActivateProfile)
	// LLM rotation (failover)
	mux.HandleFunc("GET /api/llm/pool", s.pgLLMPoolStatus)
	mux.HandleFunc("POST /api/llm/pool", s.pgSetLLMPool)
	mux.HandleFunc("POST /api/llm/pool/reset", s.pgResetLLMPool)
	mux.HandleFunc("POST /api/llm/profiles/{id}/pool", s.pgSetProfilePool)
	// LLM role assignment (each role maps to a profile)
	mux.HandleFunc("GET /api/llm/roles", s.pgLLMRoles)
	mux.HandleFunc("POST /api/llm/roles", s.pgSetLLMRole)

	// runtime safety policy and explainable decisions
	mux.HandleFunc("GET /api/security/policy", s.secGetRuntimePolicy)
	mux.HandleFunc("PUT /api/security/policy", s.secSetRuntimePolicy)
	mux.HandleFunc("GET /api/security/decisions", s.secListDecisions)
	mux.HandleFunc("GET /api/security/lab/scenarios", s.secListLabScenarios)
	mux.HandleFunc("POST /api/security/lab/run", s.secRunLab)
	mux.HandleFunc("GET /api/security/lab/runs", s.secListLabRuns)
	mux.HandleFunc("GET /api/security/lab/runs/{id}", s.secGetLabRun)
	mux.HandleFunc("POST /api/security/validation/import", s.secImportValidation)
	mux.HandleFunc("POST /api/security/gate", s.secRunRegressionGate)
	mux.HandleFunc("GET /api/security/gate", s.secGetRegressionGate)
	mux.HandleFunc("GET /api/security/events", s.secListEvents)
	mux.HandleFunc("GET /api/security/events/verify", s.secVerifyChain)
	mux.HandleFunc("GET /api/security/events/export", s.secExportEvents)
	mux.HandleFunc("GET /api/security/events/health", s.secAuditHealth)
	mux.HandleFunc("GET /api/security/tasks/{id}/timeline", s.secTaskTimeline)

	// durable finding notifications; every route is built-in-admin only.
	mux.HandleFunc("GET /api/notify/meta", s.notifyAdminOnly(s.notifyMeta))
	mux.HandleFunc("PUT /api/notify/settings", s.notifyAdminOnly(s.notifyUpdateSettings))
	mux.HandleFunc("POST /api/notify/reseal", s.notifyAdminOnly(s.notifyReseal))
	mux.HandleFunc("GET /api/notify/channels", s.notifyAdminOnly(s.notifyListChannels))
	mux.HandleFunc("POST /api/notify/channels", s.notifyAdminOnly(s.notifyCreateChannel))
	mux.HandleFunc("PUT /api/notify/channels/{id}", s.notifyAdminOnly(s.notifyUpdateChannel))
	mux.HandleFunc("DELETE /api/notify/channels/{id}", s.notifyAdminOnly(s.notifyDeleteChannel))
	mux.HandleFunc("POST /api/notify/channels/{id}/test", s.notifyAdminOnly(s.notifyTestChannel))
	mux.HandleFunc("GET /api/notify/deliveries", s.notifyAdminOnly(s.notifyListDeliveries))
	mux.HandleFunc("POST /api/notify/deliveries/{id}/retry", s.notifyAdminOnly(s.notifyRetryDelivery))

	// intercept-rule management
	mux.HandleFunc("GET /api/intercept/rules", s.interceptListRules)
	mux.HandleFunc("POST /api/intercept/rules", s.interceptCreateRule)
	mux.HandleFunc("PUT /api/intercept/rules/{id}", s.interceptUpdateRule)
	mux.HandleFunc("DELETE /api/intercept/rules/{id}", s.interceptDeleteRule)
	mux.HandleFunc("POST /api/intercept/rules/{id}/toggle", s.interceptToggleRule)
	mux.HandleFunc("GET /api/intercept/pending", s.interceptListPending)
	mux.HandleFunc("GET /api/intercept/pending/{id}", s.interceptGetOne)
	mux.HandleFunc("GET /api/intercept/pending/{id}/execution", s.interceptExecution)
	mux.HandleFunc("POST /api/intercept/pending/{id}/decide", s.interceptDecide)
	mux.HandleFunc("GET /api/intercept/judge", s.interceptGetJudgeConfig)
	mux.HandleFunc("PUT /api/intercept/judge", s.interceptSetJudgeConfig)
	mux.HandleFunc("GET /api/intercept/history", s.interceptHistory)
	mux.HandleFunc("GET /api/intercept/task/{taskID}", s.interceptListTaskItems)
	mux.HandleFunc("GET /api/intercept/tool-config", s.interceptGetToolConfig)
	mux.HandleFunc("PUT /api/intercept/tool-config", s.interceptSetToolConfig)

	// /api/* goes through CORS + JWT; everything else is served by the embedded
	// frontend (public — auth is enforced client-side and on the API). With the
	// no-embed build the webui handler just 404s (run `next dev` separately).
	api := cors(s.requireAuth(mux))
	root := http.NewServeMux()
	root.Handle("/api/", api)
	root.Handle("/", s.webuiHandler())
	return root
}

// --- handlers ---

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	// version lets the frontend detect the swap after a one-click update completes
	// (it polls /api/health until the reported version changes). Keep the response
	// minimal — no service name / extra fingerprint beyond the version the updater needs.
	writeJSON(w, 200, map[string]any{"ok": true, "version": BuildVersion})
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{}
	out["engine_mode"] = "idle"              // spec enum; overridden below when a task is active
	out["llm_configured"] = s.engine.Ready() // is an LLM provider installed at all
	if tr := s.m.Traffic(); tr != nil {
		c, _ := tr.Count()
		out["traffic"] = c
		out["traffic_enabled"] = true
	}
	if counts, err := s.m.Assets().CountsByType(); err == nil {
		total := 0
		for _, n := range counts {
			total += n
		}
		out["assets"] = total
		out["asset_counts"] = counts
	}

	// resolve the task: explicit ?task=<id> binds to that task (so a detail view
	// never silently follows a globally-changed active task); empty = active.
	taskParam := r.URL.Query().Get("task")
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		if taskParam != "" && taskParam != "active" {
			writeErr(w, 404, "task not found")
			return
		}
		writeJSON(w, 200, out) // no task selected: only global fields
		return
	}

	st, _ := t.Store.Stats()
	out["exploration"] = st

	// per-task running state + heartbeat (distinct from "LLM configured").
	intents, _ := t.Store.ListByKind(db.KindIntent, 100000)
	inFlight := 0
	for _, in := range intents {
		if in.State == "running" {
			inFlight++
		}
	}
	goals, _ := t.Store.ListByKind(db.KindGoal, 10000)
	goalsMet := 0
	for _, g := range goals {
		if g.State == "met" {
			goalsMet++
		}
	}
	last := s.engine.LastActivity(t.ID)
	paused := s.engine.IsPaused(t.ID)
	running := s.engine.Ready() && s.engine.Started(t.ID) && !paused
	// stalled: running but no activity for a while and nothing in flight.
	stalled := running && inFlight == 0 && last > 0 && time.Now().Unix()-last > 60

	// engine_mode follows the spec enum (exploring|paused|stalled|idle).
	switch {
	case paused:
		out["engine_mode"] = "paused"
	case stalled:
		out["engine_mode"] = "stalled"
	case running:
		out["engine_mode"] = "exploring"
	default:
		out["engine_mode"] = "idle"
	}

	out["active_task"] = map[string]any{
		"id": t.ID, "description": t.Description, "goal": t.Goal,
		"running":       running,
		"paused":        paused,
		"in_flight":     inFlight,
		"last_activity": last,
		"stalled":       stalled,
		"goals_total":   len(goals),
		"goals_met":     goalsMet,
	}
	writeJSON(w, 200, out)
}

// deriveTaskStatusWithPersisted maps persisted lifecycle states explicitly
// instead of inferring running/created from engine.Started. Persisted
// interrupted/awaiting_acknowledgement/terminal/paused states always win; only
// created/empty rows fall back to live runtime state (an unstarted created task
// stays created).
func (s *Server) deriveTaskStatusWithPersisted(t *Task, pt *db.Task) string {
	if t == nil {
		return "created"
	}
	persistedStatus := strings.TrimSpace(t.Status)
	paused := t.isPaused() || s.engine.IsPaused(t.ID)
	if pt != nil {
		persistedStatus = strings.TrimSpace(pt.Status)
		paused = pt.Paused || paused
	}
	switch persistedStatus {
	case "done", "failed", "timeout", "interrupted", "awaiting_acknowledgement":
		return persistedStatus
	case "paused":
		return "paused"
	case "running":
		if paused {
			return "paused"
		}
		return "running"
	}
	if paused {
		return "paused"
	}
	if s.engine.Ready() && s.engine.Started(t.ID) {
		return "running"
	}
	return "created"
}

func (s *Server) deriveTaskStatus(t *Task) string {
	return s.deriveTaskStatusWithPersisted(t, nil)
}

func (s *Server) listTasks(w http.ResponseWriter, r *http.Request) {
	active := ""
	if t := s.m.ActiveTask(); t != nil {
		active = t.ID
	}
	list := s.m.List()
	persisted := map[string]*db.Task{}
	if pts, err := s.m.PG().ListTasks(); err == nil {
		for _, pt := range pts {
			if pt != nil {
				persisted[strconv.FormatInt(pt.ID, 10)] = pt
			}
		}
	}
	toks, _ := s.m.PG().TokenTotalsAll()      // whole-task token totals, one query for all tasks
	lastAct, _ := s.m.PG().LastActivityAll()  // persisted last-activity per task, one query
	goalCounts, _ := s.m.PG().GoalCountsAll() // goal progress per exploration, one query
	dtos := make([]TaskDTO, 0, len(list))
	for _, t := range list {
		pt := persisted[t.ID]
		status := s.deriveTaskStatusWithPersisted(t, pt)
		dto := taskDTO(t, status)
		dto.applyPersistedTask(pt)
		dto.Tokens = tokenTotalDTO(toks[t.ExpID])
		// prefer the live in-memory heartbeat (fresher) and fall back to the
		// persisted max activity time (survives restarts) for run-duration display.
		dto.LastActivity = lastAct[t.ExpID]
		if live := s.engine.LastActivity(t.ID); live > dto.LastActivity {
			dto.LastActivity = live
		}
		gc := goalCounts[t.ExpID]
		dto.GoalsTotal = gc.Total
		dto.GoalsMet = gc.Met
		dtos = append(dtos, dto)
	}
	writeJSON(w, 200, map[string]any{"tasks": dtos, "active": active})
}

func (s *Server) setActive(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !s.m.SetActive(req.ID) {
		writeErr(w, 404, "task not found")
		return
	}
	// resume the engine for the opened task (idempotent — no-op if already running).
	if t, ok := s.m.Task(req.ID); ok {
		s.engine.Run(s.ctx, t)
	}
	writeJSON(w, 200, map[string]any{"active": req.ID})
}

// control pauses/resumes a task's autonomous execution (planner + workers).
type editTaskReq struct {
	Name                 string `json:"name"`
	Description          string `json:"description"`
	Goal                 string `json:"goal"`
	TimeoutSeconds       int    `json:"timeout_seconds"`
	LLMProfileID         *int64 `json:"llm_profile_id,omitempty"`
	Egress               string `json:"egress"`
	PlanHeartbeatSeconds *int   `json:"plan_heartbeat_seconds,omitempty"`
	CoverageRequired     *bool  `json:"coverage_required,omitempty"`
	TaskMode             string `json:"task_mode,omitempty"`
	MaxPlannerRounds     *int   `json:"max_planner_rounds,omitempty"`
}

// normalizeProofContract validates execution mode + planner-round budget before
// any write. An omitted mode preserves the pentest default.
func normalizeProofContract(mode string, maxRounds int, hasRounds bool) (string, int, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = db.TaskModePentest
	}
	switch mode {
	case db.TaskModePentest, db.TaskModeLegacy, db.TaskModeProof:
	default:
		return "", 0, fmt.Errorf("invalid task mode %q (want pentest, legacy, or proof)", mode)
	}
	if !hasRounds {
		maxRounds = 0
	}
	if maxRounds < 0 {
		return "", 0, fmt.Errorf("max planner rounds must be >= 0")
	}
	if mode == db.TaskModeProof && maxRounds <= 0 {
		return "", 0, fmt.Errorf("proof mode requires max_planner_rounds > 0")
	}
	if mode != db.TaskModeProof {
		maxRounds = 0
	}
	return mode, maxRounds, nil
}

// editTask edits a task's fields in place (no delete-recreate). name/timeout/LLM take effect
// immediately; a changed goal/description steers subsequent planning (no auto
// re-decompose — pair with "continue run" to act on a new goal).
func (s *Server) editTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req editTaskReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Description) == "" {
		writeErr(w, 400, "description must not be empty")
		return
	}
	if req.LLMProfileID != nil {
		if _, ok := s.loadProfileConfig(*req.LLMProfileID); !ok {
			writeErr(w, 400, "the selected LLM profile does not exist or has no API key")
			return
		}
	}
	var proofMode string
	var proofRounds int
	updateProof := strings.TrimSpace(req.TaskMode) != "" || req.MaxPlannerRounds != nil
	if updateProof {
		taskID, err := strconv.ParseInt(t.ID, 10, 64)
		if err != nil {
			writeErr(w, 400, "invalid task id")
			return
		}
		pt, err := s.m.pg.GetTask(taskID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if pt == nil {
			writeErr(w, 404, "task not found")
			return
		}
		currentMode := pt.TaskMode
		if currentMode == "" {
			currentMode = db.TaskModePentest
		}
		mode := currentMode
		if strings.TrimSpace(req.TaskMode) != "" {
			mode = req.TaskMode
		}
		rounds := pt.MaxPlannerRounds
		hasRounds := true
		if req.MaxPlannerRounds != nil {
			rounds = *req.MaxPlannerRounds
		}
		proofMode, proofRounds, err = normalizeProofContract(mode, rounds, hasRounds)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if updateProof {
		ok, err := s.m.SetTaskProofContract(t.ID, proofMode, proofRounds)
		if err != nil {
			status := 500
			if errors.Is(err, db.ErrProofContractFrozen) {
				status = 409
			}
			writeErr(w, status, err.Error())
			return
		}
		if !ok {
			writeErr(w, 409, "task proof contract cannot be updated after completion or task not found")
			return
		}
	}
	if err := s.m.UpdateTask(t.ID, strings.TrimSpace(req.Name), req.Description, req.Goal, strings.TrimSpace(req.Egress), req.TimeoutSeconds, req.LLMProfileID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if req.PlanHeartbeatSeconds != nil {
		if err := s.m.SetPlanHeartbeatSeconds(t.ID, *req.PlanHeartbeatSeconds); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.CoverageRequired != nil {
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		if err := s.m.pg.SetCoverageRequired(taskID, *req.CoverageRequired); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		t.CoverageRequired = *req.CoverageRequired
	}
	log.Printf("[task] #%s edited", t.ID)
	writeJSON(w, 200, map[string]any{"id": t.ID, "ok": true})
}

func (s *Server) control(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	switch req.Action {
	case "pause":
		s.engine.Pause(t.ID)
	case "resume":
		s.engine.Run(s.ctx, t) // ensure loops are alive, then un-pause + nudge
		s.engine.Resume(t)     // also persists the unpaused state under quarantineMu
		log.Printf("[task] #%s resumed", t.ID)
		writeJSON(w, 200, map[string]any{"id": t.ID, "paused": false})
		return
	case "rerun":
		// Serialize the full DB + in-memory reactivation with quarantine.
		s.engine.quarantineMu.Lock()
		err := s.m.ReactivateTask(t.ID)
		if err == nil {
			s.engine.Rerun(s.ctx, t)
		}
		s.engine.quarantineMu.Unlock()
		if err != nil {
			writeErr(w, 500, "reactivate: "+err.Error())
			return
		}
		log.Printf("[task] #%s continuing (re-run)", t.ID)
		writeJSON(w, 200, map[string]any{"id": t.ID, "paused": false, "status": "running"})
		return
	default:
		writeErr(w, 400, "action must be pause|resume|rerun")
		return
	}
	paused := s.engine.IsPaused(t.ID)
	t.setPaused(paused)                                     // keep the in-memory task (shown in /api/tasks) in sync
	if err := s.m.SetTaskPaused(t.ID, paused); err != nil { // persist (survives restart)
		log.Printf("[control] persist paused %s: %v", t.ID, err)
	}
	log.Printf("[task] #%s %s", t.ID, map[bool]string{true: "paused", false: "resumed"}[paused])
	writeJSON(w, 200, map[string]any{"id": t.ID, "paused": paused})
}

// getLLM returns the current LLM config (key never exposed).
func (s *Server) getLLM(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	writeJSON(w, 200, map[string]any{
		"configured":       s.llmOn,
		"provider":         s.llmCfg.Provider(),
		"model":            s.llmCfg.Model,
		"base_url":         s.llmCfg.BaseURL,
		"proxy":            s.llmCfg.Proxy,
		"key_set":          s.llmCfg.APIKey != "",
		"rate_per_second":  s.llmCfg.RatePerSecond,
		"rate_per_minute":  s.llmCfg.RatePerMinute,
		"context_window_k": s.llmCfg.ContextWindowK,
		"reasoning_effort": s.llmCfg.ReasoningEffort,
	})
}

// setLLM configures the LLM at runtime. A blank api_key keeps the existing key.
func (s *Server) setLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider        string  `json:"provider"`
		Model           string  `json:"model"`
		BaseURL         string  `json:"base_url"`
		Proxy           string  `json:"proxy"`
		APIKey          string  `json:"api_key"`
		RatePerSecond   float64 `json:"rate_per_second"`
		RatePerMinute   float64 `json:"rate_per_minute"`
		ContextWindowK  int     `json:"context_window_k"`
		ReasoningEffort string  `json:"reasoning_effort"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = req.RatePerSecond, req.RatePerMinute
	cfg.ReasoningEffort = req.ReasoningEffort
	if k := req.ContextWindowK; k > 0 { // 0 = keep default (200K); cap at 1M
		if k > 1000 {
			k = 1000
		}
		cfg.ContextWindowK = k
	}
	if cfg.APIKey == "" {
		s.cfgMu.Lock()
		cfg.APIKey = s.llmCfg.APIKey // keep existing key if not re-entered
		s.cfgMu.Unlock()
	}
	if cfg.APIKey == "" {
		writeErr(w, 400, "api_key required")
		return
	}
	if err := s.applyLLM(cfg); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	s.saveLLMConfig(cfg) // persist to DB
	log.Printf("[engine] LLM configured via UI: %s / %s", cfg.Provider(), cfg.Model)
	s.getLLM(w, r)
}

// testLLM makes a real minimal completion to verify the config works.
func (s *Server) testLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider        string `json:"provider"`
		Model           string `json:"model"`
		BaseURL         string `json:"base_url"`
		Proxy           string `json:"proxy"`
		APIKey          string `json:"api_key"`
		ReasoningEffort string `json:"reasoning_effort"`
		ProfileID       *int64 `json:"profile_id"` // passed when testing a stored profile: empty api_key falls back to its stored key
		// session-header name: used as passed (empty string = don't send); when omitted (nil) and a profile is given, its stored value is used.
		SessionHeaderKey *string `json:"session_header_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	// mirror production: send the SAME thinking params so a provider that rejects the
	// reasoning_effort/thinking field fails the test too (no false "test ok, run 400").
	cfg.ReasoningEffort = req.ReasoningEffort
	// likewise carry the session header: gateways like opencode return 400 without it — omitting it would make the test diverge from real runs.
	if req.SessionHeaderKey != nil {
		cfg.SessionHeaderKey = strings.TrimSpace(*req.SessionHeaderKey)
	}
	// API-key resolution order: form input > the named profile's stored key > the global config key.
	// a stored profile's key is never sent back to the browser, so the form is empty when testing a stored profile — fetch it from the DB.
	if (cfg.APIKey == "" || req.SessionHeaderKey == nil) && req.ProfileID != nil {
		if p, err := s.m.pg.ProfileByID(*req.ProfileID); err == nil && p != nil {
			if cfg.APIKey == "" {
				cfg.APIKey = p.APIKey
			}
			if req.SessionHeaderKey == nil {
				cfg.SessionHeaderKey = p.SessionHeaderKey
			}
		}
	}
	if cfg.APIKey == "" {
		s.cfgMu.Lock()
		cfg.APIKey = s.llmCfg.APIKey
		s.cfgMu.Unlock()
	}
	if cfg.APIKey == "" {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "no API key provided"})
		return
	}
	lat, err := agent.TestConnection(r.Context(), cfg)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "latency_ms": lat.Milliseconds(), "model": cfg.Model})
}

type createTaskReq struct {
	Name                 string `json:"name"` // short task name/goal (optional)
	Description          string `json:"description"`
	Goal                 string `json:"goal"`
	LLMProfileID         *int64 `json:"llm_profile_id,omitempty"` // LLM profile to run this task on; omitted/null = the active profile
	TimeoutSeconds       int    `json:"timeout_seconds"`          // task-level timeout (seconds); 0/omitted = unlimited
	Egress               string `json:"egress"`                   // egress proxy: '' = follow global | 'direct' = direct | 'proxy' = use global proxy
	PlanHeartbeatSeconds int    `json:"plan_heartbeat_seconds"`   // 0/omitted = heartbeat disabled
	CoverageRequired     bool   `json:"coverage_required"`        // true = final goal requires scoped domain coverage
	TaskMode             string `json:"task_mode,omitempty"`      // pentest (default) | legacy | proof
	MaxPlannerRounds     *int   `json:"max_planner_rounds,omitempty"`
}

func (s *Server) createTask(w http.ResponseWriter, r *http.Request) {
	var req createTaskReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Description) == "" {
		req.Description = "unnamed task"
	}
	// validate the pinned profile up front (must exist + be usable), so a bad id fails
	// task creation instead of silently falling back to the active profile at run time.
	if req.LLMProfileID != nil {
		if _, ok := s.loadProfileConfig(*req.LLMProfileID); !ok {
			writeErr(w, 400, "the selected LLM profile does not exist or has no API key")
			return
		}
	}
	if req.TimeoutSeconds < 0 {
		req.TimeoutSeconds = 0
	}
	proofRounds := 0
	if req.MaxPlannerRounds != nil {
		proofRounds = *req.MaxPlannerRounds
	}
	taskMode, maxRounds, err := normalizeProofContract(req.TaskMode, proofRounds, req.MaxPlannerRounds != nil)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	t, err := s.m.CreateTask(strings.TrimSpace(req.Name), req.Description, req.Goal, strings.TrimSpace(req.Egress), req.LLMProfileID, req.TimeoutSeconds)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if ok, err := s.m.SetTaskProofContract(t.ID, taskMode, maxRounds); err != nil {
		_ = s.m.DeleteTask(t.ID)
		writeErr(w, 500, err.Error())
		return
	} else if !ok {
		_ = s.m.DeleteTask(t.ID)
		writeErr(w, 409, "task proof contract could not be applied")
		return
	}
	if req.PlanHeartbeatSeconds != 0 {
		if err := s.m.SetPlanHeartbeatSeconds(t.ID, req.PlanHeartbeatSeconds); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.CoverageRequired {
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		if err := s.m.pg.SetCoverageRequired(taskID, true); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		t.CoverageRequired = true
	}
	log.Printf("[task] new task #%s «%s» goal: %s", t.ID, req.Description, req.Goal)
	// seed initial asset(s) from goal/description so the event-driven loop has a root.
	if err := s.seed(t, req.Description+" "+req.Goal); err != nil {
		s.failSeededTask(t, err)
		writeErr(w, 500, fmt.Sprintf("task #%s was not started: %v", t.ID, err))
		return
	}
	// Return immediately — goal decomposition is async so the UI isn't blocked.
	writeJSON(w, 201, t)
	// Background: emit round-0 marker, decompose goals via LLM, then start engine.
	// Engine starts only after goals are seeded to avoid a race where the planner
	// fires before any goal nodes exist.
	go func() {
		s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
			Summary: "round-0 goal decomposition"})
		goals := s.createGoals(s.ctx, t, func(r db.Activity) {
			s.engine.emitActivity(t, r)
		})
		for _, g := range goals {
			summary := g.Text
			if g.VulnClass != "" {
				summary = fmt.Sprintf("[%s] %s", g.VulnClass, g.Text)
			}
			s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "text", Summary: summary})
		}
		s.engine.Run(s.ctx, t)
	}()
}

var (
	reURL    = regexp.MustCompile(`https?://[^\s'"]+`)
	reIPPort = regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?`)
	reDomain = regexp.MustCompile(`\b((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})(?::(\d{1,5}))?`)
)

// parseTarget extracts a target (scheme, host, port) from free text, supporting
// full URLs, IP[:port] and domain[:port]. ok=false when nothing parseable.
func parseTarget(text string) (scheme, host string, port int, ok bool) {
	text = strings.TrimSpace(text)
	if m := reURL.FindString(text); m != "" {
		if u, err := url.Parse(m); err == nil && u.Hostname() != "" {
			scheme = strings.ToLower(u.Scheme)
			host = strings.ToLower(u.Hostname())
			port = portOr(u.Port(), defaultPort(scheme))
			return scheme, host, port, true
		}
	}
	if m := reIPPort.FindStringSubmatch(text); m != nil {
		host = m[1]
		port = portOr(m[2], 80)
		return schemeForPort(port), host, port, true
	}
	if m := reDomain.FindStringSubmatch(text); m != nil {
		host = strings.ToLower(m[1])
		if m[2] == "" {
			return "https", host, 443, true
		}
		port = portOr(m[2], 443)
		return schemeForPort(port), host, port, true
	}
	return "", "", 0, false
}

func portOr(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	return d
}
func defaultPort(scheme string) int {
	if scheme == "http" {
		return 80
	}
	return 443
}
func schemeForPort(p int) string {
	if p == 443 || p == 8443 {
		return "https"
	}
	return "http"
}

// llmHost returns the host of the configured LLM endpoint (to keep it out of scope).
func (s *Server) llmHost() string {
	s.cfgMu.Lock()
	base := s.llmCfg.BaseURL
	s.cfgMu.Unlock()
	if base == "" {
		return ""
	}
	if u, err := url.Parse(base); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

// seed records the target parsed from the task text as its first asset and
// scope. An error means the target was found but could not be recorded; the
// task must not run, because its first agent insert would define the scope.
func (s *Server) seed(t *Task, text string) error {
	scheme, host, port, ok := parseTarget(text)
	if !ok {
		log.Printf("[seed] task %s: could not parse a target host/IP from %q — not creating a site (configure scope manually)", t.ID, text)
		t.Notify()
		return nil
	}
	// P0-1 guard: never treat the configured LLM gateway as a target.
	if gw := s.llmHost(); gw != "" && host == gw {
		log.Printf("[seed] task %s: target %q is an LLM gateway — refusing it as a pentest target", t.ID, host)
		t.Notify()
		return nil
	}

	u := scheme + "://" + host
	if !(scheme == "https" && port == 443) && !(scheme == "http" && port == 80) {
		u += ":" + strconv.Itoa(port)
	}
	var rootID int64
	if as := s.m.Assets(); as != nil {
		var err error
		if net.ParseIP(host) != nil {
			rootID, err = as.UpsertIP(db.UpsertIPReq{IP: host})
		} else if scheme == "https" || scheme == "http" {
			rootID, err = as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: u})
		} else {
			rootID, err = as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: host})
		}
		if err != nil {
			return fmt.Errorf("seed target %s: %w", u, err)
		}
	}
	// anchor the seeded assets to this task's begin root as lineage/provenance
	// (the asset graph is global and shared; anchoring no longer gates reads).
	if rootID > 0 {
		if begin, _ := t.Store.OriginFactID(); begin > 0 {
			_ = t.Store.Anchor(begin, rootID)
		}
		if taskID, err := strconv.ParseInt(t.ID, 10, 64); err == nil {
			if net.ParseIP(host) != nil {
				err = s.m.Assets().AddAutoScope(taskID, "ip", "", "", host)
			} else {
				err = s.m.Assets().AddAutoScope(taskID, "service", host, u, "")
			}
			if err != nil {
				return fmt.Errorf("record seed target %s in task scope: %w", u, err)
			}
		}
	}
	log.Printf("[seed] task %s: target site %s", t.ID, u)
	t.Notify()
	return nil
}

func (s *Server) getTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, ok := s.m.Task(id)
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	// Refresh persisted lifecycle/proof fields so the single-task API reports
	// interrupted/awaiting/terminal states truthfully without a reload.
	if refreshed := s.m.SyncTaskHandleFromPG(id); refreshed != nil {
		t = refreshed
	}
	writeJSON(w, 200, t)
}

func (s *Server) frontier(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	fr, _ := t.Store.Frontier(atoiDefault(r.URL.Query().Get("limit"), 100))
	writeJSON(w, 200, taskNodeDTOs(fr))
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	// no task param → global "findings" page: reads the standalone findings table (findings survive task deletion).
	// with task param → that task only (task overview/findings tab), read from exploration_nodes (nodes live as long as the task).
	taskParam := r.URL.Query().Get("task")
	if taskParam == "" {
		fs, _ := s.m.pg.ListFindings(500)
		out := make([]FindingDTO, 0, len(fs))
		for _, f := range fs {
			out = append(out, findingFromDB(f))
		}
		writeJSON(w, 200, s.mergeEnrichmentSummary(out))
		return
	}
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	f, _ := t.Store.ListByKind(db.KindFinding, 200)
	writeJSON(w, 200, s.mergeEnrichmentSummary(findingDTOsForTask(t, f)))
}

// mergeEnrichmentSummary overlays the enrichment name/target/status onto each
// finding DTO (keyed by node_id) so the list shows the polished name + status at
// a glance without a per-row fetch.
func (s *Server) mergeEnrichmentSummary(dtos []FindingDTO) []FindingDTO {
	ids := make([]int64, 0, len(dtos))
	for _, d := range dtos {
		if n, err := strconv.ParseInt(d.NodeID, 10, 64); err == nil && n > 0 {
			ids = append(ids, n)
		}
	}
	enr, _ := s.m.pg.GetFindingEnrichments(ids)
	evCount := s.m.pg.CountFindingEvidence(ids)
	trCount := s.m.pg.CountFindingTraffic(ids)
	for i := range dtos {
		n, _ := strconv.ParseInt(dtos[i].NodeID, 10, 64)
		if e, ok := enr[n]; ok {
			dtos[i].Enriched = true
			dtos[i].EnrName, dtos[i].EnrTarget, dtos[i].Status = e.Name, e.Target, e.Status
			dtos[i].CVSSScore = e.CVSSScore
			if e.Severity != "" {
				dtos[i].Severity = e.Severity // human severity override
			}
		}
		dtos[i].EvidenceCount = evCount[n]
		dtos[i].TrafficCount = trCount[n]
	}
	return dtos
}

func (s *Server) intents(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	in, _ := t.Store.ListByKind(db.KindIntent, 300)
	writeJSON(w, 200, taskNodeDTOs(in))
}

// explorationGraph returns the whole exploration chain (task graph) as nodes+edges.
func (s *Server) explorationGraph(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"nodes": []any{}, "edges": []any{}})
		return
	}
	nodes, _ := t.Store.Nodes(2000)
	edges, _ := t.Store.Edges(5000)
	writeJSON(w, 200, map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)})
}

// activity returns the worker execution step log (incremental via ?since=seq).
func (s *Server) activity(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "cursor": 0})
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 300)
	var intentPtr *int64
	if iv := r.URL.Query().Get("intent"); iv != "" {
		if n, err := strconv.ParseInt(iv, 10, 64); err == nil {
			intentPtr = &n
		}
	}
	items, cursor, err := t.Store.ActivityList(intentPtr, since, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": activityDTOs(items), "cursor": cursor})
}

// tokenStats returns per-worker token usage (input/output/cache read/write) for a
// task — main agent, planner, and each work#N.
func (s *Server) tokenStats(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"workers": []any{}})
		return
	}
	stats, err := t.Store.TokenStatsByWorker()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	total, _ := t.Store.TokenTotal() // whole-task total (all agents)
	writeJSON(w, 200, map[string]any{"workers": stats, "total": tokenTotalDTO(total)})
}

// tokenDailyStats returns global token consumption aggregated by calendar day
// (UTC) across all tasks for the past ?days=N days (default 30).
func (s *Server) tokenDailyStats(w http.ResponseWriter, r *http.Request) {
	days := atoiDefault(r.URL.Query().Get("days"), 30)
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	buckets, err := s.m.pg.TokenDailyAll(days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if buckets == nil {
		buckets = []db.DailyTokenBucket{}
	}
	writeJSON(w, 200, buckets)
}

// conversationTokens returns per-conversation token summaries so the dashboard can
// merge chat (conversation) usage into its per-profile / daily token stats — which
// otherwise count only task (exploration) usage.
func (s *Server) conversationTokens(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	rows, err := s.m.pg.ConversationTokenSummaries()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rows)
}

// streamActivity is the live SSE tail: it replays history after ?since=<seq>, then
// pushes each newly appended activity for the task. The seq cursor makes history +
// live join gap-free; on reconnect the client passes its last seq to catch any
// dropped events. Optional ?intent=<id> scopes the stream to one worker session.
// getLogs returns recent backend log lines (Seq > since), newest-last.
func (s *Server) getLogs(w http.ResponseWriter, r *http.Request) {
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 500)
	lines, cursor := logSink.recent(since, limit)
	writeJSON(w, 200, map[string]any{"items": lines, "cursor": cursor})
}

// getLogsHistory returns older log lines from the DB (before a given db_id).
// GET /api/logs/history?before=<db_id>&limit=200
// Returns {items:[LogLine], has_more: bool}.
func (s *Server) getLogsHistory(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "has_more": false})
		return
	}
	before := int64(atoiDefault(r.URL.Query().Get("before"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 200)
	if limit > 500 {
		limit = 500
	}
	// If no before given, return the most recent DB rows (mirrors ring restore).
	var (
		rows []*db.DBLog
		err  error
	)
	if before <= 0 {
		rows, err = s.m.pg.RecentLogs(limit)
	} else {
		rows, err = s.m.pg.ListLogsBefore(before, limit)
	}
	if err != nil {
		writeErr(w, 500, "db: "+err.Error())
		return
	}
	items := make([]LogLine, 0, len(rows))
	for _, r := range rows {
		items = append(items, LogLine{
			DBID:  r.ID,
			TS:    r.CreatedAt.Format(time.RFC3339),
			Level: r.Level,
			Tag:   r.Tag,
			Text:  r.Text,
		})
	}
	writeJSON(w, 200, map[string]any{"items": items, "has_more": len(rows) == limit})
}

// streamLogs is the live SSE tail of the backend log: replays history after
// ?since=<seq>, then pushes each new line.
func (s *Server) streamLogs(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := logSink.subscribe()
	defer unsub()
	send := func(l LogLine) {
		b, _ := json.Marshal(l)
		fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}
	lines, cursor := logSink.recent(since, 1000)
	for _, l := range lines {
		send(l)
	}
	if cursor > since {
		since = cursor
	}
	flusher.Flush()

	ctx := r.Context()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case l, ok := <-ch:
			if !ok {
				return
			}
			if l.Seq <= since {
				continue
			}
			since = l.Seq
			send(l)
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) streamActivity(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	var intentPtr *int64
	if iv := r.URL.Query().Get("intent"); iv != "" {
		if n, err := strconv.ParseInt(iv, 10, 64); err == nil {
			intentPtr = &n
		}
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // disable proxy buffering

	// Subscribe BEFORE replaying history so events in between aren't lost; dedup the
	// overlap by skipping channel events whose id was already replayed.
	ch, unsub := s.engine.Broadcaster().Subscribe(t.ID)
	defer unsub()

	sendSSE := func(a db.Activity) {
		b, _ := json.Marshal(activityDTO(a))
		fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}

	// Whole-task view (intentPtr==nil): replay the RECENT window + the full main-agent
	// conversation, so a long task (>2000 steps) still shows the orchestration session instead of the
	// first 2000 recon steps (which buried the conversation off-window → empty session).
	// Intent-scoped view: the intent's own steps, chronological.
	var items []db.Activity
	var cursor int64
	if intentPtr != nil {
		items, cursor, _ = t.Store.ActivityList(intentPtr, since, 2000)
	} else {
		items, cursor, _ = t.Store.ActivityReplay(since, 2000)
	}
	for _, a := range items {
		sendSSE(a)
	}
	if cursor > since {
		since = cursor
	}
	flusher.Flush()

	ctx := r.Context()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case a, ok := <-ch:
			if !ok {
				return
			}
			if a.ID <= since {
				continue // already replayed
			}
			if intentPtr != nil && (a.NodeID == nil || *a.NodeID != *intentPtr) {
				continue // scoped session: only this intent's steps
			}
			since = a.ID
			sendSSE(a)
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

// activityDetail lazily returns the full detail blob for one step.
func (s *Server) activityDetail(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no task")
		return
	}
	seq, _ := strconv.ParseInt(r.PathValue("seq"), 10, 64)
	d, err := t.Store.ActivityDetail(seq)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"detail": d})
}

// parseTrafficFilter parses the advanced filters from the query string (path / status-code buckets 2xx..5xx / response-length range).
func parseTrafficFilter(q url.Values) traffic.TrafficFilter {
	f := traffic.TrafficFilter{
		Path:    strings.TrimSpace(q.Get("path")),
		RespMin: atoiDefault(q.Get("resp_min"), 0),
		RespMax: atoiDefault(q.Get("resp_max"), 0),
		Body:    strings.TrimSpace(q.Get("body")),
	}
	switch strings.TrimSpace(q.Get("status")) {
	case "2xx":
		f.StatusMin, f.StatusMax = 200, 299
	case "3xx":
		f.StatusMin, f.StatusMax = 300, 399
	case "4xx":
		f.StatusMin, f.StatusMax = 400, 499
	case "5xx":
		f.StatusMin, f.StatusMax = 500, 599
	}
	return f
}

// taskTrafficWindow returns the [start, end] Unix-second window of a task's activity,
// used to scope its recorded traffic (which has no task_id). start = first run (or
// creation if never run); end = completion time, or now if still running/paused — so a
// finished task never swallows a later task that reused the same target host.
// (0,0) when the task row is missing → window unbounded (host-only scoping, old behavior).
func (s *Server) taskTrafficWindow(taskID int64) (int64, int64) {
	tk, err := s.m.pg.GetTask(taskID)
	if err != nil || tk == nil {
		return 0, 0
	}
	start := tk.CreatedAt
	if tk.FirstRunAt != nil {
		start = *tk.FirstRunAt
	}
	end := time.Now()
	if tk.CompletedAt != nil {
		end = *tk.CompletedAt
	}
	return start.Unix(), end.Unix()
}

func (s *Server) getTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"enabled": false, "exchanges": []any{}})
		return
	}
	q := r.URL.Query()
	page := atoiDefault(q.Get("page"), 0)
	size := atoiDefault(q.Get("size"), 100)
	filter := parseTrafficFilter(q) // advanced filters: path / status buckets / resp length range / body keyword
	var ex []traffic.ExchangeMeta
	var matched, count int
	buckets := map[int]int{} // status-code distribution (2/3/4/5 = 2xx…), aggregated over the full set (not the 50-row sample)
	// Task filtering: traffic is stored per-host with no task field, so we scope by
	// [the task's asset host set] + [the task's activity time window]. Host-only
	// scoping would pull in other tests on the same host (e.g. a first test);
	// stacking the time window cleanly separates two runs on the same host (the
	// same window used by the reproduction-step↔traffic link).
	if taskID, _ := strconv.ParseInt(q.Get("task"), 10, 64); taskID > 0 {
		hosts, _ := s.m.Assets().HostsForTask(taskID)
		tmin, tmax := s.taskTrafficWindow(taskID)
		filter.TsMin, filter.TsMax = tmin, tmax
		ex, matched, _ = tr.PageHosts(hosts, q.Get("method"), q.Get("q"), filter, page, size)
		count = matched // task-scoped total (for the stat card)
		if len(hosts) > 0 {
			buckets, _ = tr.StatusCounts(hosts, tmin, tmax)
		}
	} else {
		ex, matched, _ = tr.Page(q.Get("host"), q.Get("method"), q.Get("q"), filter, page, size)
		count, _ = tr.Count() // global total, for the stat card
		buckets, _ = tr.StatusCounts(nil, 0, 0)
	}
	dtos := trafficDTOs(ex)
	// Body keyword → attach a highlighted snippet per row showing where it matched
	// (beats a bare match: you see the hit in context without opening each exchange).
	if filter.Body != "" {
		ids := make([]string, len(ex))
		for i, e := range ex {
			ids[i] = e.ID
		}
		snips := tr.BodyMatchSnippets(ids, filter.Body)
		for i := range dtos {
			dtos[i].MatchSnippet = snips[dtos[i].ID]
		}
	}
	writeJSON(w, 200, map[string]any{
		"enabled":        s.m.TrafficEnabled(), // reflect the capture toggle
		"proxy":          s.m.ProxyAddr(),
		"count":          count,   // total recorded (unfiltered)
		"total":          matched, // rows matching the current filter (for pagination)
		"page":           page,
		"size":           size,
		"exchanges":      dtos,
		"status_buckets": buckets, // {2:N,3:N,4:N,5:N} — true distribution for the dashboard
	})
}

// getTrafficExchange returns the full raw request/response of one exchange,
// read on demand from the traffic tree (bodies are not in the paged list).
func (s *Server) getTrafficExchange(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		writeErr(w, 400, "missing id")
		return
	}
	req, resp, err := tr.Get(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"req": req, "resp": resp})
}

// getTrafficMeta returns one exchange's metadata by id (method/status/url/host/…),
// so a deep-link from a finding can open that exact packet's detail even when it
// isn't on the current traffic page.
func (s *Server) getTrafficMeta(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		writeErr(w, 400, "missing id")
		return
	}
	metas, err := tr.MetaByIDs([]string{id})
	if err != nil || len(metas) == 0 {
		writeErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, trafficDTOs(metas)[0])
}

// getSettings returns the runtime app settings the UI toggles. The Brave API key
// is returned as a boolean presence flag (brave_key_set), never the value itself,
// so the UI can show "configured" without echoing the secret back.
func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.settingsPayload())
}

func (s *Server) settingsPayload() map[string]any {
	on, backend, braveKey, tavilyKey, proxy := s.m.WebSearch()
	pyStored, _, _ := s.m.pg.GetSetting(settingPythonInterp)
	return map[string]any{
		"traffic_capture":       s.m.TrafficEnabled(),
		"web_search_enabled":    on,
		"web_search_backend":    backend,
		"brave_key_set":         strings.TrimSpace(braveKey) != "",
		"tavily_key_set":        strings.TrimSpace(tavilyKey) != "",
		"web_search_proxy":      proxy,                       // dedicated egress proxy (http/https/socks5), empty = direct
		"global_proxy":          s.m.GlobalProxy(),           // global egress proxy: agent target traffic exits through it (as MITM upstream), empty = direct
		"python_interpreter":    strings.TrimSpace(pyStored), // user/auto-detected value (empty = detect at runtime)
		"workers":               s.m.Workers(),               // concurrent worker agents (default 3); applies to tasks started later
		"llm_record":            s.m.pg.GetBool("llm_record", false),
		"llm_record_body_bytes": s.m.pg.GetInt("llm_record_body_bytes", llmrec.DefaultBodyLimit),
		"llm_record_max_rows":   s.m.pg.GetInt("llm_record_max_rows", llmrec.DefaultMaxRows),
	}
}

// pgDetectPython re-runs interpreter detection, stores + returns it.
func (s *Server) pgDetectPython(w http.ResponseWriter, r *http.Request) {
	p := detectPython()
	if p == "" {
		writeErr(w, 404, "no python detected (neither python3 nor python on PATH)")
		return
	}
	if err := s.m.pg.SetSetting(settingPythonInterp, p); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"python_interpreter": p})
}

// putSettings applies a settings change. Toggling traffic_capture rebuilds the
// agents (applyLLM) so the new proxy/traffic-tools/prompt state takes hold — when
// off, agents get no proxy config, no traffic tools, and no proxy prompt content.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TrafficCapture *bool `json:"traffic_capture"`
		// Web search. WebSearchEnabled/Backend toggle the tool + backend; BraveKey/TavilyKey
		// are optional — omit (null) to leave a stored key untouched, send "" to clear.
		WebSearchEnabled *bool   `json:"web_search_enabled"`
		WebSearchBackend *string `json:"web_search_backend"`
		BraveKey         *string `json:"brave_search_api_key"`
		TavilyKey        *string `json:"tavily_search_api_key"`
		WebSearchProxy   *string `json:"web_search_proxy"`   // dedicated egress proxy (http/https/socks5); null = unchanged, "" = clear
		GlobalProxy      *string `json:"global_proxy"`       // global egress proxy (http/https/socks5); null = unchanged, "" = clear (direct)
		PythonInterp     *string `json:"python_interpreter"` // python interpreter path for the custom script tool
		Workers          *int    `json:"workers"`            // concurrent worker agents (>0); applies to tasks started later
		LLMRecord        *bool   `json:"llm_record"`
		LLMRecordBody    *int    `json:"llm_record_body_bytes"`
		LLMRecordMaxRows *int    `json:"llm_record_max_rows"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Bound total raw-capture storage as well as per-row size: a body limit and
	// a row limit are individually safe but their product can be unbounded.
	llmBodyLimit := llmrec.DefaultBodyLimit
	if v, ok, _ := s.m.pg.GetSetting("llm_record_body_bytes"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			llmBodyLimit = n
		}
	}
	llmMaxRows := llmrec.DefaultMaxRows
	if v, ok, _ := s.m.pg.GetSetting("llm_record_max_rows"); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			llmMaxRows = n
		}
	}
	if req.LLMRecordBody != nil {
		llmBodyLimit = *req.LLMRecordBody
	}
	if req.LLMRecordMaxRows != nil {
		llmMaxRows = *req.LLMRecordMaxRows
	}
	if int64(llmBodyLimit)*int64(llmMaxRows) > 512<<20 {
		writeErr(w, 400, "llm raw-capture budget exceeds 512 MiB; reduce body bytes or row retention")
		return
	}
	if req.Workers != nil {
		if err := s.m.SetWorkers(*req.Workers); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.GlobalProxy != nil {
		if err := s.m.SetGlobalProxy(*req.GlobalProxy); err != nil {
			writeErr(w, 400, err.Error()) // invalid proxy URL/scheme
			return
		}
	}
	if req.LLMRecordBody != nil {
		if *req.LLMRecordBody < llmrec.MinBodyLimit || *req.LLMRecordBody > llmrec.MaxBodyLimit {
			writeErr(w, 400, "llm_record_body_bytes must be between 1024 and 4194304")
			return
		}
		if err := s.m.pg.SetSetting("llm_record_body_bytes", strconv.Itoa(*req.LLMRecordBody)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.LLMRecordMaxRows != nil {
		if *req.LLMRecordMaxRows < llmrec.MinMaxRows || *req.LLMRecordMaxRows > llmrec.MaxMaxRows {
			writeErr(w, 400, "llm_record_max_rows must be between 1 and 100000")
			return
		}
		if err := s.m.pg.SetSetting("llm_record_max_rows", strconv.Itoa(*req.LLMRecordMaxRows)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if err := s.m.pg.PruneLLMRecords(*req.LLMRecordMaxRows); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.LLMRecord != nil {
		if err := s.m.pg.SetBool("llm_record", *req.LLMRecord); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.PythonInterp != nil {
		if err := s.m.pg.SetSetting(settingPythonInterp, strings.TrimSpace(*req.PythonInterp)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	changed := false
	if req.TrafficCapture != nil {
		if err := s.m.SetTrafficEnabled(*req.TrafficCapture); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if req.WebSearchEnabled != nil || req.WebSearchBackend != nil || req.BraveKey != nil || req.TavilyKey != nil || req.WebSearchProxy != nil {
		// Fill unspecified fields from current state so a partial PUT doesn't reset them.
		on, backend, _, _, _ := s.m.WebSearch()
		if req.WebSearchEnabled != nil {
			on = *req.WebSearchEnabled
		}
		if req.WebSearchBackend != nil {
			backend = *req.WebSearchBackend
		}
		if err := s.m.SetWebSearch(on, backend, req.BraveKey, req.TavilyKey, req.WebSearchProxy); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if changed {
		// rebuild agents so the new proxy/tools/prompt/web-search take hold (only if LLM configured).
		s.cfgMu.Lock()
		cfg, on := s.llmCfg, s.llmOn
		s.cfgMu.Unlock()
		if on {
			if err := s.applyLLM(cfg); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		}
	}
	writeJSON(w, 200, s.settingsPayload())
}

// testWebSearch runs a real "test" search with the given (or currently saved)
// backend/proxy/key to verify the config can actually reach a search backend —
// mirroring testLLM. Backend/proxy come from the request (so the form's unsaved
// edits are tested); empty API keys fall back to stored values so the user need
// not retype them. Always 200 with {ok, error?, count?, backend?}.
// egressProbes are plain-text IP-echo endpoints the proxy check tries in order
// until one answers with a valid IP. Relying on a single service is fragile — some
// are unreachable from restricted egress networks — so the check falls back across
// several rather than failing when the first one is unavailable.
var egressProbes = []string{
	"https://ifconfig.me/ip",
	"https://icanhazip.com",
	"https://api.ip.sb/ip",
	"https://api.ipify.org",
}

// testGlobalProxy verifies a global egress proxy works by fetching the egress IP through
// it (what a target would see — confirms the source IP is actually hidden). Tests the
// submitted proxy, or the saved one when blank; never persists.
func (s *Server) testGlobalProxy(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Proxy string `json:"global_proxy"`
	}
	_ = decode(r, &body)
	raw := strings.TrimSpace(body.Proxy)
	if raw == "" {
		raw = s.m.GlobalProxy()
	}
	if raw == "" {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "no proxy configured"})
		return
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5") {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "invalid proxy address (http/https/socks5 required)"})
		return
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyURL(u)
	client := &http.Client{Transport: tr}
	var lastErr string
	for _, probe := range egressProbes {
		ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, probe, nil)
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err.Error()
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
		resp.Body.Close()
		cancel()
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Sprintf("HTTP %d", resp.StatusCode)
			continue
		}
		ip := strings.TrimSpace(string(raw))
		if net.ParseIP(ip) == nil {
			lastErr = "returned a non-IP response"
			continue
		}
		writeJSON(w, 200, map[string]any{
			"ok":         true,
			"egress_ip":  ip,
			"latency_ms": time.Since(start).Milliseconds(),
		})
		return
	}
	if lastErr == "" {
		lastErr = "no usable detection endpoint"
	}
	writeJSON(w, 200, map[string]any{"ok": false, "error": lastErr})
}

func (s *Server) testWebSearch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Backend   string `json:"web_search_backend"`
		Proxy     string `json:"web_search_proxy"`
		BraveKey  string `json:"brave_search_api_key"`
		TavilyKey string `json:"tavily_search_api_key"`
	}
	// Empty body is fine — fall back entirely to the saved config below.
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, 400, err.Error())
		return
	}
	_, backend, storedBraveKey, storedTavilyKey, _ := s.m.WebSearch()
	if strings.TrimSpace(req.Backend) != "" {
		backend = req.Backend
	}
	// Proxy is taken from the form as-is (empty = direct), so testing reflects exactly
	// what's shown — including an intentional "clear proxy to test direct" before saving.
	proxy := strings.TrimSpace(req.Proxy)
	// API keys are secrets the form omits when already saved, so fall back to stored.
	braveKey := storedBraveKey
	if strings.TrimSpace(req.BraveKey) != "" {
		braveKey = req.BraveKey
	}
	tavilyKey := storedTavilyKey
	if strings.TrimSpace(req.TavilyKey) != "" {
		tavilyKey = req.TavilyKey
	}
	// Hard cap so a slow/blocked proxy can't hang the request.
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	results, err := actool.WebSearchProbe(ctx, actool.WebSearchConfig{Backend: backend, BraveAPIKey: braveKey, TavilyAPIKey: tavilyKey, Proxy: proxy}, "test", 3)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "backend": backend})
		return
	}
	if len(results) == 0 {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "search returned 0 results (possibly rate-limited or proxy unreachable)", "backend": backend})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(results), "backend": backend})
}

// chatTurnTimeout bounds a single main-agent steering turn so a network-stalled
// turn can't hang indefinitely (which would keep chatBusy set and block further
// human steering). On timeout the turn is cancelled and cleanly wound down.
const chatTurnTimeout = 5 * time.Minute

// chatLockFor returns the per-task serialization mutex, lazily created. Caller
// must hold s.chatMu.
func (s *Server) chatLockFor(id string) *sync.Mutex {
	m := s.chatLock[id]
	if m == nil {
		m = &sync.Mutex{}
		s.chatLock[id] = m
	}
	return m
}

func (s *Server) chat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	var req struct {
		Message string `json:"message"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Persist + broadcast the human turn so the main-agent orchestration session survives page
	// reloads and updates live: the conversation lives in the activity stream as
	// worker="mainagent" (the per-task activity table, replayed via SSE).
	s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "user", Summary: req.Message})
	if ma := s.mainAgentRef(); ma != nil {
		// Human steering takes priority: if a round is running, cancel it (preempt)
		// and let the new message take over — never reject for being "busy". The old
		// behavior returned 409 while busy, letting a round stuck on bad network shut
		// out the user's "pause/review" instructions. A per-task mutex serializes:
		// after preempting, wait for the old round's cleanup before taking over —
		// avoids racing its defers.
		s.chatMu.Lock()
		if c := s.chatCancel[t.ID]; c != nil {
			c()
		}
		lock := s.chatLockFor(t.ID)
		s.chatMu.Unlock()

		go func() {
			lock.Lock() // wait for the preempted round to release (its defer clears busy/cancel) before taking over
			defer lock.Unlock()

			// per-round timeout: on bad network / hung tools the round auto-wraps at the deadline, so chatBusy can't be held forever blocking later steering.
			ctx, cancel := context.WithTimeout(s.ctx, chatTurnTimeout)
			s.chatMu.Lock()
			s.chatBusy[t.ID] = true
			s.chatCancel[t.ID] = cancel
			s.chatMu.Unlock()
			defer func() {
				cancel()
				s.chatMu.Lock()
				delete(s.chatBusy, t.ID)
				delete(s.chatCancel, t.ID)
				s.chatMu.Unlock()
			}()

			// emit every step (thinking/tool_use/tool_result/text/result) so the main
			// agent session shows its work live, like worker/planner.
			emit := func(rec db.Activity) { s.engine.emitActivity(t, rec) }
			maTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
			var maHooks harness.HookRunner
			if t.Guard != nil {
				maHooks = t.Guard.Hooks()
			}
			if _, err := ma.Chat(ctx, maTaskID, s.m.Assets(), t.Store, t.Goal, req.Message, emit, t.Notify, maHooks); err != nil && ctx.Err() == nil {
				s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", IsError: true, Summary: "(main agent error: " + err.Error() + ")"})
			}
		}()
		writeJSON(w, 202, map[string]any{"status": "accepted", "mode": "llm"})
		return
	}
	reply := s.fallbackChat(t, req.Message)
	s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", Summary: reply})
	writeJSON(w, 200, map[string]any{"reply": reply, "mode": "rule"})
}

// stopChat aborts the in-flight main-agent turn for a task (manual stop button).
// Mirrors pgStopConversation: cancels only the current turn; planner/workers are
// unaffected and continue running. The user can send a new message immediately.
func (s *Server) stopChat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	s.chatMu.Lock()
	cancel := s.chatCancel[t.ID]
	s.chatMu.Unlock()
	if cancel == nil {
		writeJSON(w, 200, map[string]any{"status": "idle"})
		return
	}
	cancel()
	writeJSON(w, 200, map[string]any{"status": "stopping"})
}

// fallbackChat is the no-LLM human-steering handler: simple commands + a situation summary.
func (s *Server) fallbackChat(t *Task, msg string) string {
	m := strings.TrimSpace(msg)
	lower := strings.ToLower(m)
	switch {
	case strings.HasPrefix(lower, "intent"):
		text := strings.TrimSpace(strings.TrimPrefix(m, "intent"))
		_, _ = t.Store.AddIntent(map[string]any{"summary": text}, 9, nil, "human")
		return "injected one high-priority intent: " + text
	case strings.HasPrefix(lower, "hint"):
		text := strings.TrimSpace(strings.TrimPrefix(m, "hint"))
		_, _ = t.Store.AddNode(db.KindHint, map[string]any{"text": text}, 0, "active", "human", nil)
		return "hint recorded — the planner will read it next round: " + text
	default:
		assetCounts, _ := s.m.Assets().CountsByType()
		assets := 0
		for _, c := range assetCounts {
			assets += c
		}
		fnd, _ := t.Store.ListByKind(db.KindFinding, 1000)
		fr, _ := t.Store.Frontier(1000)
		return fmt.Sprintf("(rule mode — no LLM configured) current situation: %d assets, %d pending intents, %d confirmed findings.\nAvailable commands: \"intent ...\" to inject an intent, \"hint ...\" to leave the planner a hint.", assets, len(fr), len(fnd))
	}
}

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	findings, _ := t.Store.ListByKind(db.KindFinding, 1000) // pure findings only (facts are a separate KindFact — not part of the report)
	counts := map[string]int{}
	for _, ty := range []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint"} {
		ns, _ := s.m.Assets().QueryByType(ty, 100000, 0)
		if len(ns) > 0 {
			counts[ty] = len(ns)
		}
	}
	md := report.Markdown(report.Input{
		Title: t.Description, Goal: t.Goal, GeneratedAt: time.Now(),
		AssetCounts: counts, Findings: findings,
	})
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(md))
}

func (s *Server) getAudit(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	writeJSON(w, 200, map[string]any{"entries": t.Guard.Audit(), "attributions": t.Guard.Attributions()})
}

// gc is a no-op stub (GC not yet implemented in the new asset store).
func (s *Server) gc(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"removed": 0})
}

// --- utils ---

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func atoiDefault(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return d
}
