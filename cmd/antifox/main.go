// Command antifox runs the AntiFox backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"antifox/config"
	"antifox/security/policy"
	"antifox/selfupdate"
	"antifox/server"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

const banner = `
   _   _  _ _____ ___ ___ _____  __
  /_\ | \| |_   _|_ _| __/ _ \ \/ /
 / _ \| .  | | |  | || _| (_) >  <
/_/ \_\_|\_| |_| |___|_| \___/_/\_\
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI Autonomous Penetration Testing System")
	fmt.Printf("  version %s  ·  %s/%s  ·  %s  ·  listening on %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main is a thin wrapper so run()'s defers execute before os.Exit — needed because the
// one-click update protocol communicates "relaunch me" to the supervisor via an exit code.
func main() { os.Exit(run()) }

func run() int {
	if err := policy.IsolateCredentials(); err != nil {
		fmt.Fprintf(os.Stderr, "credential isolation failed: %v\n", err)
		return 1
	}

	// One-click update bootstrap: must run before opening any port or DB. On a staged
	// upgrade it swaps the binary and returns Restart (we exit 75; the supervisor relaunches
	// us). Smoke-test child processes short-circuit via ANTIFOX_SELFUPDATE_SMOKE.
	action, upState := selfupdate.Bootstrap()
	server.SetBootUpdateState(upState)
	if action == selfupdate.Restart {
		return selfupdate.ExitRestart
	}
	server.BuildVersion = version // hand the build version to the server (health + update check)

	var (
		addr    = flag.String("addr", ":8787", "HTTP listen address")
		dataDir = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy   = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
	)
	flag.Parse()

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" — resolved against the CWD — is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] config file: %s", cfgPath)
	} else {
		log.Printf("[config] config file: %s (absent — will only try the ANTIFOX_PG_DSN env var)", cfgPath)
	}

	// Data-dir persistence guard: when dataDir lands in /tmp or the system temp
	// dir, a reboot wipes it — traffic/reports/transcripts silently lost. The DB
	// is separate (persistent), but file data must live on a persistent volume.
	// Warn loudly so working data isn't left in a temp dir.
	if abs, _ := filepath.Abs(*dataDir); abs != "" {
		if abs == "/tmp" || strings.HasPrefix(abs, "/tmp/") || strings.HasPrefix(abs, os.TempDir()) {
			log.Printf("⚠️  [data] dataDir=%s is inside a temp directory — a reboot wipes it (traffic/reports/transcripts all lost)! Point -data at a persistent directory, e.g. ~/antifox-data or /opt/antifox/data.", abs)
		}
	}

	// Use an explicit signal channel instead of signal.NotifyContext so Engine.Shutdown
	// can cancel task exec contexts with the named AbortShutdown cause before the
	// root context is cancelled (a parent cancellation would otherwise win the race
	// and lose the cause).
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Printf("open stores: %v", err)
		return 1
	}
	defer mgr.Close()

	// Default skillDir to <dataDir>/skills so bundled skills materialize into the
	// writable, persistent data volume (portable across cloud / on-prem deploys).
	skillDir := config.SkillDir(filepath.Join(*dataDir, "skills"))
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf("[config] skill dir: %s", skillDir)
	srv := server.New(ctx, mgr, skillDir, *dataDir)
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("AntiFox %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	// Confirm a just-applied update once we've stayed up long enough (clears the upgrade
	// marker so the next boot doesn't count a failed attempt / roll back). No-op otherwise.
	settleTimer := time.AfterFunc(selfupdate.SettleDelay, selfupdate.Settle)
	defer settleTimer.Stop()

	code := 0
	select {
	case <-sigCh:
		log.Println("shutting down...")
	case <-server.RestartRequested():
		log.Println("restart requested (update or data reset), exiting 75...")
		code = selfupdate.ExitRestart
	}
	// Gracefully drain engine runs before mgr.Close closes the DB. This must run
	// before cancel() so task exec contexts receive the named AbortShutdown cause.
	engineShutdownCtx, cancelEngine := context.WithTimeout(context.Background(), 10*time.Second)
	if eng := srv.Engine(); eng != nil {
		eng.Shutdown(engineShutdownCtx)
	}
	cancelEngine()
	cancel()
	httpShutdownCtx, cancelHTTP := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelHTTP()
	_ = httpSrv.Shutdown(httpShutdownCtx)
	return code
}
