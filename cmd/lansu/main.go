// Command lansu runs the LANSU backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"encoding/json"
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

	"lansu/agent"
	"lansu/apitest"
	"lansu/capture"
	"lansu/config"
	"lansu/db"
	"lansu/mobile"
	"lansu/recon"
	"lansu/research"
	"lansu/selfupdate"
	"lansu/server"
	"lansu/tsecbench"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

const banner = "\n    L A N S U\n"

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI 智能安全工作空间")
	fmt.Printf("  版本 %s  ·  %s/%s  ·  %s  ·  监听 %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main only maps run's result onto the process exit code. The exit code is part
// of the update protocol — the supervising start script reads it to decide
// whether to relaunch us (see selfupdate.ExitRestart) — so the body has to live
// in a function that can *return* rather than os.Exit past its own defers.
func main() {
	os.Exit(run())
}

func run() int {
	var (
		addr             = flag.String("addr", ":8787", "HTTP listen address")
		benchmark        = flag.Bool("tsecbench", false, "Automatically run the TSecBench OpenAPI benchmark using runtime credentials")
		agentPreset      = flag.String("agent-preset", "", "Apply a packaged Agent role preset once per content version before accepting work")
		apiTestMCP       = flag.Bool("apitest-mcp", false, "Run embedded APITest stdio server without starting the application")
		apiTestProbe     = flag.Bool("probe-apitest", false, "Read-only APITest initialize and tools/list probe")
		serviceRecord    = flag.Bool("research-service-record", false, "Native task-owned service journal broker")
		authRequest      = flag.Bool("auth-request", false, "Task-owned identity request broker without starting the application")
		researchSources  = flag.Bool("extract-research-sources", false, "Export archived helper sources without executing them")
		researchHelper   = flag.String("research-helper", "", "Run compiled offline signing or literal-loopback fixture helper without starting the application")
		androidAnalyze   = flag.Bool("android-analyze", false, "Run embedded APK/DEX analysis over JSON stdin/stdout without starting the application")
		androidConfigure = flag.Bool("configure-android", false, "Register embedded Android analysis tools without starting tasks")
		wxPackageWorker  = flag.Bool("wxapkg-worker", false, "Unpack operator-supplied wxapkg bytes from stdin; emit ZIP to stdout")
		wxPackageAppID   = flag.String("wxapkg-appid", "", "AppID for encrypted wxapkg input")
		wxPackageRestore = flag.Bool("wxapkg-restore", false, "Statically reconstruct supported wxapkg resources")
		dataDir          = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		reconService     = flag.String("recon-mcp", "", "Run embedded assetx or cehui stdio MCP without starting the application")
		reconConfigure   = flag.Bool("configure-recon", false, "Register configured recon MCPs without starting tasks")
		reconProbe       = flag.Bool("probe-recon", false, "Probe recon MCP handshakes and read-only status; no target searches")
		captureProbe     = flag.Bool("capture-probe", false, "Check compiled capture backends and local dependencies without opening the application database or starting capture")
		proxy            = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty selects a loopback port when capture is enabled)")
	)
	flag.Parse()
	if *wxPackageWorker {
		if err := server.RunWXPackageWorker(*wxPackageAppID, *wxPackageRestore, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if *researchSources {
		path, err := research.ExtractSources(*dataDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		json.NewEncoder(os.Stdout).Encode(map[string]any{"path": path, "executed": false})
		return 0
	}
	if *apiTestMCP {
		if err := apitest.Run(context.Background(), *dataDir, os.Stdin, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if *apiTestProbe {
		executable, _ := os.Executable()
		entries, err := server.ProbeAPITest(context.Background(), *dataDir, executable)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		json.NewEncoder(os.Stdout).Encode(entries)
		return 0
	}
	if *serviceRecord {
		if err := server.RunResearchServiceRecord(context.Background(), *dataDir, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if *authRequest {
		if err := server.RunIdentityRequestBroker(context.Background(), *dataDir, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "身份引用请求未完成，业务结果未知或身份需复核；未自动重试")
			return 1
		}
		return 0
	}
	if *researchHelper != "" {
		if err := research.RunHelper(context.Background(), *researchHelper, os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if *androidAnalyze {
		if err := mobile.RunWorker(context.Background(), os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if *androidConfigure {
		dsn, _, err := db.DSN()
		if err != nil {
			log.Print("Android database configuration unavailable")
			return 1
		}
		pg, err := db.Open(dsn)
		if err != nil {
			log.Print("Android database unavailable")
			return 1
		}
		defer pg.Close()
		if err = server.ConfigureAndroidTools(pg); err != nil {
			log.Print(err)
			return 1
		}
		fmt.Println("Registered 5 embedded Android analysis tools and role skill bindings; no tasks started.")
		return 0
	}
	if *reconService != "" {
		if err := recon.Run(context.Background(), *dataDir, *reconService, os.Stdin, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "[recon]", err)
			return 1
		}
		return 0
	}
	if *reconConfigure || *reconProbe {
		executable, _ := os.Executable()
		var reconCache *db.DB
		if *reconConfigure {
			dsn, _, err := db.DSN()
			if err != nil {
				log.Print("recon database configuration unavailable")
				return 1
			}
			pg, err := db.Open(dsn)
			if err != nil {
				log.Print("recon database unavailable")
				return 1
			}
			defer pg.Close()
			reconCache = pg
			if err = server.ConfigureReconSources(pg, *dataDir, executable, true); err != nil {
				log.Print(err)
				return 1
			}
		}
		if *reconProbe {
			results, err := server.ProbeReconSources(context.Background(), *dataDir, executable, true, reconCache)
			if err != nil {
				log.Print(err)
				return 1
			}
			json.NewEncoder(os.Stdout).Encode(results)
			for _, result := range results {
				if !result.Connected || result.AccountCheck == "failed" {
					return 1
				}
			}
		}
		return 0
	}
	if *captureProbe {
		directory, err := os.MkdirTemp("", "lansu-capture-probe-")
		if err != nil {
			log.Print(err)
			return 1
		}
		defer os.RemoveAll(directory)
		engine, err := capture.Open(directory, nil)
		if err != nil {
			log.Print(err)
			return 1
		}
		defer engine.Close()
		info := engine.RuntimeInfo(true)
		if interfaces, ok := info["interfaces"]; ok {
			raw, _ := json.Marshal(interfaces)
			var values []any
			json.Unmarshal(raw, &values)
			info["interface_count"] = len(values)
		}
		delete(info, "interfaces")
		delete(info, "device_recovery")
		if err = json.NewEncoder(os.Stdout).Encode(info); err != nil {
			log.Print(err)
			return 1
		}
		return 0
	}

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version
	var benchmarkConfig tsecbench.Config
	if *benchmark {
		var err error
		benchmarkConfig, err = tsecbench.ConfigFromEnv(*dataDir)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}

	printBanner(*addr)

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// Self-update bootstrap: swap in a staged binary, or count a post-swap boot
	// attempt and roll back if the new build keeps dying. Must run before we open
	// the stores or bind a port — this may end with "exit and let the start script
	// relaunch me", and there is no point paying for either first.
	action, upState := selfupdate.Bootstrap()
	server.SetBootUpdateState(upState)
	if action == selfupdate.Restart {
		return selfupdate.ExitRestart
	}

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" — resolved against the CWD — is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] 配置文件: %s", cfgPath)
	} else {
		log.Printf("[config] 配置文件: %s (不存在 — 将仅尝试环境变量 LANSU_PG_DSN)", cfgPath)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()
	if *benchmark {
		if err := server.ConfigureTsecbenchStore(mgr.PG()); err != nil {
			log.Printf("[tsecbench] bootstrap failed: %v", err)
			return 2
		}
	}

	// Surviving this long means a freshly swapped-in build actually works, so drop
	// the upgrade marker and stop counting attempts. Until it fires, every boot
	// increments the count and a build that keeps dying gets rolled back.
	settle := time.AfterFunc(selfupdate.SettleDelay, selfupdate.Settle)
	defer settle.Stop()

	skillDir := config.SkillDir()
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf("[config] skill 目录: %s", skillDir)
	keyDir := strings.TrimSpace(os.Getenv("LANSU_KEY_DIR"))
	if keyDir == "" {
		keyDir = config.BaseDir()
	}
	srv := server.New(ctx, mgr, skillDir, *dataDir, keyDir)
	defer srv.Close()
	if *agentPreset != "" {
		if err := srv.ApplyAgentPreset(*agentPreset); err != nil {
			log.Printf("[agents] packaged preset failed: %v", err)
			return 2
		}
	}
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("LANSU %s backend listening on %s (data=%s, workers=%d)", version, *addr, *dataDir, mgr.Workers())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	// Two ways out: a signal (normal stop → exit 0, the start script stops looping)
	// or a staged update / rollback (→ exit 75, the script relaunches us and the
	// bootstrap above installs the new build).
	var benchmarkDone chan error
	if *benchmark {
		benchmarkDone = make(chan error, 1)
		go func() { benchmarkDone <- srv.RunTsecbench(ctx, benchmarkConfig) }()
	}
	code := 0
	select {
	case <-ctx.Done():
	case err := <-benchmarkDone:
		benchmarkDone = nil // this result has already been consumed
		if err != nil && ctx.Err() == nil {
			log.Printf("[tsecbench] stopped: %v", err)
			code = 1
		}
		shutdown(agent.AbortShutdown)
	case <-server.RestartRequested():
		code = selfupdate.ExitRestart
		shutdown(agent.AbortShutdown)
	}
	// Every exit path, including a requested restart, cancels and joins the
	// benchmark before its database and server are closed by the deferred calls.
	shutdown(agent.AbortShutdown)
	if benchmarkDone != nil {
		select {
		case <-benchmarkDone:
		case <-time.After(25 * time.Second):
			log.Print("[tsecbench] cleanup deadline exceeded")
		}
	}

	log.Println("shutting down...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	return code
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}
