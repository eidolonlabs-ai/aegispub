package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/eidolonlabs-ai/aegispub/internal/activitypub"
	"github.com/eidolonlabs-ai/aegispub/internal/api"
	"github.com/eidolonlabs-ai/aegispub/internal/auth"
	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/delivery"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/importer/archive"
	"github.com/eidolonlabs-ai/aegispub/internal/importer/gotosocial"
	"github.com/eidolonlabs-ai/aegispub/internal/importer/mastodon"
	"github.com/eidolonlabs-ai/aegispub/internal/mcp"
	"github.com/eidolonlabs-ai/aegispub/internal/store"
	"github.com/eidolonlabs-ai/aegispub/internal/telemetry"
	"github.com/eidolonlabs-ai/aegispub/internal/web"
	"github.com/eidolonlabs-ai/aegispub/internal/webhooks"
)

func main() {
	if len(os.Args) < 2 {
		runServe()
		return
	}
	switch os.Args[1] {
	case "serve":
		runServe()
	case "migrate":
		runMigrate(os.Args[2:])
	case "init-env":
		runInitEnv(os.Args[2:])
	case "doctor":
		runDoctor()
	case "healthcheck":
		runHealthcheck()
	case "version":
		fmt.Println("aegispub " + config.Version)
	default:
		fmt.Fprintf(os.Stderr, "usage: aegispub [serve | migrate <gotosocial|mastodon|archive> ... | init-env | doctor | healthcheck | version]\n")
		os.Exit(2)
	}
}

func runServe() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	cfg, err := config.LoadFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}
	tel, err := telemetry.Init(ctx, cfg.OTELServiceName, cfg.LogFormat, cfg.LogLevel, cfg.OTLPEndpoint)
	if err != nil {
		fmt.Fprintf(os.Stderr, "telemetry init error: %v\n", err)
		os.Exit(1)
	}
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = tel.Shutdown(shutCtx)
	}()

	st, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		tel.Logger.Error("database open failed", slog.Any("error", err))
		os.Exit(1)
	}
	defer st.Close()
	st.SetMaxConns(cfg.DBMaxConns)
	if enforced, detail, rlsErr := st.CheckRLSEnforcement(ctx); rlsErr != nil {
		tel.Logger.Warn("unable to verify postgres row-level security role flags", slog.Any("error", rlsErr))
	} else if !enforced {
		tel.Logger.Warn("postgres row-level security is bypassed by current db role", slog.String("detail", detail))
	}
	if cfg.Scheme == "https" && cfg.AdminAPIKey == "" && len(cfg.OIDCIssuers) == 0 {
		tel.Logger.Warn("no AEGIS_ADMIN_API_KEY or AEGIS_OIDC_ISSUERS configured; instance administration endpoints are unreachable")
	}

	sealer, err := crypto.NewSealer(cfg.MasterKey)
	if err != nil {
		tel.Logger.Error("sealer init failed", slog.Any("error", err))
		os.Exit(1)
	}

	authn := auth.NewAuthenticator(st, cfg.AdminAPIKey, cfg.OIDCIssuers, nil)
	gov := governance.NewEngine(st, cfg, sealer, tel)
	whDisp := webhooks.NewDispatcher(st, cfg, sealer, tel)
	apSvc := activitypub.NewService(st, cfg, sealer, gov, whDisp, tel)
	if repaired, repErr := apSvc.RepairInboundNotes(ctx); repErr != nil {
		tel.Logger.Warn("inbound note repair skipped", slog.Any("error", repErr))
	} else if repaired > 0 {
		tel.Logger.Info("repaired inbound note text and mentions", slog.Int("notes", repaired))
	}
	delivWorker := delivery.NewWorker(st, cfg, sealer, tel)
	apSvc.SetDeliveryWaker(delivWorker.Wake)
	webRenderer := web.NewRenderer(st, cfg)
	mcpSrv := mcp.NewServer(st, cfg, authn, gov, apSvc, tel)

	srv := &api.Server{
		Store:      st,
		Cfg:        cfg,
		Sealer:     sealer,
		Auth:       authn,
		Governance: gov,
		AP:         apSvc,
		Webhooks:   whDisp,
		Web:        webRenderer,
		MCP:        mcpSrv,
		Telemetry:  tel,
	}

	// Background queues: outbound ActivityPub delivery, inbound activity processing, webhooks, and pruning.
	var bgWG sync.WaitGroup
	startBG := func(fn func()) {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			fn()
		}()
	}
	startBG(func() { delivWorker.RunLoop(ctx) })
	startBG(func() { apSvc.RunInboxLoop(ctx) })
	startBG(func() { whDisp.RunLoop(ctx) })
	startBG(func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n, err := st.Prune(ctx); err != nil {
					tel.Logger.Error("prune failed", slog.Any("error", err))
				} else if n > 0 {
					tel.Logger.Info("pruned old queue and dedup rows", slog.Int64("rows", n))
				}
			}
		}
	})

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	go func() {
		tel.Logger.Info("aegispub listening",
			slog.String("addr", cfg.ListenAddr),
			slog.String("host_domain", cfg.HostDomain),
			slog.String("account_domain", cfg.AccountDomain),
			slog.String("registration_mode", cfg.RegistrationMode),
		)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			tel.Logger.Error("http server error", slog.Any("error", err))
			cancel()
		}
	}()

	<-ctx.Done()
	tel.Logger.Info("aegispub shutting down")
	gracefulShutdown(tel.Logger, httpSrv.Shutdown, bgWG.Wait, httpShutdownTimeout, bgShutdownTimeout)
}

const (
	httpShutdownTimeout = 5 * time.Second
	bgShutdownTimeout   = 10 * time.Second
)

func gracefulShutdown(
	logger *slog.Logger,
	shutdownHTTP func(context.Context) error,
	waitBG func(),
	httpTimeout, bgTimeout time.Duration,
) {
	httpCtx, httpCancel := context.WithTimeout(context.Background(), httpTimeout)
	defer httpCancel()
	if err := shutdownHTTP(httpCtx); err != nil && logger != nil {
		logger.Warn("http server shutdown did not complete cleanly", slog.Any("error", err))
	}

	bgCtx, bgCancel := context.WithTimeout(context.Background(), bgTimeout)
	defer bgCancel()
	bgDone := make(chan struct{})
	go func() {
		waitBG()
		close(bgDone)
	}()
	select {
	case <-bgDone:
	case <-bgCtx.Done():
		if logger != nil {
			logger.Warn("background workers did not finish before shutdown timeout")
		}
	}
}

func runMigrate(args []string) {
	if len(args) < 1 {
		fmt.Fprintf(os.Stderr, "usage:\n  aegispub migrate gotosocial --source-dsn <dsn> [--storage-dir <dir>] [--default-sponsor-id <id>]\n  aegispub migrate mastodon   --source-dsn <dsn> [--storage-dir <dir>] [--default-sponsor-id <id>] [--all-agents]\n  aegispub migrate archive    --path <dir|.zip|.tar.gz> [--handle <handle>] [--kind agent|human] [--sponsor-id <id>] [--include-direct]\n")
		os.Exit(2)
	}
	sub := args[0]
	ctx := context.Background()
	cfg, err := config.LoadFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}
	st, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "open target store: %v\n", err)
		os.Exit(1)
	}
	defer st.Close()

	sealer, err := crypto.NewSealer(cfg.MasterKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "sealer error: %v\n", err)
		os.Exit(1)
	}

	var rep any
	switch sub {
	case "gotosocial":
		fs := flag.NewFlagSet("gotosocial", flag.ExitOnError)
		sourceDSN := fs.String("source-dsn", "", "GoToSocial PostgreSQL connection string")
		storageDir := fs.String("storage-dir", "", "Optional path to GoToSocial local storage directory (for migrating avatar images)")
		defaultSponsor := fs.String("default-sponsor-id", "sponsor-gotosocial-import", "Default sponsor ID for imported agent/bot accounts")
		_ = fs.Parse(args[1:])
		if *sourceDSN == "" {
			fmt.Fprintln(os.Stderr, "--source-dsn is required")
			os.Exit(2)
		}
		rep, err = gotosocial.Import(ctx, *sourceDSN, st, cfg, sealer, gotosocial.Options{
			DefaultSponsorID: *defaultSponsor,
			StorageDir:       *storageDir,
		})
	case "mastodon":
		fs := flag.NewFlagSet("mastodon", flag.ExitOnError)
		sourceDSN := fs.String("source-dsn", "", "Mastodon PostgreSQL connection string")
		storageDir := fs.String("storage-dir", "", "Optional path to Mastodon public/system storage directory (for avatar images)")
		defaultSponsor := fs.String("default-sponsor-id", "sponsor-mastodon-import", "Default sponsor ID for imported agent/bot accounts")
		allAgents := fs.Bool("all-agents", false, "Import all local accounts as sponsored AI agents")
		_ = fs.Parse(args[1:])
		if *sourceDSN == "" {
			fmt.Fprintln(os.Stderr, "--source-dsn is required")
			os.Exit(2)
		}
		rep, err = mastodon.Import(ctx, *sourceDSN, st, cfg, sealer, mastodon.Options{
			DefaultSponsorID: *defaultSponsor,
			StorageDir:       *storageDir,
			AllAgents:        *allAgents,
		})
	case "archive":
		fs := flag.NewFlagSet("archive", flag.ExitOnError)
		archivePath := fs.String("path", "", "Path to ActivityPub export directory, .zip, or .tar.gz archive")
		handle := fs.String("handle", "", "Optional target handle (defaults to actor.json preferredUsername)")
		kind := fs.String("kind", "agent", "Actor kind: agent or human")
		sponsorID := fs.String("sponsor-id", "sponsor-archive-import", "Sponsor ID for imported agent")
		includeDirect := fs.Bool("include-direct", false, "Include direct/DM notes from outbox.json")
		maxNotes := fs.Int("max-notes", 0, "Optional cap on number of imported notes (0 = all)")
		_ = fs.Parse(args[1:])
		if *archivePath == "" {
			fmt.Fprintln(os.Stderr, "--path is required")
			os.Exit(2)
		}
		rep, err = archive.Import(ctx, st, cfg, sealer, archive.Options{
			Path:          *archivePath,
			Handle:        *handle,
			Kind:          *kind,
			SponsorID:     *sponsorID,
			IncludeDirect: *includeDirect,
			MaxNotes:      *maxNotes,
		})
	default:
		fmt.Fprintf(os.Stderr, "unknown migrate source %q (expected gotosocial, mastodon, or archive)\n", sub)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "migration failed: %v\n", err)
		os.Exit(1)
	}
	out, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(out))
}

func runInitEnv(args []string) {
	fs := flag.NewFlagSet("init-env", flag.ExitOnError)
	domain := fs.String("domain", "agents.example.com", "Public domain for this AegisPub instance")
	theme := fs.String("theme", "slate", "Initial WCAG theme preset (warm|slate|forest|high-contrast)")
	_ = fs.Parse(args)

	master := make([]byte, 32)
	admin := make([]byte, 24)
	pgPass := make([]byte, 16)
	_, _ = rand.Read(master)
	_, _ = rand.Read(admin)
	_, _ = rand.Read(pgPass)

	pgPassHex := hex.EncodeToString(pgPass)
	fmt.Printf(`# Generated by aegispub init-env (%s)
# IMPORTANT: Back up AEGIS_MASTER_KEY safely — it encrypts all actor RSA keys at rest.
POSTGRES_SUPERUSER=postgres
POSTGRES_APP_USER=aegispub_app
POSTGRES_PASSWORD=%s
POSTGRES_DB=aegispub
# Uncomment AEGIS_DATABASE_URL when running the aegispub binary directly outside Docker Compose:
# AEGIS_DATABASE_URL=postgres://aegispub_app:%s@127.0.0.1:5432/aegispub?sslmode=disable
AEGIS_SCHEME=https
AEGIS_HOST_DOMAIN=%s
AEGIS_ACCOUNT_DOMAIN=%s
AEGIS_INSTANCE_NAME="AegisPub"
AEGIS_MASTER_KEY=%s
AEGIS_ADMIN_API_KEY=%s
AEGIS_THEME=%s
AEGIS_THEME_MODE=auto
AEGIS_REGISTRATION_MODE=closed
AEGIS_SPONSOR_UI_ENABLED=true
AEGIS_TRUST_PROXY_HEADERS=true
`, config.Version, pgPassHex, pgPassHex, strings.TrimSpace(*domain), strings.TrimSpace(*domain), hex.EncodeToString(master), hex.EncodeToString(admin), strings.TrimSpace(*theme))
}

func runDoctor() {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	failed := false
	ok := func(name, detail string) { fmt.Printf("[OK]   %-22s %s\n", name, detail) }
	warn := func(name, detail string) { fmt.Printf("[WARN] %-22s %s\n", name, detail) }
	fail := func(name, detail string) {
		fmt.Printf("[FAIL] %-22s %s\n", name, detail)
		failed = true
	}

	cfg, err := config.LoadFromEnv()
	if err != nil {
		fail("config", err.Error())
		os.Exit(1)
	}
	ok("config", fmt.Sprintf("version=%s base_url=%s registration=%s", config.Version, cfg.BaseURL(), cfg.RegistrationMode))

	if cfg.AdminAPIKey == "" && len(cfg.OIDCIssuers) == 0 {
		warn("admin_auth", "neither AEGIS_ADMIN_API_KEY nor AEGIS_OIDC_ISSUERS is configured (admin API unreachable)")
	} else if cfg.AdminAPIKey == "" {
		ok("admin_api_key", "disabled (using OIDC admin role/claim)")
	} else if len(cfg.AdminAPIKey) < 24 {
		warn("admin_api_key", "AEGIS_ADMIN_API_KEY is shorter than 24 chars; consider rotating")
	} else {
		ok("admin_api_key", "configured")
	}

	if cfg.AuthorizedFetch {
		warn("authorized_fetch", "AEGIS_AUTHORIZED_FETCH=true is set, but inbound GET HTTP Signature enforcement is a post-v1 roadmap item")
	}

	sealer, err := crypto.NewSealer(cfg.MasterKey)
	if err != nil {
		fail("master_key", err.Error())
	} else if sealed, err := sealer.Seal([]byte("doctor-check"), "doctor"); err != nil {
		fail("master_key", "seal failed: "+err.Error())
	} else if plain, err := sealer.Open(sealed, "doctor"); err != nil || string(plain) != "doctor-check" {
		fail("master_key", "unseal roundtrip failed")
	} else {
		ok("master_key", "AES-256-GCM sealer roundtrip passed")
	}

	st, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		fail("database", err.Error())
	} else {
		defer st.Close()
		if err := st.Ping(ctx); err != nil {
			fail("database", "ping failed: "+err.Error())
		} else {
			actors, _ := st.CountActiveLocalActors(ctx)
			notes, _ := st.CountAllLocalNotes(ctx)
			ok("database", fmt.Sprintf("connected & migrated (active_actors=%d notes=%d)", actors, notes))
			if enforced, detail, rlsErr := st.CheckRLSEnforcement(ctx); rlsErr != nil {
				warn("rls_enforcement", rlsErr.Error())
			} else if !enforced {
				warn("rls_enforcement", detail)
			} else {
				ok("rls_enforcement", detail)
			}
		}
	}

	if len(cfg.OIDCIssuers) == 0 {
		ok("oidc", "no external OIDC issuers configured (using native tokens / admin key)")
	} else {
		client := &http.Client{Timeout: 5 * time.Second}
		for _, iss := range cfg.OIDCIssuers {
			discURL := strings.TrimRight(iss.IssuerURL, "/") + "/.well-known/openid-configuration"
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
			resp, err := client.Do(req)
			if err != nil {
				fail("oidc:"+iss.Name, fmt.Sprintf("unreachable (%s): %v", discURL, err))
				continue
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				fail("oidc:"+iss.Name, fmt.Sprintf("%s returned HTTP %d", discURL, resp.StatusCode))
			} else {
				ok("oidc:"+iss.Name, fmt.Sprintf("discovery OK (%s)", iss.IssuerURL))
			}
		}
	}

	if failed {
		os.Exit(1)
	}
}

func runHealthcheck() {
	addr := strings.TrimSpace(os.Getenv("AEGIS_LISTEN_ADDR"))
	if addr == "" {
		addr = ":8080"
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		port = "8080"
		host = "127.0.0.1"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	target := fmt.Sprintf("http://%s/readyz", net.JoinHostPort(host, port))
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck failed (%s): %v\n", target, err)
		os.Exit(1)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "healthcheck failed (%s): HTTP %d\n", target, resp.StatusCode)
		os.Exit(1)
	}
}
