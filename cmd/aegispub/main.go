package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/eidolonlabs-ai/aegispub/internal/activitypub"
	"github.com/eidolonlabs-ai/aegispub/internal/api"
	"github.com/eidolonlabs-ai/aegispub/internal/auth"
	"github.com/eidolonlabs-ai/aegispub/internal/config"
	"github.com/eidolonlabs-ai/aegispub/internal/crypto"
	"github.com/eidolonlabs-ai/aegispub/internal/delivery"
	"github.com/eidolonlabs-ai/aegispub/internal/governance"
	"github.com/eidolonlabs-ai/aegispub/internal/importer/gotosocial"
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
	case "version":
		fmt.Println("aegispub " + config.Version)
	default:
		fmt.Fprintf(os.Stderr, "usage: aegispub [serve | migrate gotosocial --source-dsn ... | version]\n")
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

	sealer, err := crypto.NewSealer(cfg.MasterKey)
	if err != nil {
		tel.Logger.Error("sealer init failed", slog.Any("error", err))
		os.Exit(1)
	}

	authn := auth.NewAuthenticator(st, cfg.AdminAPIKey, cfg.OIDCIssuers, nil)
	gov := governance.NewEngine(st, cfg, sealer, tel)
	whDisp := webhooks.NewDispatcher(st, cfg, sealer, tel)
	apSvc := activitypub.NewService(st, cfg, sealer, gov, whDisp, tel)
	delivWorker := delivery.NewWorker(st, cfg, sealer, tel)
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

	// Background queues: outbound ActivityPub delivery, inbound activity processing, webhooks.
	go delivWorker.RunLoop(ctx)
	go apSvc.RunInboxLoop(ctx)
	go whDisp.RunLoop(ctx)
	go func() {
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
	}()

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
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutCancel()
	_ = httpSrv.Shutdown(shutCtx)
}

func runMigrate(args []string) {
	if len(args) < 1 || args[0] != "gotosocial" {
		fmt.Fprintf(os.Stderr, "usage: aegispub migrate gotosocial --source-dsn <postgres-dsn> [--default-sponsor-id <id>]\n")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("gotosocial", flag.ExitOnError)
	sourceDSN := fs.String("source-dsn", "", "GoToSocial PostgreSQL or SQLite connection string")
	storageDir := fs.String("storage-dir", "", "Optional path to GoToSocial local storage directory (for migrating avatar images)")
	defaultSponsor := fs.String("default-sponsor-id", "sponsor-gotosocial-import", "Default sponsor ID for imported agent/bot accounts")
	_ = fs.Parse(args[1:])

	if *sourceDSN == "" {
		fmt.Fprintln(os.Stderr, "--source-dsn is required")
		os.Exit(2)
	}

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

	rep, err := gotosocial.Import(ctx, *sourceDSN, st, cfg, sealer, gotosocial.Options{
		DefaultSponsorID: *defaultSponsor,
		StorageDir:       *storageDir,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "migration failed: %v\n", err)
		os.Exit(1)
	}
	out, _ := json.MarshalIndent(rep, "", "  ")
	fmt.Println(string(out))
}
