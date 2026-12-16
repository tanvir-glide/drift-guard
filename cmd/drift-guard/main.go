package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tanvir-glide/drift-guard/internal/audit"
	"github.com/tanvir-glide/drift-guard/internal/config"
	"github.com/tanvir-glide/drift-guard/internal/engine"
	"github.com/tanvir-glide/drift-guard/internal/monitor"
	"github.com/tanvir-glide/drift-guard/internal/resources"
)

const version = "0.4.0-m4"

func main() {
	os.Exit(run())
}

func run() int {
	configPath := flag.String("config", "configs/example.yaml", "path to the rulebook YAML")
	checkOnly := flag.Bool("check", false, "validate the rulebook and exit")
	debounce := flag.Duration("debounce", 500*time.Millisecond, "coalesce bursts of file changes within this window")
	interval := flag.Duration("interval", 5*time.Minute, "periodic full scan of every resource; 0 disables")
	auditPath := flag.String("audit", "audit.jsonl", "append-only audit log; one JSON object per line")
	showVersion := flag.Bool("version", false, "print version and exit")

	flag.Parse()

	if *showVersion {
		fmt.Println("drift-guard", version)

		return 0
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	rb, err := config.Load(*configPath)
	if err != nil {
		logger.Error("load rulebook", "error", err)

		return 1
	}

	if *checkOnly {
		logger.Info("rulebook is valid", "path", *configPath, "resources", len(rb.Resources))

		return 0
	}

	return serve(logger, rb, serveConfig{
		debounce:  *debounce,
		interval:  *interval,
		auditPath: *auditPath,
	})
}

type serveConfig struct {
	debounce  time.Duration
	interval  time.Duration
	auditPath string
}

func serve(logger *slog.Logger, rb *config.Rulebook, cfg serveConfig) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	auditLog, err := audit.Open(cfg.auditPath)
	if err != nil {
		logger.Error("open audit log", "error", err)

		return 1
	}
	defer auditLog.Close()

	registry := engine.NewRegistry(map[string]engine.Factory{
		config.TypeSSHConfig: resources.NewSSHConfig,
		config.TypePort:      resources.NewPort,
		config.TypeFirewall:  resources.NewFirewall,
	})

	built, skipped, err := registry.Build(rb)
	if err != nil {
		logger.Error("build resources", "error", err)

		return 1
	}

	for _, r := range skipped {
		logger.Warn("resource type not implemented yet, skipping", "id", r.ID, "type", r.Type)
	}

	safety := engine.NewSafety(logger, engine.SafetyConfig{})

	modes := make(map[string]string, len(rb.Resources))
	for _, r := range rb.Resources {
		modes[r.ID] = rb.EffectiveMode(r)
	}

	rec := engine.NewReconciler(logger, built, engine.Options{
		Modes:    modes,
		Interval: cfg.interval,
		Safety:   safety,
		AuditLog: auditLog,
	})

	// The daemon routes file events to resources; the reconciler only
	// knows IDs
	owners := rb.ResourceIDsByPath()
	paths := rb.WatchPaths()

	// An empty path list yields an idle watcher, so the event loop
	// below is the only lifecycle either way
	w, err := monitor.New(paths, cfg.debounce)
	if err != nil {
		logger.Error("start monitor", "error", err)

		return 1
	}

	runErr := make(chan error, 1)

	go func() { runErr <- w.Run(ctx) }()

	recDone := make(chan struct{})

	go func() {
		defer close(recDone)

		rec.Run(ctx)
	}()

	// Level-triggered: check everything once at startup, then on events
	// and timer ticks
	rec.EnqueueAll()

	for _, r := range rb.Resources {
		logger.Info("resource armed",
			"id", r.ID,
			"type", r.Type,
			"mode", modes[r.ID],
		)
	}

	logger.Info("daemon started",
		"version", version,
		"resources", len(built),
		"watching", paths,
		"interval", cfg.interval,
		"audit", cfg.auditPath,
	)

	for ev := range w.Events() {
		logger.Warn("change detected",
			"path", ev.Path,
			"op", ev.Op,
			"resources", owners[ev.Path],
		)

		for _, id := range owners[ev.Path] {
			rec.Enqueue(id)
		}
	}

	<-recDone

	err = <-runErr
	if err != nil {
		logger.Error("monitor stopped", "error", err)

		return 1
	}

	logger.Info("daemon stopped")

	return 0
}
