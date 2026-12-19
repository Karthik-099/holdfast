// Command holdfast-server is the Holdfast control plane.
//
//	holdfast-server [serve]          run migrations, then serve the API, UI and background workers
//	holdfast-server migrate          apply database migrations and exit (Kubernetes Job / init container)
//	holdfast-server migrate --dry-run  list pending migrations (name + SHA-256) without applying them
//	holdfast-server intel sync       fetch every threat intel source now and exit
//	holdfast-server config print     show the effective configuration, secrets redacted
//	holdfast-server config env       list every supported environment variable
//	holdfast-server config validate  check configuration and exit
//	holdfast-server version
//
// Configuration: HOLDFAST_CONFIG=/path/config.yaml and/or HOLDFAST_* environment variables (see `config env`).
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/db"
	"github.com/Karthik-099/holdfast/internal/server"
	"github.com/Karthik-099/holdfast/pkg/version"
)

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		args = []string{"serve"}
	}
	if err := run(args); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	switch strings.Join(args, " ") {
	case "version":
		fmt.Printf("holdfast-server %s (%s)\n", version.Version, version.Commit)
		return nil
	case "config env":
		fmt.Println(strings.Join(config.EnvKeys(config.DefaultServer()), "\n"))
		fmt.Println("\nAny variable also accepts <NAME>_FILE=/path to read the value from a file.")
		return nil
	}
	cfg, err := config.Load(config.DefaultServer())
	if err != nil {
		return err
	}
	switch strings.Join(args, " ") {
	case "config validate":
		fmt.Println("configuration OK")
		return nil
	case "config print":
		fmt.Print(config.Redacted(cfg))
		return nil
	case "migrate", "migrate --dry-run", "serve", "intel sync":
	default:
		return fmt.Errorf("unknown command %q (try: serve, migrate, config print|env|validate, version)", strings.Join(args, " "))
	}

	log := cfg.Log.Logger(os.Stdout)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	d, err := db.Open(ctx, cfg.Database.URL, cfg.Database.MaxConns)
	if err != nil {
		return err
	}
	defer d.Close()
	if len(args) == 2 && args[1] == "--dry-run" {
		pending, err := d.Pending(ctx)
		if err != nil {
			return err
		}
		for _, m := range pending {
			fmt.Printf("%s  %s\n", m.Checksum, m.Name)
		}
		fmt.Printf("%d pending migration(s); nothing applied\n", len(pending))
		return nil
	}
	if err := d.Migrate(ctx); err != nil {
		return err
	}
	if args[0] == "migrate" {
		log.Info("migrations applied")
		return nil
	}
	s, err := server.New(d, log, cfg)
	if err != nil {
		return err
	}
	if args[0] == "intel" {
		res, err := s.SyncIntel(ctx, true)
		if err != nil {
			return err
		}
		fmt.Print(server.DescribeSync(res))
		return nil
	}
	if cfg.HTTP.UIDir == "" {
		if _, err := os.Stat("web/dist/index.html"); err == nil {
			cfg.HTTP.UIDir = "web/dist" // convenience when run from a source checkout
		}
	}
	if err := s.RunBootstrap(ctx); err != nil {
		return err
	}
	if err := s.LoadContent(ctx); err != nil {
		return err
	}
	log.Info("holdfast-server listening", "addr", cfg.HTTP.Addr, "version", version.Version, "ui", cfg.HTTP.UIDir != "", "intel", cfg.Intel.Enabled)
	return s.Run(ctx, cfg.HTTP.Addr)
}
