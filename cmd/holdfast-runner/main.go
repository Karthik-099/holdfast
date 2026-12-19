// Command holdfast-runner is the data-plane agent installed in each customer environment
// (Kubernetes, VM, ECS, Container Apps, ...). It only makes outbound HTTPS connections.
//
//	holdfast-runner                 run
//	holdfast-runner config print    effective configuration, secrets redacted
//	holdfast-runner config env      supported environment variables
//	holdfast-runner version
//	holdfast-runner netprobe <forbidden host:port> <allowed host:port>   (inside a twin's NetworkPolicy probe pod)
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/runner"
	"github.com/Karthik-099/holdfast/pkg/sandbox/kubernetes"
	"github.com/Karthik-099/holdfast/pkg/version"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "netprobe" {
		os.Exit(kubernetes.NetProbe(os.Args[2:]))
	}
	if err := run(strings.Join(os.Args[1:], " ")); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(cmd string) error {
	switch cmd {
	case "version":
		fmt.Printf("holdfast-runner %s (%s)\n", version.Version, version.Commit)
		return nil
	case "config env":
		fmt.Println(strings.Join(config.EnvKeys(config.DefaultRunner()), "\n"))
		return nil
	}
	cfg, err := config.Load(config.DefaultRunner())
	if err != nil {
		return err
	}
	switch cmd {
	case "config print":
		fmt.Print(config.Redacted(cfg))
		return nil
	case "", "run":
	default:
		return fmt.Errorf("unknown command %q (try: run, config print|env, version)", cmd)
	}
	log := cfg.Log.Logger(os.Stdout)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	r, err := runner.New(ctx, cfg, log)
	if err != nil {
		return err
	}
	r.Run(ctx)
	return nil
}
