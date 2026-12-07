// Command fleet-agent runs on every monitored server and dials out to the
// Fleet Console gateway.
//
//	fleet-agent enroll --gateway fleet.example.com:443 --token fe1.xxx
//	fleet-agent run
//	fleet-agent status | sysinfo | version
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/denny-bold/fleet-console/agent/internal/agent"
	"github.com/denny-bold/fleet-console/agent/internal/buildinfo"
	"github.com/denny-bold/fleet-console/agent/internal/config"
	"github.com/denny-bold/fleet-console/agent/internal/identity"
	"github.com/denny-bold/fleet-console/agent/internal/sysinfo"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "enroll":
		err = cmdEnroll(os.Args[2:])
	case "run":
		err = cmdRun(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "sysinfo":
		h, s := sysinfo.ReadHost(), sysinfo.ReadSnapshot()
		fmt.Printf("%+v\n%+v\n", h, s)
	case "rsync-guard":
		err = rsyncGuard(os.Args[2:])
	case "service":
		err = cmdService(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println("fleet-agent", buildinfo.Version, "license-key-embedded:", buildinfo.LicensePubKey != "")
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fleet-agent:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: fleet-agent <command> [flags]

commands:
  enroll   register this server with the gateway (one-time token from the panel)
  run      connect and serve (what systemd runs)
  status   show enrollment state
  sysinfo  print host facts and a load/memory snapshot
  version  print version
`+serviceUsage)
}

func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file to write/update")
	gateway := fs.String("gateway", "", "gateway host:port (required unless already in config)")
	gateways := fs.String("gateways", "", "more addresses of the same console, comma-separated (a second node)")
	token := fs.String("token", "", "one-time enrollment token from the panel (or FLEET_ENROLL_TOKEN)")
	caFile := fs.String("ca-file", "", "PEM CA bundle for a private gateway CA")
	stateDir := fs.String("state-dir", "", "override state_dir")
	dev := fs.Bool("dev", false, "dev_mode: allow plaintext + builds without a license key")
	insecure := fs.Bool("insecure", false, "plaintext gRPC (requires --dev)")
	force := fs.Bool("force", false, "overwrite an existing identity")
	_ = fs.Parse(args)

	if *token == "" {
		*token = os.Getenv("FLEET_ENROLL_TOKEN") // keeps the token out of shell history / ps
	}
	if *token == "" {
		return errors.New("--token is required")
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) && !strings.Contains(err.Error(), "gateway is required") {
		return err
	}
	if *gateway != "" {
		cfg.Gateway = *gateway
	}
	if *gateways != "" {
		cfg.Gateways = nil
		for _, g := range strings.Split(*gateways, ",") {
			if g = strings.TrimSpace(g); g != "" {
				cfg.Gateways = append(cfg.Gateways, g)
			}
		}
	}
	if *caFile != "" {
		cfg.CAFile = *caFile
	}
	if *stateDir != "" {
		cfg.StateDir = *stateDir
	}
	cfg.DevMode = cfg.DevMode || *dev
	cfg.Insecure = cfg.Insecure || *insecure
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := protect(*cfgPath, cfg.StateDir); err != nil {
		return err
	}

	log := newLogger(cfg.LogLevel)
	id, err := agent.Enroll(context.Background(), cfg, *token, *force, log)
	if err != nil {
		return err
	}
	if err := config.Save(*cfgPath, cfg); err != nil {
		return fmt.Errorf("enrolled as %s but could not save config: %w", id.AgentID, err)
	}
	fmt.Printf("enrolled: agent_id=%s gateway=%s\nnext: %s\n", id.AgentID, cfg.Gateway, nextStep)
	return nil
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	_ = fs.Parse(args)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	log := newLogger(cfg.LogLevel)
	id, err := identity.Load(cfg.StateDir)
	if err != nil {
		return fmt.Errorf("%w — run `fleet-agent enroll` first", err)
	}

	a := agent.New(cfg, id, log)
	if pending, rolledBack, err := a.Upgrader.Startup(); rolledBack {
		// Exit non-zero so systemd starts the previous binary, now back in place.
		return fmt.Errorf("upgraded agent %s kept failing to connect; previous version restored", buildinfo.Version)
	} else if err != nil {
		log.Warn("upgrade marker", "err", err)
	} else if pending {
		log.Info("running a fresh upgrade; waiting to connect before keeping it", "within", "5m")
	}

	log.Info("fleet-agent starting", "version", buildinfo.Version, "agent_id", id.AgentID, "gateway", cfg.Gateway)
	return serve(a.Run)
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	_ = fs.Parse(args)
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	id, err := identity.Load(cfg.StateDir)
	if err != nil {
		return err
	}
	fmt.Printf("agent_id:    %s\ngateway:     %s\nenrolled_at: %s\n", id.AgentID, cfg.Gateway, id.EnrolledAt.Format("2006-01-02 15:04 MST"))
	return nil
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(slog.NewTextHandler(logOutput(), &slog.HandlerOptions{Level: l}))
}
