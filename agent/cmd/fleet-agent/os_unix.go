//go:build !windows

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/denny-bold/fleet-console/agent/internal/migrate"
)

const (
	nextStep     = "systemctl enable --now fleet-agent"
	serviceUsage = ""
)

// serve runs the agent until SIGTERM or Ctrl-C (systemd stops it with SIGTERM).
func serve(run func(context.Context) error) error {
	ensureServiceDropIns()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx)
}

// systemd/journald adds timestamps; keep lines compact on stderr.
func logOutput() io.Writer { return os.Stderr }

func protect(string, string) error { return nil }

func cmdService([]string) error {
	return errors.New("the service command is for Windows; on Linux the installer sets up systemd")
}

// rsyncGuard is the forced command for an import's transfer key (see internal/migrate).
func rsyncGuard(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: fleet-agent rsync-guard <dir>")
	}
	argv, err := migrate.GuardArgs(os.Getenv("SSH_ORIGINAL_COMMAND"), args[0])
	if err != nil {
		return err
	}
	bin, err := exec.LookPath("rsync")
	if err != nil {
		return err
	}
	return syscall.Exec(bin, argv, os.Environ())
}
