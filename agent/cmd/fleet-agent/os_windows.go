//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/denny-bold/fleet-console/agent/internal/config"
	"github.com/denny-bold/fleet-console/agent/internal/winadmin"
)

const (
	nextStep     = "fleet-agent.exe service install"
	serviceUsage = `  service  install | uninstall | start | stop   the ServerKeel Agent Windows service
`
)

type handler struct{ run func(context.Context) error }

func (h handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			cancel()
			if err != nil {
				fmt.Fprintln(logOutput(), "fleet-agent:", err)
				return true, 1 // a failure: the recovery actions start it again
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}

// serve runs the agent under the service manager, or in this console
// (Ctrl-C stops it) when started by hand.
func serve(run func(context.Context) error) error {
	if ok, err := svc.IsWindowsService(); err == nil && ok {
		return svc.Run(winadmin.ServiceName, handler{run: run})
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return run(ctx)
}

var (
	logOnce sync.Once
	logFile io.Writer = os.Stderr
)

// logOutput is agent.log next to agent.yaml when running as a service
// (rolled over at 10 MB, one old copy kept), stderr otherwise.
func logOutput() io.Writer {
	logOnce.Do(func() {
		if ok, err := svc.IsWindowsService(); err != nil || !ok {
			return
		}
		p := filepath.Join(filepath.Dir(config.DefaultPath), "agent.log")
		if st, err := os.Stat(p); err == nil && st.Size() > 10<<20 {
			_ = os.Rename(p, p+".1")
		}
		if f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			logFile = f
		}
	})
	return logFile
}

// protect limits the config folder and the state folder to SYSTEM and Administrators.
func protect(cfgPath, stateDir string) error {
	if err := config.Protect(filepath.Dir(cfgPath)); err != nil {
		return fmt.Errorf("securing %s: %w", filepath.Dir(cfgPath), err)
	}
	return config.Protect(stateDir)
}

func rsyncGuard([]string) error { return errors.New("rsync-guard is for Linux servers") }

func cmdService(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: fleet-agent service install|uninstall|start|stop [--config path]")
	}
	fs := flag.NewFlagSet("service", flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file the service uses")
	_ = fs.Parse(args[1:])
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("can't open the service manager (run as Administrator): %w", err)
	}
	defer m.Disconnect()
	switch args[0] {
	case "install":
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if s, err := m.OpenService(winadmin.ServiceName); err == nil {
			s.Close()
			return fmt.Errorf("the %s service is already installed", winadmin.ServiceName)
		}
		s, err := m.CreateService(winadmin.ServiceName, exe, mgr.Config{
			DisplayName:      "ServerKeel Agent",
			Description:      "Connects this server to its ServerKeel console: monitoring, services, updates, scripts and the browser terminal.",
			StartType:        mgr.StartAutomatic,
			DelayedAutoStart: true,
			ServiceStartName: "LocalSystem",
		}, "run", "--config", *cfgPath)
		if err != nil {
			return err
		}
		defer s.Close()
		// Restart after a crash or an upgrade (the agent exits on purpose to load the new binary).
		_ = s.SetRecoveryActions([]mgr.RecoveryAction{
			{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 15 * time.Second},
			{Type: mgr.ServiceRestart, Delay: 60 * time.Second},
		}, 24*60*60)
		_ = s.SetRecoveryActionsOnNonCrashFailures(true)
		if err := s.Start(); err != nil {
			return fmt.Errorf("installed, but it didn't start: %w", err)
		}
		fmt.Println("ServerKeel Agent service installed and started.")
		return nil
	case "uninstall", "start", "stop":
		s, err := m.OpenService(winadmin.ServiceName)
		if err != nil {
			return fmt.Errorf("the %s service isn't installed", winadmin.ServiceName)
		}
		defer s.Close()
		switch args[0] {
		case "start":
			return s.Start()
		case "stop":
			_, err := s.Control(svc.Stop)
			return err
		}
		_, _ = s.Control(svc.Stop)
		time.Sleep(2 * time.Second)
		if err := s.Delete(); err != nil {
			return err
		}
		fmt.Println("ServerKeel Agent service removed. Its folder is C:\\ProgramData\\ServerKeel.")
		return nil
	}
	return errors.New("usage: fleet-agent service install|uninstall|start|stop")
}
