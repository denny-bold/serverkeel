//go:build windows

package agent

import (
	"os"
	"path/filepath"

	"github.com/denny-bold/fleet-console/agent/internal/config"
	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	"github.com/denny-bold/fleet-console/agent/internal/netdev"
	"github.com/denny-bold/fleet-console/agent/internal/probe"
	"github.com/denny-bold/fleet-console/agent/internal/scripts"
	"github.com/denny-bold/fleet-console/agent/internal/winadmin"
)

// registerModules wires the Windows features: services, the Event Log,
// Windows Update, IIS, certificates, installed software, PowerShell
// scripts, uptime probes and network devices (a Windows box in the office
// can poll the switches and firewalls). Web sites (Caddy) and the Linux
// modules aren't on Windows.
func (a *Agent) registerModules(cfg config.Config, d *dispatch.Dispatcher) {
	winadmin.RegisterCommands(d, winadmin.Switches{Services: cfg.Services, Logs: cfg.Logs, System: cfg.System, WorkDir: filepath.Join(cfg.StateDir, "work")})
	scriptsOn := cfg.AllowTerminal
	if cfg.AllowScripts != nil {
		scriptsOn = *cfg.AllowScripts
	}
	scripts.RegisterCommands(d, &scripts.Runner{Dir: scripts.Dir(cfg.StateDir), Enabled: scriptsOn})
	probe.RegisterCommands(d, &probe.Prober{}, cfg.Probes)
	netdev.RegisterCommands(d, cfg.NetworkDevices, cfg.NetworkActions)
}

// restartSelf exits with a failure code; the service's recovery actions
// (set at install) start the binary that is now in place.
func restartSelf() { os.Exit(3) }
