//go:build !windows

package agent

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/apps"
	"github.com/denny-bold/fleet-console/agent/internal/caddy"
	"github.com/denny-bold/fleet-console/agent/internal/claudecode"
	"github.com/denny-bold/fleet-console/agent/internal/config"
	"github.com/denny-bold/fleet-console/agent/internal/dbadmin"
	"github.com/denny-bold/fleet-console/agent/internal/deploy"
	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	"github.com/denny-bold/fleet-console/agent/internal/docker"
	"github.com/denny-bold/fleet-console/agent/internal/failover"
	"github.com/denny-bold/fleet-console/agent/internal/games"
	"github.com/denny-bold/fleet-console/agent/internal/hostadmin"
	"github.com/denny-bold/fleet-console/agent/internal/hosting"
	"github.com/denny-bold/fleet-console/agent/internal/ide"
	"github.com/denny-bold/fleet-console/agent/internal/inventory"
	"github.com/denny-bold/fleet-console/agent/internal/localapi"
	"github.com/denny-bold/fleet-console/agent/internal/logship"
	"github.com/denny-bold/fleet-console/agent/internal/malware"
	"github.com/denny-bold/fleet-console/agent/internal/media"
	"github.com/denny-bold/fleet-console/agent/internal/migrate"
	"github.com/denny-bold/fleet-console/agent/internal/mounts"
	"github.com/denny-bold/fleet-console/agent/internal/netdev"
	"github.com/denny-bold/fleet-console/agent/internal/platform"
	"github.com/denny-bold/fleet-console/agent/internal/playbook"
	"github.com/denny-bold/fleet-console/agent/internal/probe"
	"github.com/denny-bold/fleet-console/agent/internal/projects"
	"github.com/denny-bold/fleet-console/agent/internal/pve"
	"github.com/denny-bold/fleet-console/agent/internal/restoretest"
	"github.com/denny-bold/fleet-console/agent/internal/scripts"
	"github.com/denny-bold/fleet-console/agent/internal/security"
	"github.com/denny-bold/fleet-console/agent/internal/stack"
	"github.com/denny-bold/fleet-console/agent/internal/sysadmin"
	"github.com/denny-bold/fleet-console/agent/internal/topology"
	"github.com/denny-bold/fleet-console/agent/internal/vault"
	"github.com/denny-bold/fleet-console/agent/internal/vz"
	"github.com/denny-bold/fleet-console/agent/internal/wordpress"
)

// registerModules wires every Linux feature into the dispatcher.
func (a *Agent) registerModules(cfg config.Config, d *dispatch.Dispatcher) {
	if cfg.Logs {
		a.logs = logship.New(logship.Config{
			StateFile: filepath.Join(cfg.StateDir, "logship.json"),
			Journal:   true,
			Files:     append(append([]string(nil), logship.DefaultFiles...), cfg.LogFiles...),
			Docker:    cfg.LogDocker,
			Rate:      cfg.LogRate,
			Log:       a.log,
		})
	}
	a.sites = caddy.NewMonitor(a.log)
	a.sites.ScanEvery = secs(cfg.SitesScanS, 300)
	if cfg.SiteCheckS > 0 {
		a.sites.CheckEvery = time.Duration(cfg.SiteCheckS) * time.Second
	} else {
		a.sites.CheckEvery = 100 * 365 * 24 * time.Hour // checks off
	}
	caddy.RegisterCommands(d, a.sites, cfg.CaddyEdit)
	vault.RegisterCommands(d, &vault.Scanner{Roots: cfg.VaultPaths}, cfg.VaultScan)
	hosting.RegisterCommands(d, &hosting.Host{}, cfg.HostingLogin, cfg.HostingActions)
	projects.RegisterCommands(d, &projects.Scanner{Roots: cfg.ProjectPaths}, cfg.ProjectsScan)
	wpm := &wordpress.WP{}
	wordpress.RegisterCommands(d, wpm, cfg.WordPress)
	netdev.RegisterCommands(d, cfg.NetworkDevices, cfg.NetworkActions)
	media.RegisterCommands(d, cfg.Media)
	mounts.RegisterCommands(d, &mounts.Manager{}, cfg.MediaMounts)
	malware.RegisterCommands(d, &malware.Scanner{}, cfg.Malware)
	localapi.RegisterCommands(d, &localapi.Client{}, cfg.LocalAPI)
	localapi.RegisterHeadscale(d, nil, cfg.LocalAPI)
	games.RegisterCommands(d, &games.Manager{Dir: cfg.GamesDir}, cfg.Games)
	guestInstaller := &topology.Installer{}
	topology.RegisterCommands(d, &topology.Scanner{VzKey: cfg.VirtualizorKey, VzPass: cfg.VirtualizorPass, VzURL: cfg.VirtualizorURL}, guestInstaller, cfg.GuestInstall)
	hostadmin.RegisterCommands(d, &hostadmin.Services{}, &hostadmin.Files{Deny: []string{cfg.StateDir}}, cfg.Services, cfg.Files)
	dbadmin.RegisterCommands(d, &dbadmin.Admin{}, cfg.Databases)
	sysadmin.RegisterCommands(d, &sysadmin.System{}, cfg.System)
	security.RegisterCommands(d, &security.Scanner{}, cfg.System)
	inventory.RegisterCommands(d, &inventory.Lister{}, cfg.System)
	probe.RegisterCommands(d, &probe.Prober{}, cfg.Probes)
	px := &pve.PVE{}
	if cfg.GuestInstall {
		px.GuestInstall = func(ctx context.Context, r topology.InstallRequest, w io.Writer) error {
			_, err := guestInstaller.Install(ctx, r, w, w)
			return err
		}
	}
	pve.RegisterCommands(d, px, cfg.Proxmox)
	vz.RegisterCommands(d, &vz.VZ{Key: cfg.VirtualizorKey, Pass: cfg.VirtualizorPass, URL: cfg.VirtualizorURL}, cfg.Virtualizor)
	scriptsOn := cfg.AllowTerminal
	if cfg.AllowScripts != nil {
		scriptsOn = *cfg.AllowScripts
	}
	scripts.RegisterCommands(d, &scripts.Runner{Dir: scripts.Dir(cfg.StateDir), Enabled: scriptsOn})
	playbook.RegisterCommands(d, scriptsOn)
	vendor, _ := embeddedPubKey(cfg)
	st := &stack.Stack{Caddy: a.sites, ACMEServer: cfg.ACMEServer, ACMECA: cfg.ACMECA}
	a.stack = st
	am := &apps.Manager{Dir: cfg.AppsDir, Pub: vendor, Dev: cfg.DevMode, Caddy: a.sites, Front: st}
	apps.RegisterCommands(d, am, cfg.Apps)
	stack.RegisterCommands(d, st, cfg.Stack)
	restoretest.RegisterCommands(d, restoretest.Deps{PVE: px, PVEOn: cfg.Proxmox, Apps: am, AppsOn: cfg.Apps, Stack: st, StackOn: cfg.Stack, WP: wpm, WPOn: cfg.WordPress}, cfg.RestoreTests)
	docker.RegisterCommands(d, &docker.Docker{}, cfg.Docker)
	ide.RegisterCommands(d, &ide.Manager{Dir: "/var/lib/fleet-ide", Caddy: a.sites}, cfg.Docker)
	claudecode.RegisterCommands(d, &claudecode.Claude{}, cfg.Claude)
	deploy.RegisterCommands(d, &deploy.Deployer{Dir: "/var/lib/fleet-deploy", Caddy: a.sites, Front: st, Native: st}, cfg.Deploy)
	pm := &platform.Manager{Dir: cfg.PlatformsDir, Front: st}
	platform.RegisterCommands(d, pm, cfg.Platforms)
	host := &hosting.Host{}
	inbox := &migrate.Importer{Dir: "/var/lib/fleet-import", Stack: st, Platforms: pm}
	migrate.RegisterCommands(d, &migrate.Exporter{Dir: "/var/lib/fleet-export", Kind: host.Kind}, inbox, cfg.Migrate)
	failover.RegisterCommands(d, &failover.Manager{Dir: "/var/lib/fleet-failover", Keys: &migrate.Exporter{Dir: "/var/lib/fleet-failover/keys"},
		Inbox: inbox, InDir: inbox.Dir, DB: &dbadmin.Admin{}}, cfg.Failover)
}

// restartSelf asks for a clean shutdown; systemd (Restart=always) starts the
// binary that is now in place.
func restartSelf() { _ = syscall.Kill(os.Getpid(), syscall.SIGTERM) }
