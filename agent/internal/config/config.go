// Package config loads /etc/fleet-agent/agent.yaml.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type Config struct {
	// Gateway address, host:port (e.g. fleet.example.com:443).
	Gateway string `yaml:"gateway"`
	// Gateways are more addresses of the same console, tried in order when
	// the first can't be reached or answers that it is the standby node.
	Gateways []string `yaml:"gateways,omitempty"`
	// TLS settings. Leave CAFile empty to use the system roots.
	CAFile     string `yaml:"ca_file,omitempty"`
	ServerName string `yaml:"server_name,omitempty"`
	// Insecure disables TLS. Only allowed together with dev_mode.
	Insecure bool `yaml:"insecure,omitempty"`
	// DevMode allows plaintext and builds without an embedded license key.
	DevMode bool `yaml:"dev_mode,omitempty"`

	// StateDir holds identity.json (agent id + private key). 0700.
	StateDir string `yaml:"state_dir"`
	// HeartbeatIntervalS is the fallback until the gateway's Welcome says otherwise.
	HeartbeatIntervalS uint32 `yaml:"heartbeat_interval_s"`
	// MaxConcurrentCommands caps parallel command handlers.
	MaxConcurrentCommands int `yaml:"max_concurrent_commands"`
	// LogLevel: debug, info, warn, error.
	LogLevel string `yaml:"log_level"`

	// MetricsIntervalS is the metric point interval (gateway Welcome may override). Default 60.
	MetricsIntervalS uint32 `yaml:"metrics_interval_s,omitempty"`
	// WatchIntervalS is how often logs/units/boot are checked for events. Default 30.
	WatchIntervalS uint32 `yaml:"watch_interval_s,omitempty"`

	// AllowTerminal lets panel users open a root shell in the browser.
	// Set false on servers where nobody should get a shell from the panel.
	AllowTerminal bool `yaml:"allow_terminal"`
	// AllowScripts lets panel admins run scripts here (fleet-wide runs). Same power as the terminal;
	// unset follows AllowTerminal.
	AllowScripts *bool `yaml:"allow_scripts"`
	// MaxTerminals caps concurrent browser shells.
	MaxTerminals int `yaml:"max_terminals"`
	// TerminalIdleMinutes closes a shell with no input or output; 0 = never.
	TerminalIdleMinutes int `yaml:"terminal_idle_minutes"`
	// AllowGuestConsole lets panel users open a Proxmox guest's console on
	// this host (qm terminal / pct console). Needs AllowTerminal as well.
	AllowGuestConsole bool `yaml:"allow_guest_console"`

	// GuestInstall lets the panel install the agent inside this Proxmox
	// node's guests (pct exec for containers, the QEMU guest agent for VMs)
	// with a single-use enrollment token. Default true.
	GuestInstall bool `yaml:"guest_install"`
	// Virtualizor admin API. Empty on a master: the agent uses the master's
	// own key from /usr/local/virtualizor/universal.php on 127.0.0.1:4085.
	// Set all three on a slave to list the whole cluster from there.
	VirtualizorURL  string `yaml:"virtualizor_url,omitempty"`
	VirtualizorKey  string `yaml:"virtualizor_key,omitempty"`
	VirtualizorPass string `yaml:"virtualizor_pass,omitempty"`

	// Sites: Caddy/FrankenPHP discovery and per-site checks. SitesScanS is how
	// often web servers are rediscovered (default 300), SiteCheckS how often
	// each site is probed (default 60; 0 disables checks). CaddyEdit=false
	// keeps configs read-only from the panel.
	SitesScanS uint32 `yaml:"sites_scan_s"`
	SiteCheckS uint32 `yaml:"site_check_s"`
	CaddyEdit  bool   `yaml:"caddy_edit"`

	// VaultScan lets the panel look for logins in .env, wp-config.php and
	// Compose files (values leave only when someone saves one to the vault).
	// VaultPaths replaces the default roots (/var/www, /srv, /opt, /home).
	VaultScan  bool     `yaml:"vault_scan"`
	VaultPaths []string `yaml:"vault_paths,omitempty"`

	// HostingLogin lets the panel make one-time Plesk/cPanel sign-in links
	// ("Sign in as owner"). Account listing is always available.
	HostingLogin bool `yaml:"hosting_login"`

	// HostingActions lets the panel change accounts on the hosting panel
	// (suspend, plan, PHP, create, delete). WordPress lets it update, back up
	// and restore WordPress sites it finds.
	HostingActions bool `yaml:"hosting_actions"`
	WordPress      bool `yaml:"wordpress"`

	// NetworkDevices lets the panel read switches, routers, firewalls and
	// access points on this server's network (SNMP, UniFi, MikroTik,
	// OPNsense, pfSense) and sweep a subnet for SNMP devices.
	// NetworkActions lets it reboot them and install their updates.
	NetworkDevices bool `yaml:"network_devices"`
	NetworkActions bool `yaml:"network_actions"`

	// RestoreTests lets the panel test backups by restoring them somewhere
	// harmless: Proxmox backups into a scratch guest (cut off from the
	// network, deleted afterwards), site, app and WordPress backups into
	// scratch folders and scratch databases.
	RestoreTests bool `yaml:"restore_tests"`

	// Media lets the panel read media, live video and radio servers
	// (Jellyfin, Plex, Emby, Navidrome, Audiobookshelf, Immich, Owncast,
	// Icecast, SHOUTcast, AzuraCast, Centova Cast): who's watching or
	// listening and what is transcoding. MediaMounts lets it mount NAS
	// shares (NFS, SMB) under /srv/media through /etc/fstab.
	Media       bool `yaml:"media"`
	MediaMounts bool `yaml:"media_mounts"`

	// Malware lets the panel scan folders with ClamAV (or maldet) and move
	// infected files into a quarantine it can restore from or empty.
	Malware bool `yaml:"malware"`

	// LocalAPI lets the panel call the management APIs of services on this
	// server or its private network (Stalwart, PowerDNS, Headscale, wg-easy,
	// Garage, SeaweedFS): only their API paths, only private addresses.
	LocalAPI bool `yaml:"local_api"`

	// Games lets the panel run game servers (Minecraft, Valheim, Factorio,
	// Palworld, Satisfactory, Counter-Strike 2) from the agent's built-in
	// templates in GamesDir, with memory and CPU limits, a console, player
	// queries and world backups.
	Games    bool   `yaml:"games"`
	GamesDir string `yaml:"games_dir,omitempty"`

	// ProjectsScan lets the panel find project folders (git repos, Compose
	// stacks, framework apps) and read git history. ProjectPaths replaces the
	// default roots (/var/www, /srv, /opt, /home, /root).
	ProjectsScan bool     `yaml:"projects_scan"`
	ProjectPaths []string `yaml:"project_paths,omitempty"`

	// Apps lets the panel install App Store apps (signed recipes, Docker
	// Compose) into AppsDir. Stack lets it install and manage the web stack
	// (Caddy, Nginx, Apache or OpenLiteSpeed with PHP and Node.js) and its
	// sites. Platforms lets it install Mailcow, BigBlueButton, Supabase and
	// Appwrite into PlatformsDir.
	Apps         bool   `yaml:"apps"`
	AppsDir      string `yaml:"apps_dir,omitempty"`
	Stack        bool   `yaml:"stack"`
	Platforms    bool   `yaml:"platforms"`
	PlatformsDir string `yaml:"platforms_dir,omitempty"`
	// Services lets the panel list, start, stop, restart, enable and disable
	// systemd services and read their journal. Files lets it browse, read,
	// edit, upload, download, move, delete, chmod/chown and (un)zip files as
	// root, except /proc, /sys, /dev and the agent's own state directory.
	Services bool `yaml:"services"`
	Files    bool `yaml:"files"`
	// Databases turns on db.* (MySQL/MariaDB and PostgreSQL on the host and in containers). Default true.
	Databases bool `yaml:"databases"`
	// System turns on updates.*, cron.*, firewall.*, f2b.*, users.* and ssh.* (OS management). Default true.
	System bool `yaml:"system"`
	// Proxmox turns on pve.* (guest power, snapshots, backups) on a Proxmox VE host. Default true.
	Proxmox bool `yaml:"proxmox"`
	// Virtualizor turns on vz.* (create, power, rebuild, resize, suspend, VNC,
	// backups, users) on a Virtualizor master. Default true.
	Virtualizor bool `yaml:"virtualizor"`

	// SelfUpgrade lets the console upgrade this agent to a newer vendor-signed release. Default true.
	SelfUpgrade bool `yaml:"self_upgrade"`

	// Docker turns on the panel's Docker manager (docker.*). Default true.
	Docker bool `yaml:"docker"`

	// Deploy lets the panel build and run apps from Git repositories (deploy.*). Default true.
	Deploy bool `yaml:"deploy"`
	// Claude lets the console's Claude Studio run the Claude Code CLI here (claude.*),
	// as the Linux user a project names, on that user's own Claude sign-in. Default true.
	Claude bool `yaml:"claude"`

	// Probes lets the console use this server as an uptime-check location (probe.run):
	// HTTP, TCP, ping and DNS checks of other hosts, run from here. Default true.
	Probes bool `yaml:"probes"`
	// Migrate lets the panel move cPanel/Plesk accounts off this server
	// (export) and onto it (import), under ExportDir and ImportDir.
	Migrate bool `yaml:"migrate"`
	// Failover lets the panel keep this server as a site's standby (or
	// primary): copy folders and databases to the other server, report
	// replica lag, and run the promote/demote scripts at a switch.
	Failover bool `yaml:"failover"`
	// ACME directory and CA bundle certbot uses (empty: Let's Encrypt).
	// Logs ships the systemd journal, web server and site log files, and
	// Docker container logs to the gateway, which stores them in VictoriaLogs
	// when it has log storage. LogFiles adds glob patterns to the defaults;
	// LogRate caps lines per second (0 = 2000); LogDocker reads json-file
	// container logs.
	Logs      bool     `yaml:"logs"`
	LogFiles  []string `yaml:"log_files,omitempty"`
	LogRate   int      `yaml:"log_rate,omitempty"`
	LogDocker bool     `yaml:"log_docker"`

	ACMEServer string `yaml:"acme_server,omitempty"`
	ACMECA     string `yaml:"acme_ca,omitempty"`
}

func Defaults() Config {
	return Config{
		StateDir:              DefaultStateDir,
		HeartbeatIntervalS:    15,
		MaxConcurrentCommands: 8,
		LogLevel:              "info",
		AllowTerminal:         true,
		MaxTerminals:          4,
		TerminalIdleMinutes:   30,
		AllowGuestConsole:     true,
		GuestInstall:          true,
		MetricsIntervalS:      60,
		WatchIntervalS:        30,
		SitesScanS:            300,
		SiteCheckS:            60,
		CaddyEdit:             true,
		VaultScan:             true,
		HostingLogin:          true,
		HostingActions:        true,
		WordPress:             true,
		NetworkDevices:        true,
		NetworkActions:        true,
		RestoreTests:          true,
		Media:                 true,
		MediaMounts:           true,
		Malware:               true,
		LocalAPI:              true,
		Games:                 true,
		GamesDir:              "/opt/fleet-games",
		ProjectsScan:          true,
		Apps:                  true,
		AppsDir:               "/opt/fleet-apps",
		Stack:                 true,
		Platforms:             true,
		Migrate:               true,
		Failover:              true,
		Services:              true,
		Files:                 true,
		Databases:             true,
		System:                true,
		Proxmox:               true,
		Claude:                true,
		Probes:                true,
		Virtualizor:           true,
		SelfUpgrade:           true,
		Docker:                true,
		Deploy:                true,
		PlatformsDir:          "/opt/fleet-platforms",
		Logs:                  true,
		LogDocker:             true,
	}
}

func Load(path string) (Config, error) {
	c := Defaults()
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := yaml.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("parse %s: %w", path, err)
	}
	return c, c.Validate()
}

// Addresses is Gateway followed by Gateways, without repeats.
func (c Config) Addresses() []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range append([]string{c.Gateway}, c.Gateways...) {
		if a = strings.TrimSpace(a); a != "" && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

func (c Config) Validate() error {
	if c.Gateway == "" {
		return errors.New("config: gateway is required")
	}
	if c.Insecure && !c.DevMode {
		return errors.New("config: insecure requires dev_mode")
	}
	if c.StateDir == "" {
		return errors.New("config: state_dir is required")
	}
	if c.HeartbeatIntervalS == 0 {
		return errors.New("config: heartbeat_interval_s must be > 0")
	}
	return nil
}

// Save writes the config atomically with 0640 permissions.
func Save(path string, c Config) error {
	b, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
