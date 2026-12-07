//go:build !windows

package main

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// On a Proxmox VE host the agent creates and starts containers. LXC needs
// newuidmap (setuid), writes to cgroups and /proc/sys, and the volumes
// Proxmox mounts for a new guest must land in the host's mount namespace
// (the Protect* options give the service a private one, so a container's
// ZFS volume stayed invisible to the host and its start failed). This
// drop-in lifts exactly those limits on Proxmox hosts only; every other
// server keeps the full hardening.
const pveDropIn = `# Written by fleet-agent on Proxmox VE hosts: creating and starting
# guests needs setuid newuidmap, cgroups, /proc/sys and the host's mounts.
[Service]
NoNewPrivileges=no
RestrictSUIDSGID=no
ProtectControlGroups=no
ProtectKernelTunables=no
ProtectKernelModules=no
`

// Every Linux server: package installs the agent runs (apt, dnf) must be
// able to create setuid files (mariadb-server's auth_pam_tool, sudo, ...),
// which RestrictSUIDSGID forbids for everything the service starts.
const pkgDropIn = `# Written by fleet-agent: package installs need to create setuid files.
[Service]
RestrictSUIDSGID=no
`

const (
	pveMarker = "/etc/pve"
	dropInDir = "/etc/systemd/system/fleet-agent.service.d"
)

type dropIn struct{ name, body string }

// dropInsFor lists the drop-ins this host gets under root.
func dropInsFor(root string) []dropIn {
	d := []dropIn{{"packages.conf", pkgDropIn}}
	if st, err := os.Stat(filepath.Join(root, pveMarker)); err == nil && st.IsDir() {
		d = append(d, dropIn{"proxmox.conf", pveDropIn})
	}
	return d
}

// writeDropIns writes the host's drop-ins under root where they differ from
// what is there; it reports whether it changed anything.
func writeDropIns(root string) (bool, error) {
	changed := false
	for _, d := range dropInsFor(root) {
		path := filepath.Join(root, dropInDir, d.name)
		if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, []byte(d.body)) {
			continue
		}
		if err := os.MkdirAll(filepath.Join(root, dropInDir), 0o755); err != nil {
			return changed, err
		}
		if err := os.WriteFile(path, []byte(d.body), 0o644); err != nil {
			return changed, err
		}
		changed = true
	}
	return changed, nil
}

// ensureServiceDropIns applies the drop-ins and restarts the service once
// when one was missing, so agents installed before the fix pick it up on update.
func ensureServiceDropIns() {
	changed, err := writeDropIns("/")
	if err != nil {
		slog.Warn("couldn't write the service drop-ins", "err", err)
		return
	}
	if !changed || os.Getenv("INVOCATION_ID") == "" { // not started by systemd
		return
	}
	slog.Info("updated the service sandbox settings, restarting")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "systemctl", "daemon-reload").Run(); err != nil {
		slog.Warn("systemctl daemon-reload failed", "err", err)
		return
	}
	_ = exec.CommandContext(ctx, "systemctl", "restart", "--no-block", "fleet-agent").Run()
}
