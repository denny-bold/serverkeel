//go:build !windows

package terminal

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// fakePVE lays out a Proxmox cluster filesystem and qm/pct tools in a temp dir.
func fakePVE(t *testing.T) (pve, tools string) {
	t.Helper()
	dir := t.TempDir()
	pve, tools = filepath.Join(dir, "pve"), filepath.Join(dir, "sbin")
	for _, d := range []string{filepath.Join(pve, "qemu-server"), filepath.Join(pve, "lxc"), tools} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		"qemu-server/300.conf": "name: voxwave\nserial0: socket\nvga: serial0\n",
		"qemu-server/301.conf": "name: desktop\nvga: std\n",
		"qemu-server/302.conf": "name: snap\nvga: std\n\n[before]\nserial0: socket\n",
		"lxc/200.conf":         "hostname: console\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(pve, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range []string{"qm", "pct"} {
		if err := os.WriteFile(filepath.Join(tools, tool), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return pve, tools
}

func TestGuestCommand(t *testing.T) {
	pve, tools := fakePVE(t)
	m := &Manager{cfg: Config{Enabled: true, GuestConsole: true, PveRoot: pve, ToolDir: tools}}
	cases := []struct {
		name string
		kind string
		vmid uint32
		args []string
		code string
	}{
		{"vm with serial port", "qemu", 300, []string{"qm", "terminal", "300"}, ""},
		{"container", "lxc", 200, []string{"pct", "console", "200"}, ""},
		{"vm without serial port", "qemu", 301, nil, "no_serial_port"},
		{"serial port only in a snapshot", "qemu", 302, nil, "no_serial_port"},
		{"unknown vm", "qemu", 999, nil, "guest_not_found"},
		{"container id used as vm", "qemu", 200, nil, "guest_not_found"},
		{"unknown kind", "docker", 300, nil, "guest_not_found"},
		{"zero vmid", "qemu", 0, nil, "guest_not_found"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cmd, code := m.guestCommand(&fleetv1.GuestTarget{Kind: c.kind, Vmid: c.vmid})
			if code != c.code {
				t.Fatalf("code = %q, want %q", code, c.code)
			}
			if c.code != "" {
				return
			}
			if !reflect.DeepEqual(cmd.Args, c.args) {
				t.Fatalf("args = %v, want %v", cmd.Args, c.args)
			}
			if cmd.Path != filepath.Join(tools, c.args[0]) {
				t.Fatalf("path = %q", cmd.Path)
			}
		})
	}
}

func TestGuestCommandDisabledAndNotProxmox(t *testing.T) {
	pve, tools := fakePVE(t)
	off := &Manager{cfg: Config{Enabled: true, GuestConsole: false, PveRoot: pve, ToolDir: tools}}
	if _, code := off.guestCommand(&fleetv1.GuestTarget{Kind: "qemu", Vmid: 300}); code != "guest_console_disabled" {
		t.Fatalf("disabled: code = %q", code)
	}
	plain := &Manager{cfg: Config{Enabled: true, GuestConsole: true, PveRoot: pve, ToolDir: t.TempDir()}}
	if _, code := plain.guestCommand(&fleetv1.GuestTarget{Kind: "qemu", Vmid: 300}); code != "not_proxmox" {
		t.Fatalf("no qm: code = %q", code)
	}
}

func TestOpenGuestRefusalReachesThePanel(t *testing.T) {
	pve, tools := fakePVE(t)
	m := New(Config{Enabled: true, GuestConsole: true, PveRoot: pve, ToolDir: tools}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	var mu sync.Mutex
	var got []*fleetv1.AgentMessage
	m.Open(&fleetv1.TerminalOpen{SessionId: "s1", Guest: &fleetv1.GuestTarget{Kind: "qemu", Vmid: 301}}, func(msg *fleetv1.AgentMessage) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, msg)
	})
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].GetTerminalClosed().GetError() != "no_serial_port" {
		t.Fatalf("want one TerminalClosed no_serial_port, got %v", got)
	}
	if m.Count() != 0 {
		t.Fatalf("refused console must not hold a slot, count = %d", m.Count())
	}
}
