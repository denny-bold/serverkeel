//go:build !windows

package terminal

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// guestCommand builds the console command for a Proxmox guest on this host:
// qm terminal for a VM (needs a serial0 port) or pct console for a container.
// It returns a TerminalClosed error code instead of an error so the panel can
// say exactly what is wrong.
func (m *Manager) guestCommand(g *fleetv1.GuestTarget) (*exec.Cmd, string) {
	if !m.cfg.GuestConsole {
		return nil, "guest_console_disabled"
	}
	vmid := g.GetVmid()
	if vmid == 0 || vmid > 999999999 {
		return nil, "guest_not_found"
	}
	id := strconv.FormatUint(uint64(vmid), 10)
	root := m.cfg.PveRoot
	if root == "" {
		root = "/etc/pve"
	}

	var conf, tool string
	var args []string
	switch g.GetKind() {
	case "qemu":
		conf, tool, args = filepath.Join(root, "qemu-server", id+".conf"), "qm", []string{"terminal", id}
	case "lxc":
		conf, tool, args = filepath.Join(root, "lxc", id+".conf"), "pct", []string{"console", id}
	default:
		return nil, "guest_not_found"
	}

	bin := m.tool(tool)
	if bin == "" {
		return nil, "not_proxmox"
	}
	// /etc/pve/qemu-server and /etc/pve/lxc hold this node's guests only, and
	// qm terminal / pct console only work for local guests.
	if st, err := os.Stat(conf); err != nil || st.IsDir() {
		return nil, "guest_not_found"
	}
	if g.GetKind() == "qemu" && !hasSerial0(conf) {
		return nil, "no_serial_port"
	}

	lang := os.Getenv("LANG")
	if lang == "" {
		lang = "C.UTF-8"
	}
	return &exec.Cmd{
		Path: bin,
		Args: append([]string{tool}, args...),
		Dir:  "/",
		Env: []string{
			"TERM=xterm-256color", "HOME=/root", "USER=root", "LOGNAME=root", "LANG=" + lang,
			"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"FLEET_TERMINAL=1",
		},
	}, ""
}

// tool finds qm or pct: ToolDir when set, else PATH, else /usr/sbin.
func (m *Manager) tool(name string) string {
	if m.cfg.ToolDir != "" {
		p := filepath.Join(m.cfg.ToolDir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
		return ""
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	if st, err := os.Stat("/usr/sbin/" + name); err == nil && !st.IsDir() {
		return "/usr/sbin/" + name
	}
	return ""
}

// hasSerial0 reports whether a VM config's main section defines serial0
// (qm terminal's default port). [snapshot] sections do not count.
func hasSerial0(conf string) bool {
	f, err := os.Open(conf)
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			return false
		}
		if strings.HasPrefix(line, "serial0:") {
			return true
		}
	}
	return false
}
