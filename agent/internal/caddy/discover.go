package caddy

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Discoverer finds web servers. ProcRoot and Docker are swappable for tests.
type Discoverer struct {
	ProcRoot string // "/proc"
	Docker   string // docker CLI; "" = look it up on PATH
}

// Discover lists running Caddy/FrankenPHP servers, host processes first.
func (d *Discoverer) Discover(ctx context.Context) []*Server {
	out := d.hostServers(ctx)
	out = append(out, d.dockerServers(ctx)...)
	for _, s := range out {
		if s.Version == "" {
			s.Version = s.version(ctx)
		}
	}
	return out
}

// ---------------------------------------------------------------- host

// sameFS reports whether the process in dir sees the agent's filesystem.
func sameFS(myNS string, myRoot os.FileInfo, dir string) bool {
	ns, _ := os.Readlink(filepath.Join(dir, "ns/mnt"))
	if myNS == "" || ns == myNS {
		return true
	}
	if myRoot == nil {
		return false
	}
	r, err := os.Stat(filepath.Join(dir, "root") + "/")
	return err == nil && os.SameFile(r, myRoot)
}

func (d *Discoverer) hostServers(ctx context.Context) []*Server {
	root := d.ProcRoot
	if root == "" {
		root = "/proc"
	}
	myNS, _ := os.Readlink(filepath.Join(root, "self/ns/mnt"))
	myRoot, _ := os.Stat(filepath.Join(root, "self/root/"))
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	byID := map[string]*Server{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join(root, e.Name())
		exe, err := os.Readlink(filepath.Join(dir, "exe"))
		if err != nil {
			continue
		}
		exe = strings.TrimSuffix(exe, " (deleted)")
		sw := softwareOf(exe)
		if sw == "" {
			continue
		}
		// Container processes show up in the host's /proc too; those are
		// handled through Docker, with their own filesystem view. A systemd
		// service with PrivateTmp/ProtectSystem (the Caddy package's own unit)
		// has its own mount namespace but the same root: that one is ours.
		if !sameFS(myNS, myRoot, dir) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, "cmdline"))
		if err != nil {
			continue
		}
		args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		config, adapter, ok := parseRunArgs(args)
		if !ok {
			continue
		}
		cwd, _ := os.Readlink(filepath.Join(dir, "cwd"))
		s := &Server{Kind: "host", Software: sw, PID: pid, Bin: exe, Dir: cwd, Env: readEnv(filepath.Join(dir, "environ"))}
		s.UID, s.GID = procIDs(filepath.Join(dir, "status"))
		if len(args) > 1 && args[1] == "php-server" {
			s.ID = "host:php-server:" + strconv.Itoa(pid)
			s.Error = "FrankenPHP php-server has no config file"
		} else {
			if config == "" {
				if _, err := os.Stat(filepath.Join(cwd, "Caddyfile")); err == nil {
					config = "Caddyfile"
				}
			}
			if config != "" && !filepath.IsAbs(config) {
				config = filepath.Join(cwd, config)
			}
			s.ConfigPath = config
			s.Adapter = guessAdapter(config, adapter)
			if config == "" {
				s.ID = "host:pid:" + strconv.Itoa(pid)
				s.Error = "no config file (the config is managed through the admin API)"
			} else {
				s.ID = "host:" + config
				s.HostPath = config
			}
		}
		s.Unit = systemdUnit(filepath.Join(dir, "cgroup"))
		if s.Adapter != "" && s.Adapter != "caddyfile" && s.Error == "" {
			s.NotEditableReason = "only Caddyfile configs can be edited here (this one uses the " + s.Adapter + " adapter)"
		}
		// One entry per config: a forked `caddy start` leaves a parent and child.
		if prev, dup := byID[s.ID]; !dup || pid < prev.PID {
			byID[s.ID] = s
		}
	}
	out := make([]*Server, 0, len(byID))
	for _, s := range byID {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// procIDs reads the effective user and group of a process from /proc/<pid>/status.
func procIDs(path string) (uid, gid int) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		switch f[0] {
		case "Uid:":
			uid, _ = strconv.Atoi(f[2])
		case "Gid:":
			gid, _ = strconv.Atoi(f[2])
		}
	}
	return uid, gid
}

func readEnv(path string) []string {
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return os.Environ()
	}
	return strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
}

// systemdUnit pulls "caddy.service" out of /proc/<pid>/cgroup, if any.
func systemdUnit(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		for _, part := range strings.Split(line, "/") {
			if strings.HasSuffix(part, ".service") {
				return part
			}
		}
	}
	return ""
}

// ---------------------------------------------------------------- docker

type dockerInspect struct {
	Name   string
	Config struct {
		Image      string
		Cmd        []string
		Entrypoint []string
	}
	State struct {
		Running bool
	}
	Mounts []struct {
		Type        string
		Source      string
		Destination string
		RW          bool
	}
	NetworkSettings struct {
		Networks map[string]struct{ IPAddress string }
		Ports    map[string][]struct{ HostIP, HostPort string }
	}
}

func (d *Discoverer) docker() string {
	if d.Docker != "" {
		return d.Docker
	}
	p, err := exec.LookPath("docker")
	if err != nil {
		return ""
	}
	return p
}

func (d *Discoverer) dockerServers(ctx context.Context) []*Server {
	bin := d.docker()
	if bin == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ids, err := exec.CommandContext(ctx, bin, "ps", "-q", "--no-trunc").Output()
	if err != nil || len(bytes.TrimSpace(ids)) == 0 {
		return nil
	}
	raw, err := exec.CommandContext(ctx, bin, append([]string{"inspect"}, strings.Fields(string(ids))...)...).Output()
	if err != nil {
		return nil
	}
	var cs []dockerInspect
	if json.Unmarshal(raw, &cs) != nil {
		return nil
	}
	var out []*Server
	for _, c := range cs {
		if s := fromContainer(c); s != nil {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// fromContainer recognizes a Caddy/FrankenPHP container and maps its config
// file to the host through its bind mount.
func fromContainer(c dockerInspect) *Server {
	if !c.State.Running {
		return nil
	}
	argv := append(append([]string{}, c.Config.Entrypoint...), c.Config.Cmd...)
	// Skip shell wrappers like ["sh","-c","..."] or docker-entrypoint.sh.
	sw, at := "", -1
	for i, a := range argv {
		if s := softwareOf(a); s != "" {
			sw, at = s, i
			break
		}
	}
	image := strings.ToLower(c.Config.Image)
	if sw == "" {
		switch {
		case strings.Contains(image, "frankenphp"):
			sw = "frankenphp"
		case strings.Contains(image, "caddy"):
			sw = "caddy"
		default:
			return nil
		}
	}
	name := strings.TrimPrefix(c.Name, "/")
	s := &Server{ID: "docker:" + name, Kind: "docker", Software: sw, Container: name, Unit: name, Ports: map[uint32]uint32{}}
	config, adapter := "", ""
	if at >= 0 {
		config, adapter, _ = parseRunArgs(argv[at:])
	}
	if config == "" {
		config = "/etc/caddy/Caddyfile" // the official images' default
	}
	s.ConfigPath = config
	s.Adapter = guessAdapter(config, adapter)
	for _, n := range c.NetworkSettings.Networks {
		if n.IPAddress != "" {
			s.Addrs = append(s.Addrs, n.IPAddress)
		}
	}
	sort.Strings(s.Addrs)
	for k, binds := range c.NetworkSettings.Ports {
		port, proto, _ := strings.Cut(k, "/")
		if proto != "tcp" {
			continue
		}
		cp, _ := strconv.Atoi(port)
		for _, b := range binds {
			if hp, err := strconv.Atoi(b.HostPort); err == nil && cp > 0 {
				s.Ports[uint32(cp)] = uint32(hp)
				break
			}
		}
	}

	// Find the host side of the config: an exact file mount or a parent dir.
	best := -1
	for i, m := range c.Mounts {
		if m.Type != "bind" {
			continue
		}
		if m.Destination == config || strings.HasPrefix(config, strings.TrimSuffix(m.Destination, "/")+"/") {
			if best < 0 || len(m.Destination) > len(c.Mounts[best].Destination) {
				best = i
			}
		}
	}
	switch {
	case best < 0:
		s.NotEditableReason = "the config is inside the image, not on a bind mount, so changes would be lost when the container is recreated"
	default:
		m := c.Mounts[best]
		s.HostPath = filepath.Join(m.Source, strings.TrimPrefix(config, strings.TrimSuffix(m.Destination, "/")))
		if m.Destination == config {
			s.HostPath = m.Source
		}
		if !m.RW {
			s.NotEditableReason = "the config is mounted read-only (:ro)"
		}
	}
	if s.Adapter != "caddyfile" && s.NotEditableReason == "" {
		s.NotEditableReason = "only Caddyfile configs can be edited here (this one uses the " + s.Adapter + " adapter)"
	}
	return s
}
