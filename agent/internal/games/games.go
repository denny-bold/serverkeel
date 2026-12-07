// Package games runs game servers (Minecraft, Valheim, Factorio, Palworld,
// Satisfactory, Counter-Strike 2) as Docker Compose projects built from the
// templates in this package, with memory and CPU limits, a console (RCON or
// the image's send-command), player queries and world backups.
package games

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	ErrInvalid  = errors.New("invalid")
	ErrNotFound = errors.New("not_found")
	ErrBusy     = errors.New("busy")
)

// Runner runs a command (docker) and writes its output to out.
type Runner interface {
	Run(ctx context.Context, dir string, out io.Writer, name string, args ...string) error
}

type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, dir string, out io.Writer, name string, args ...string) error {
	c := exec.CommandContext(ctx, name, args...)
	c.Dir = dir
	c.Stdout, c.Stderr = out, out
	c.Env = append(os.Environ(), "COMPOSE_ANSI=never", "DOCKER_CLI_HINTS=false")
	c.WaitDelay = 10 * time.Second
	return c.Run()
}

// Game is one game server's saved state (game.json, mode 0600: it holds the RCON password).
type Game struct {
	Name     string            `json:"name"`
	Template string            `json:"template"`
	Port     int               `json:"port"`
	MemoryMB int               `json:"memory_mb"`
	CPUs     float64           `json:"cpus"`
	Settings map[string]string `json:"settings"`
	RCON     string            `json:"rcon"`
	Created  int64             `json:"created"`
}

// Manager keeps game servers under Dir/<name>.
type Manager struct {
	Dir    string // default /opt/fleet-games
	Runner Runner
	// PortFree checks a host port (tests replace it).
	PortFree func(port int, proto string) bool
	// Inspect returns a container's IP addresses (tests replace it).
	Inspect func(ctx context.Context, name string) ([]string, error)
	// Dial connects to a game's RCON or query port (tests replace it).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	Now  func() time.Time

	mu    sync.Mutex
	locks map[string]bool
}

func (m *Manager) dir() string {
	if m.Dir == "" {
		return "/opt/fleet-games"
	}
	return m.Dir
}

func (m *Manager) runner() Runner {
	if m.Runner == nil {
		return ExecRunner{}
	}
	return m.Runner
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

func (m *Manager) lock(name string) (func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.locks == nil {
		m.locks = map[string]bool{}
	}
	if m.locks[name] {
		return nil, fmt.Errorf("%w: %s is busy with another job; try again in a moment", ErrBusy, name)
	}
	m.locks[name] = true
	return func() { m.mu.Lock(); delete(m.locks, name); m.mu.Unlock() }, nil
}

// Container is the container name of a game.
func Container(name string) string { return "fleet-game-" + name }

func (m *Manager) path(name string, parts ...string) string {
	return filepath.Join(append([]string{m.dir(), name}, parts...)...)
}

// Load reads a game's state.
func (m *Manager) Load(name string) (*Game, *Template, error) {
	if !nameRe.MatchString(name) {
		return nil, nil, fmt.Errorf("%w: game names are 2-31 lowercase letters, digits and dashes", ErrInvalid)
	}
	b, err := os.ReadFile(m.path(name, "game.json"))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: no game server %s on this machine", ErrNotFound, name)
	}
	var g Game
	if err := json.Unmarshal(b, &g); err != nil {
		return nil, nil, fmt.Errorf("game.json of %s: %w", name, err)
	}
	t := Templates[g.Template]
	if t == nil {
		return nil, nil, fmt.Errorf("%s uses template %s, which this agent doesn't know", name, g.Template)
	}
	return &g, t, nil
}

func (m *Manager) save(g *Game) error {
	b, _ := json.MarshalIndent(g, "", "  ")
	return os.WriteFile(m.path(g.Name, "game.json"), b, 0o600)
}

func (m *Manager) compose(ctx context.Context, name string, out io.Writer, args ...string) error {
	a := append([]string{"compose", "-p", Container(name), "-f", m.path(name, "compose.yml")}, args...)
	return m.runner().Run(ctx, m.path(name), out, "docker", a...)
}

// Spec is what create and set take.
type Spec struct {
	Name     string
	Template string
	Port     int
	MemoryMB int
	CPUs     float64
	Settings map[string]string
}

func (m *Manager) portFree(port int, proto string) bool {
	if m.PortFree != nil {
		return m.PortFree(port, proto)
	}
	addr := ":" + strconv.Itoa(port)
	if proto == "udp" {
		c, err := net.ListenPacket("udp", addr)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return false
	}
	_ = l.Close()
	return true
}

func (m *Manager) checkLimits(t *Template, s *Spec) error {
	if s.Port < 1024 || s.Port+t.MaxOffset() > 65535 {
		return fmt.Errorf("%w: pick a port from 1024 to %d", ErrInvalid, 65535-t.MaxOffset())
	}
	if s.MemoryMB < t.MinMemoryMB || s.MemoryMB > 262144 {
		return fmt.Errorf("%w: %s needs at least %d MB of memory", ErrInvalid, t.Name, t.MinMemoryMB)
	}
	if s.CPUs < 0 || s.CPUs > 128 {
		return fmt.Errorf("%w: CPUs must be from 0 (no limit) to 128", ErrInvalid)
	}
	return nil
}

// portsTaken returns the host ports of t at base that are in use, by
// anything listening or by another game's ports (even stopped ones). self is
// the game being changed: its own current ports don't count.
func (m *Manager) portsTaken(t *Template, base int, self string) []string {
	mine := map[string]bool{}
	if self != "" {
		if g, st, err := m.Load(self); err == nil {
			for _, hp := range st.HostPorts(g.Port) {
				mine[hp] = true
			}
		}
	}
	var taken []string
	want := t.HostPorts(base)
	for _, hp := range want {
		if mine[hp] {
			continue
		}
		p, proto, _ := strings.Cut(hp, "/")
		n, _ := strconv.Atoi(p)
		if !m.portFree(n, proto) {
			taken = append(taken, hp)
		}
	}
	for _, g := range m.games() {
		ot := Templates[g.Template]
		if ot == nil || g.Name == self {
			continue
		}
		theirs := map[string]bool{}
		for _, hp := range ot.HostPorts(g.Port) {
			theirs[hp] = true
		}
		for _, hp := range want {
			if theirs[hp] {
				taken = append(taken, hp+" ("+g.Name+")")
			}
		}
	}
	return taken
}

func randomPassword() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Create writes the project and starts it.
func (m *Manager) Create(ctx context.Context, s Spec, out io.Writer) (*Game, error) {
	t := Templates[s.Template]
	if t == nil {
		return nil, fmt.Errorf("%w: unknown game %q", ErrInvalid, s.Template)
	}
	if !nameRe.MatchString(s.Name) {
		return nil, fmt.Errorf("%w: game names are 2-31 lowercase letters, digits and dashes", ErrInvalid)
	}
	if s.MemoryMB == 0 {
		s.MemoryMB = t.MemoryMB
	}
	if err := m.checkLimits(t, &s); err != nil {
		return nil, err
	}
	settings, err := t.Settings(s.Settings)
	if err != nil {
		return nil, err
	}
	unlock, err := m.lock(s.Name)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if _, err := os.Stat(m.path(s.Name)); err == nil {
		return nil, fmt.Errorf("%w: a game server called %s already exists", ErrInvalid, s.Name)
	}
	if taken := m.portsTaken(t, s.Port, ""); len(taken) > 0 {
		return nil, fmt.Errorf("%w: port %s is in use on this machine; pick another port", ErrInvalid, strings.Join(taken, ", "))
	}
	g := &Game{Name: s.Name, Template: t.ID, Port: s.Port, MemoryMB: s.MemoryMB, CPUs: s.CPUs, Settings: settings, Created: m.now().Unix()}
	if t.Console == "rcon" || strings.Contains(strings.Join(values(t.Env), " "), "{{RCON}}") {
		g.RCON = randomPassword()
	}
	if err := os.MkdirAll(m.path(s.Name), 0o750); err != nil {
		return nil, err
	}
	fmt.Fprintf(out, "→ Writing %s (%s, port %d, %d MB memory)\n", s.Name, t.Name, s.Port, s.MemoryMB)
	if err := m.write(g, t); err != nil {
		_ = os.RemoveAll(m.path(s.Name))
		return nil, err
	}
	fmt.Fprintf(out, "→ Pulling %s\n", t.Image)
	if err := m.compose(ctx, s.Name, out, "pull", "--quiet"); err != nil {
		_ = os.RemoveAll(m.path(s.Name))
		return nil, fmt.Errorf("pulling %s failed: %w", t.Image, err)
	}
	fmt.Fprintln(out, "→ Starting")
	if err := m.compose(ctx, s.Name, out, "up", "-d", "--remove-orphans"); err != nil {
		return g, fmt.Errorf("starting %s failed: %w (the files are kept; fix and start it, or remove it)", s.Name, err)
	}
	fmt.Fprintf(out, "→ %s is starting; the first start can take a while.\n", s.Name)
	return g, nil
}

func values(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// write writes game.json, game.env, compose.yml, the volumes and the RCON file.
func (m *Manager) write(g *Game, t *Template) error {
	for _, v := range t.Volumes {
		p := m.path(g.Name, v.Dir)
		if err := os.MkdirAll(p, 0o750); err != nil {
			return err
		}
		if v.UID != 0 || v.GID != 0 {
			_ = os.Lchown(p, v.UID, v.GID)
		}
	}
	if t.RCONFile != "" && g.RCON != "" && len(t.Volumes) > 0 {
		v := t.Volumes[0]
		p := m.path(g.Name, v.Dir, t.RCONFile)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			return err
		}
		_ = os.Lchown(filepath.Dir(p), v.UID, v.GID)
		if err := os.WriteFile(p, []byte(g.RCON+"\n"), 0o600); err != nil {
			return err
		}
		_ = os.Lchown(p, v.UID, v.GID)
	}
	if err := m.save(g); err != nil {
		return err
	}
	if err := os.WriteFile(m.path(g.Name, "game.env"), []byte(envFile(g, t)), 0o600); err != nil {
		return err
	}
	return os.WriteFile(m.path(g.Name, "compose.yml"), []byte(composeFile(g, t)), 0o640)
}

// envFile is the fixed env plus the settings, sorted.
func envFile(g *Game, t *Template) string {
	env := map[string]string{}
	for k, v := range t.Env {
		env[k] = fill(v, g)
	}
	for k, v := range g.Settings {
		if v != "" {
			env[k] = v
		}
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%s\n", k, env[k])
	}
	return b.String()
}

func composeFile(g *Game, t *Template) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Written by the fleet agent for game server %s (%s). Change it from the console: edits here are replaced.\n", g.Name, t.Name)
	b.WriteString("services:\n  game:\n")
	fmt.Fprintf(&b, "    image: %s\n", t.Image)
	fmt.Fprintf(&b, "    container_name: %s\n", Container(g.Name))
	b.WriteString("    restart: unless-stopped\n    stdin_open: true\n    tty: true\n    env_file: [game.env]\n")
	fmt.Fprintf(&b, "    labels:\n      fleet.game: %q\n      fleet.game.template: %q\n", g.Name, t.ID)
	fmt.Fprintf(&b, "    mem_limit: %dm\n    memswap_limit: %dm\n    pids_limit: 4096\n", g.MemoryMB, g.MemoryMB)
	if g.CPUs > 0 {
		fmt.Fprintf(&b, "    cpus: %s\n", strconv.FormatFloat(g.CPUs, 'f', -1, 64))
	}
	if t.Grace != "" {
		fmt.Fprintf(&b, "    stop_grace_period: %s\n", t.Grace)
	}
	b.WriteString("    ports:\n")
	for _, p := range t.Ports {
		host := g.Port + p.Offset
		cont := p.Container
		if p.Same || cont == 0 {
			cont = host
		}
		fmt.Fprintf(&b, "      - \"%d:%d/%s\"\n", host, cont, p.Proto)
	}
	b.WriteString("    volumes:\n")
	for _, v := range t.Volumes {
		fmt.Fprintf(&b, "      - ./%s:%s\n", v.Dir, v.Path)
	}
	b.WriteString("    logging:\n      driver: json-file\n      options: {max-size: \"10m\", max-file: \"3\"}\n")
	return b.String()
}

// Set changes the port, limits and settings and recreates the container.
func (m *Manager) Set(ctx context.Context, s Spec, out io.Writer) (*Game, error) {
	g, t, err := m.Load(s.Name)
	if err != nil {
		return nil, err
	}
	if s.Port == 0 {
		s.Port = g.Port
	}
	if s.MemoryMB == 0 {
		s.MemoryMB = g.MemoryMB
	}
	if err := m.checkLimits(t, &s); err != nil {
		return nil, err
	}
	given := map[string]string{}
	for k, v := range g.Settings {
		given[k] = v
	}
	for k, v := range s.Settings {
		given[k] = v
	}
	settings, err := t.Settings(given)
	if err != nil {
		return nil, err
	}
	unlock, err := m.lock(s.Name)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if s.Port != g.Port {
		if taken := m.portsTaken(t, s.Port, g.Name); len(taken) > 0 {
			return nil, fmt.Errorf("%w: port %s is in use on this machine; pick another port", ErrInvalid, strings.Join(taken, ", "))
		}
	}
	g.Port, g.MemoryMB, g.CPUs, g.Settings = s.Port, s.MemoryMB, s.CPUs, settings
	if err := m.write(g, t); err != nil {
		return nil, err
	}
	fmt.Fprintln(out, "→ Applying the new settings (the server restarts)")
	if err := m.compose(ctx, g.Name, out, "up", "-d", "--remove-orphans", "--force-recreate"); err != nil {
		return g, err
	}
	return g, nil
}

// Control starts, stops, restarts or kills a game server.
func (m *Manager) Control(ctx context.Context, name, action string, out io.Writer) error {
	if _, _, err := m.Load(name); err != nil {
		return err
	}
	unlock, err := m.lock(name)
	if err != nil {
		return err
	}
	defer unlock()
	switch action {
	case "start":
		return m.compose(ctx, name, out, "up", "-d", "--remove-orphans")
	case "stop":
		return m.compose(ctx, name, out, "stop")
	case "restart":
		return m.compose(ctx, name, out, "restart")
	case "kill":
		return m.compose(ctx, name, out, "kill")
	}
	return fmt.Errorf("%w: unknown action %q", ErrInvalid, action)
}

// Update pulls the image again and recreates the container (games on
// rolling tags also update the game itself on start).
func (m *Manager) Update(ctx context.Context, name string, out io.Writer) error {
	g, t, err := m.Load(name)
	if err != nil {
		return err
	}
	unlock, err := m.lock(name)
	if err != nil {
		return err
	}
	defer unlock()
	if err := m.write(g, t); err != nil {
		return err
	}
	fmt.Fprintf(out, "→ Pulling %s\n", t.Image)
	if err := m.compose(ctx, name, out, "pull", "--quiet"); err != nil {
		return err
	}
	fmt.Fprintln(out, "→ Recreating")
	return m.compose(ctx, name, out, "up", "-d", "--remove-orphans")
}

// Remove stops a game server and deletes it; keepData renames the folder to
// <name>.removed-<time> instead.
func (m *Manager) Remove(ctx context.Context, name string, keepData bool, out io.Writer) (string, error) {
	if _, _, err := m.Load(name); err != nil {
		return "", err
	}
	unlock, err := m.lock(name)
	if err != nil {
		return "", err
	}
	defer unlock()
	if err := m.compose(ctx, name, out, "down", "--remove-orphans"); err != nil {
		fmt.Fprintf(out, "→ compose down failed (%v); removing the folder anyway\n", err)
	}
	if keepData {
		to := m.path(name) + ".removed-" + m.now().UTC().Format("20060102-150405")
		if err := os.Rename(m.path(name), to); err != nil {
			return "", err
		}
		return to, nil
	}
	return "", os.RemoveAll(m.path(name))
}

// Logs returns the last lines of a game's output.
func (m *Manager) Logs(ctx context.Context, name string, tail int, out io.Writer) error {
	if _, _, err := m.Load(name); err != nil {
		return err
	}
	if tail <= 0 || tail > 5000 {
		tail = 300
	}
	return m.compose(ctx, name, out, "logs", "--no-color", "--tail", strconv.Itoa(tail))
}

// ---------------------------------------------------------------- status

// Status is one game server as seen now.
type Status struct {
	Name       string   `json:"name"`
	Template   string   `json:"template"`
	Port       int      `json:"port"`
	Ports      []string `json:"ports"`
	MemoryMB   int      `json:"memory_mb"`
	CPUs       float64  `json:"cpus"`
	State      string   `json:"state"` // running | exited | restarting | created | missing
	Detail     string   `json:"detail,omitempty"`
	Restarts   int      `json:"restarts"`
	CPUPercent float64  `json:"cpu_percent"`
	MemUsedMB  int      `json:"mem_used_mb"`
	DiskMB     int64    `json:"disk_mb"`
	Created    int64    `json:"created"`
}

func (m *Manager) games() []Game {
	entries, _ := os.ReadDir(m.dir())
	var out []Game
	for _, e := range entries {
		if !e.IsDir() || !nameRe.MatchString(e.Name()) {
			continue
		}
		if g, _, err := m.Load(e.Name()); err == nil {
			out = append(out, *g)
		}
	}
	return out
}

type psRow struct {
	Names  string `json:"Names"`
	State  string `json:"State"`
	Status string `json:"Status"`
}

type statsRow struct {
	Name     string `json:"Name"`
	CPUPerc  string `json:"CPUPerc"`
	MemUsage string `json:"MemUsage"`
}

// List returns all game servers with their container state and use.
func (m *Manager) List(ctx context.Context) ([]Status, error) {
	gs := m.games()
	out := make([]Status, 0, len(gs))
	if len(gs) == 0 {
		return out, nil
	}
	var ps bytes.Buffer
	_ = m.runner().Run(ctx, "", &ps, "docker", "ps", "-a", "--filter", "label=fleet.game", "--format", "{{json .}}")
	rows := map[string]psRow{}
	for _, l := range strings.Split(ps.String(), "\n") {
		var r psRow
		if json.Unmarshal([]byte(strings.TrimSpace(l)), &r) == nil && r.Names != "" {
			rows[r.Names] = r
		}
	}
	running := []string{}
	for _, g := range gs {
		if rows[Container(g.Name)].State == "running" {
			running = append(running, Container(g.Name))
		}
	}
	stats := map[string]statsRow{}
	if len(running) > 0 {
		var sb bytes.Buffer
		_ = m.runner().Run(ctx, "", &sb, "docker", append([]string{"stats", "--no-stream", "--format", "{{json .}}"}, running...)...)
		for _, l := range strings.Split(sb.String(), "\n") {
			var r statsRow
			if json.Unmarshal([]byte(strings.TrimSpace(l)), &r) == nil && r.Name != "" {
				stats[r.Name] = r
			}
		}
	}
	for _, g := range gs {
		t := Templates[g.Template]
		c := Container(g.Name)
		st := Status{Name: g.Name, Template: g.Template, Port: g.Port, Ports: t.HostPorts(g.Port), MemoryMB: g.MemoryMB, CPUs: g.CPUs, Created: g.Created, State: "missing"}
		if r, ok := rows[c]; ok {
			st.State, st.Detail = r.State, r.Status
		}
		if s, ok := stats[c]; ok {
			st.CPUPercent, _ = strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(s.CPUPerc), "%"), 64)
			used, _, _ := strings.Cut(s.MemUsage, "/")
			st.MemUsedMB = int(sizeMB(used))
		}
		var size int64
		for _, v := range t.Volumes {
			size += dirSize(m.path(g.Name, v.Dir), 3*time.Second)
		}
		st.DiskMB = size >> 20
		out = append(out, st)
	}
	return out, nil
}

var sizeRe = regexp.MustCompile(`^([0-9.]+)\s*([KMGT]?i?B)$`)

// sizeMB parses docker's "512.3MiB" style sizes.
func sizeMB(s string) float64 {
	m := sizeRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0
	}
	n, _ := strconv.ParseFloat(m[1], 64)
	switch strings.TrimSuffix(strings.TrimSuffix(m[2], "B"), "i") {
	case "":
		return n / (1 << 20)
	case "K":
		return n / 1024
	case "G":
		return n * 1024
	case "T":
		return n * 1024 * 1024
	}
	return n
}

func dirSize(dir string, budget time.Duration) int64 {
	var n int64
	stop := time.Now().Add(budget)
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if time.Now().After(stop) {
			return fs.SkipAll
		}
		if !d.IsDir() {
			if i, err := d.Info(); err == nil {
				n += i.Size()
			}
		}
		return nil
	})
	return n
}

// ---------------------------------------------------------------- console

func (m *Manager) inspect(ctx context.Context, name string) (string, error) {
	var ips []string
	if m.Inspect != nil {
		var err error
		if ips, err = m.Inspect(ctx, name); err != nil {
			return "", err
		}
	} else {
		var b bytes.Buffer
		if err := m.runner().Run(ctx, "", &b, "docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", name); err != nil {
			return "", fmt.Errorf("%s isn't running", name)
		}
		ips = strings.Fields(b.String())
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("%s isn't running", name)
	}
	return ips[0], nil
}

func (m *Manager) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if m.Dial != nil {
		return m.Dial(ctx, network, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// Console sends one command to the game server and returns its reply.
func (m *Manager) Console(ctx context.Context, name, command string) (string, error) {
	g, t, err := m.Load(name)
	if err != nil {
		return "", err
	}
	command = strings.TrimSpace(command)
	if command == "" || len(command) > 1000 || strings.ContainsAny(command, "\x00\r\n") {
		return "", fmt.Errorf("%w: one line, up to 1000 characters", ErrInvalid)
	}
	switch t.Console {
	case "rcon":
		return m.rcon(ctx, g, t, command)
	case "send-command":
		var b bytes.Buffer
		if err := m.runner().Run(ctx, "", &b, "docker", "exec", Container(name), "send-command", command); err != nil {
			return "", fmt.Errorf("sending the command failed: %s", strings.TrimSpace(b.String()))
		}
		// Bedrock doesn't answer; show what it printed since.
		select {
		case <-ctx.Done():
		case <-time.After(1500 * time.Millisecond):
		}
		var logs bytes.Buffer
		_ = m.runner().Run(ctx, "", &logs, "docker", "logs", "--tail", "15", Container(name))
		return strings.TrimSpace(logs.String()), nil
	}
	return "", fmt.Errorf("%w: %s has no remote console; use the logs and the game's own admin tools", ErrInvalid, t.Name)
}

func (m *Manager) rcon(ctx context.Context, g *Game, t *Template, command string) (string, error) {
	ip, err := m.inspect(ctx, Container(g.Name))
	if err != nil {
		return "", err
	}
	port := t.RCONPort
	if port == 0 {
		port = g.Port
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	c, err := m.dial(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return "", fmt.Errorf("the console isn't answering yet (%v); the server may still be starting", err)
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	return RCON(c, g.RCON, command)
}

// ---------------------------------------------------------------- backups

// Backup is one backup file.
type Backup struct {
	File    string `json:"file"`
	Bytes   int64  `json:"bytes"`
	Created int64  `json:"created"`
}

var backupRe = regexp.MustCompile(`^\d{8}-\d{6}\.tar\.gz$`)

// Backups lists a game's backups, newest first.
func (m *Manager) Backups(name string) ([]Backup, error) {
	if _, _, err := m.Load(name); err != nil {
		return nil, err
	}
	entries, _ := os.ReadDir(m.path(name, "backups"))
	out := []Backup{}
	for _, e := range entries {
		if !backupRe.MatchString(e.Name()) {
			continue
		}
		i, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, Backup{File: e.Name(), Bytes: i.Size(), Created: i.ModTime().Unix()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].File > out[j].File })
	return out, nil
}

func (m *Manager) running(ctx context.Context, name string) bool {
	var b bytes.Buffer
	_ = m.runner().Run(ctx, "", &b, "docker", "inspect", "-f", "{{.State.Running}}", Container(name))
	return strings.TrimSpace(b.String()) == "true"
}

// MakeBackup saves the game's world folders into backups/<time>.tar.gz and
// keeps the newest keep backups. Servers with save commands keep running;
// the others are stopped for the copy and started again.
func (m *Manager) MakeBackup(ctx context.Context, name string, keep int, out io.Writer) (*Backup, error) {
	g, t, err := m.Load(name)
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, v := range t.Volumes {
		if v.Backup {
			dirs = append(dirs, v.Dir)
		}
	}
	if len(dirs) == 0 {
		return nil, fmt.Errorf("%w: %s has no world to back up", ErrInvalid, t.Name)
	}
	if keep <= 0 || keep > 100 {
		keep = 7
	}
	unlock, err := m.lock(name)
	if err != nil {
		return nil, err
	}
	defer unlock()
	wasRunning := m.running(ctx, name)
	stopped := false
	if wasRunning {
		if len(t.SaveBefore) > 0 && t.Console == "rcon" {
			for _, c := range t.SaveBefore {
				if _, err := m.rcon(ctx, g, t, c); err != nil {
					fmt.Fprintf(out, "→ %s failed (%v); stopping the server for the copy instead\n", c, err)
					stopped = true
					break
				}
			}
			if !stopped {
				fmt.Fprintln(out, "→ Saved the world from the console")
				defer func() {
					for _, c := range t.SaveAfter {
						_, _ = m.rcon(context.WithoutCancel(ctx), g, t, c)
					}
				}()
			}
		} else {
			stopped = true
		}
		if stopped {
			fmt.Fprintln(out, "→ Stopping the server for the copy")
			if err := m.compose(ctx, name, out, "stop"); err != nil {
				return nil, err
			}
			defer func() {
				fmt.Fprintln(out, "→ Starting the server again")
				_ = m.compose(context.WithoutCancel(ctx), name, out, "start")
			}()
		}
	}
	if err := os.MkdirAll(m.path(name, "backups"), 0o750); err != nil {
		return nil, err
	}
	file := m.now().UTC().Format("20060102-150405") + ".tar.gz"
	dst := m.path(name, "backups", file)
	fmt.Fprintf(out, "→ Writing backups/%s\n", file)
	if err := writeTar(dst, m.path(name), dirs); err != nil {
		_ = os.Remove(dst)
		return nil, err
	}
	i, _ := os.Stat(dst)
	b := &Backup{File: file, Bytes: i.Size(), Created: i.ModTime().Unix()}
	list, _ := m.Backups(name)
	for n, old := range list {
		if n >= keep {
			_ = os.Remove(m.path(name, "backups", old.File))
		}
	}
	return b, nil
}

func writeTar(dst, root string, dirs []string) error {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(f)
	tw := tar.NewWriter(zw)
	for _, d := range dirs {
		err := filepath.WalkDir(filepath.Join(root, d), func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := e.Info()
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() && !info.IsDir() {
				return nil // sockets, links
			}
			rel, _ := filepath.Rel(root, p)
			h, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			h.Name = filepath.ToSlash(rel)
			if info.IsDir() {
				h.Name += "/"
			}
			if err := tw.WriteHeader(h); err != nil {
				return err
			}
			if info.Mode().IsRegular() {
				src, err := os.Open(p)
				if err != nil {
					return err
				}
				_, err = io.Copy(tw, io.LimitReader(src, info.Size()))
				src.Close()
				return err
			}
			return nil
		})
		if err != nil {
			f.Close()
			return err
		}
	}
	if err := tw.Close(); err != nil {
		f.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Restore stops the server, swaps the world folders for the backup's (the
// current ones are kept as <dir>.before-restore) and starts it again.
func (m *Manager) Restore(ctx context.Context, name, file string, out io.Writer) error {
	_, t, err := m.Load(name)
	if err != nil {
		return err
	}
	if !backupRe.MatchString(file) {
		return fmt.Errorf("%w: pick one of the listed backups", ErrInvalid)
	}
	src := m.path(name, "backups", file)
	if _, err := os.Stat(src); err != nil {
		return fmt.Errorf("%w: backup %s isn't there", ErrNotFound, file)
	}
	unlock, err := m.lock(name)
	if err != nil {
		return err
	}
	defer unlock()
	dirs := map[string]bool{}
	for _, v := range t.Volumes {
		if v.Backup {
			dirs[v.Dir] = true
		}
	}
	tmp := m.path(name, ".restore")
	_ = os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o750); err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	fmt.Fprintf(out, "→ Unpacking %s\n", file)
	if err := readTar(src, tmp, dirs); err != nil {
		return err
	}
	wasRunning := m.running(ctx, name)
	if wasRunning {
		fmt.Fprintln(out, "→ Stopping the server")
		if err := m.compose(ctx, name, out, "stop"); err != nil {
			return err
		}
	}
	for d := range dirs {
		cur, prev, next := m.path(name, d), m.path(name, d+".before-restore"), filepath.Join(tmp, d)
		if _, err := os.Stat(next); err != nil {
			continue
		}
		_ = os.RemoveAll(prev)
		if err := os.Rename(cur, prev); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.Rename(next, cur); err != nil {
			_ = os.Rename(prev, cur)
			return err
		}
		fmt.Fprintf(out, "→ Restored %s (the previous copy is in %s.before-restore)\n", d, d)
	}
	if wasRunning {
		fmt.Fprintln(out, "→ Starting the server")
		return m.compose(ctx, name, out, "start")
	}
	return nil
}

func readTar(src, dst string, dirs map[string]bool) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.Clean(filepath.FromSlash(h.Name))
		top, _, _ := strings.Cut(filepath.ToSlash(name), "/")
		if !dirs[top] || strings.HasPrefix(name, "..") || filepath.IsAbs(name) {
			continue
		}
		p := filepath.Join(dst, name)
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(p, 0o750); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
				return err
			}
			w, err := os.OpenFile(p, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(h.Mode)&0o777)
			if err != nil {
				return err
			}
			_, err = io.Copy(w, io.LimitReader(tr, h.Size))
			w.Close()
			if err != nil {
				return err
			}
		default:
			continue
		}
		_ = os.Lchown(p, h.Uid, h.Gid)
	}
}

// DeleteBackup removes one backup file.
func (m *Manager) DeleteBackup(name, file string) error {
	if _, _, err := m.Load(name); err != nil {
		return err
	}
	if !backupRe.MatchString(file) {
		return fmt.Errorf("%w: pick one of the listed backups", ErrInvalid)
	}
	if err := os.Remove(m.path(name, "backups", file)); err != nil {
		return fmt.Errorf("%w: backup %s isn't there", ErrNotFound, file)
	}
	return nil
}
