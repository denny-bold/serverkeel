// Package caddy finds the Caddy (and FrankenPHP, which embeds Caddy) web
// servers on a host, lists the sites their configs serve, health-checks them,
// and edits their config safely: validate, back up, write, reload, and roll
// back if the reload fails.
//
// Two kinds of server are found:
//   - host: a caddy/frankenphp process that sees the agent's filesystem
//     (systemd unit or anything else). Commands run with the process's own
//     binary, working directory, environment and user, so {$ENV} placeholders,
//     relative imports and file ownership come out as for the running server.
//   - docker: a running container whose image or command is caddy/frankenphp.
//     Commands run through `docker exec`; the config is edited through its
//     bind mount on the host (configs baked into the image are read-only).
package caddy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Server is one running web server and its config.
type Server struct {
	ID         string // stable across restarts
	Kind       string // host | docker
	Software   string // caddy | frankenphp
	Version    string
	ConfigPath string // as the server sees it
	Adapter    string // caddyfile | json | ...
	Unit       string // systemd unit or container name

	// HostPath is where the agent reads and writes the config ("" = not editable).
	HostPath          string
	NotEditableReason string
	Error             string

	// host kind
	PID int
	Bin string   // /proc/<pid>/exe target
	Dir string   // working directory of the process
	Env []string // environment of the process
	UID int      // user the process runs as; the agent runs caddy validate/reload as this user
	GID int      // so files caddy creates (its local CA, certificates) stay its own

	// docker kind
	Container string
	Addrs     []string // container IPs, for health checks
	Ports     map[uint32]uint32
}

// Editable reports whether config changes can be applied.
func (s *Server) Editable() bool { return s.HostPath != "" && s.NotEditableReason == "" }

// cmd builds a command that runs the server's own binary with args.
func (s *Server) cmd(ctx context.Context, stdin []byte, args ...string) *exec.Cmd {
	var c *exec.Cmd
	if s.Kind == "docker" {
		da := []string{"exec"}
		if stdin != nil {
			da = append(da, "-i")
		}
		da = append(da, s.Container, s.Software)
		c = exec.CommandContext(ctx, "docker", append(da, args...)...)
	} else {
		c = exec.CommandContext(ctx, s.Bin, args...)
		c.Dir = s.Dir
		c.Env = s.Env
		if s.UID > 0 && os.Geteuid() == 0 {
			asUser(c, s.UID, s.GID)
		}
	}
	if stdin != nil {
		c.Stdin = bytes.NewReader(stdin)
	}
	c.WaitDelay = 2 * time.Second
	return c
}

// run executes the server binary and returns combined output.
func (s *Server) run(ctx context.Context, timeout time.Duration, stdin []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var out bytes.Buffer
	c := s.cmd(ctx, stdin, args...)
	c.Stdout, c.Stderr = &out, &out
	err := c.Run()
	if ctx.Err() == context.DeadlineExceeded {
		err = errors.New("timed out")
	}
	return out.Bytes(), err
}

// adapterArgs returns --adapter for non-JSON configs.
func (s *Server) adapterArgs() []string {
	if s.Adapter == "" || s.Adapter == "json" {
		return nil
	}
	return []string{"--adapter", s.Adapter}
}

// Adapt converts the server's config to Caddy JSON.
func (s *Server) Adapt(ctx context.Context) ([]byte, error) {
	if s.Adapter == "json" {
		return s.ReadConfig(ctx)
	}
	var stdout, stderr bytes.Buffer
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	c := s.cmd(ctx, nil, append([]string{"adapt", "--config", s.ConfigPath}, s.adapterArgs()...)...)
	c.Stdout, c.Stderr = &stdout, &stderr
	if err := c.Run(); err != nil {
		return nil, fmt.Errorf("adapt: %s", firstLine(stderr.String(), err))
	}
	return stdout.Bytes(), nil
}

// ReadConfig returns the config file's current content.
func (s *Server) ReadConfig(ctx context.Context) ([]byte, error) {
	if s.HostPath != "" {
		return os.ReadFile(s.HostPath)
	}
	if s.Kind == "docker" {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "docker", "exec", s.Container, "cat", s.ConfigPath).Output()
		if err != nil {
			return nil, fmt.Errorf("read %s in %s: %w", s.ConfigPath, s.Container, err)
		}
		return out, nil
	}
	return nil, errors.New("config file not reachable")
}

// version asks the binary for its version (first token, e.g. "v2.11.9").
func (s *Server) version(ctx context.Context) string {
	out, err := s.run(ctx, 5*time.Second, nil, "version")
	if err != nil {
		return ""
	}
	f := strings.Fields(string(out))
	for _, w := range f {
		if strings.HasPrefix(w, "v") && strings.Count(w, ".") >= 1 {
			return w
		}
	}
	if len(f) > 0 {
		return f[0]
	}
	return ""
}

func firstLine(s string, fallback error) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback.Error()
	}
	// Caddy logs JSON lines; the last line usually holds the error.
	lines := strings.Split(s, "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// softwareOf maps a binary path to the software we support.
func softwareOf(bin string) string {
	switch filepath.Base(bin) {
	case "caddy":
		return "caddy"
	case "frankenphp":
		return "frankenphp"
	}
	return ""
}

// parseRunArgs reads --config / --adapter from a `caddy run` command line.
// ok is false unless the subcommand is run (or start, which forks run).
func parseRunArgs(args []string) (config, adapter string, ok bool) {
	if len(args) < 2 {
		return "", "", false
	}
	switch args[1] {
	case "run", "start", "php-server": // php-server: FrankenPHP's built-in config, no file
	default:
		return "", "", false
	}
	if args[1] == "php-server" {
		return "", "", true
	}
	for i := 2; i < len(args); i++ {
		a := args[i]
		val := func() string {
			if eq := strings.IndexByte(a, '='); eq >= 0 {
				return a[eq+1:]
			}
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch {
		case a == "--config" || a == "-c" || strings.HasPrefix(a, "--config="):
			config = val()
		case a == "--adapter" || a == "-a" || strings.HasPrefix(a, "--adapter="):
			adapter = val()
		}
	}
	return config, adapter, true
}

// guessAdapter mirrors Caddy: files named Caddyfile* use the caddyfile adapter.
func guessAdapter(config, adapter string) string {
	if adapter != "" {
		return adapter
	}
	base := filepath.Base(config)
	if strings.HasPrefix(base, "Caddyfile") || strings.HasSuffix(base, ".caddyfile") || strings.HasSuffix(base, ".Caddyfile") {
		return "caddyfile"
	}
	if strings.HasSuffix(base, ".json") {
		return "json"
	}
	return "caddyfile"
}

// dockerSh runs a shell snippet inside a container, optionally with stdin.
func dockerSh(ctx context.Context, container string, stdin []byte, script string) *exec.Cmd {
	args := []string{"exec"}
	if stdin != nil {
		args = append(args, "-i")
	}
	args = append(args, container, "sh", "-c", script)
	c := exec.CommandContext(ctx, "docker", args...)
	if stdin != nil {
		c.Stdin = bytes.NewReader(stdin)
	}
	return c
}

// logLine turns one of Caddy's JSON log lines into "level: msg: error".
func logLine(l string) string {
	l = strings.TrimSpace(l)
	if !strings.HasPrefix(l, "{") {
		return l
	}
	var m map[string]any
	if json.Unmarshal([]byte(l), &m) != nil {
		return l
	}
	parts := []string{}
	if lv, _ := m["level"].(string); lv != "" && lv != "info" {
		parts = append(parts, lv)
	}
	if msg, _ := m["msg"].(string); msg != "" {
		parts = append(parts, msg)
	}
	if e, _ := m["error"].(string); e != "" {
		parts = append(parts, e)
	}
	if len(parts) == 0 {
		return l
	}
	return strings.Join(parts, ": ")
}
