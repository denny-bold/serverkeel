package hostadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ErrCheck is a file that failed its check; nothing was changed.
var ErrCheck = errors.New("check_failed")

// Check is how a file is checked when it is saved from the editor. Before:
// the new content, in a temporary file, before it replaces the old one. After:
// the whole service config is tested once the file is in place, and the old
// content comes back if the test fails (nginx and Apache can only test their
// whole config, not one file).
type Check struct {
	Name   string
	Before func(ctx context.Context, tmp string) error
	After  func(ctx context.Context) error
}

// Checker picks and runs checks. Run and Look are swapped in tests.
type Checker struct {
	Run  func(ctx context.Context, name string, args ...string) ([]byte, error)
	Look func(name string) bool
}

func (c *Checker) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if c.Run != nil {
		return c.Run(ctx, name, args...)
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func (c *Checker) has(name string) bool {
	if c.Look != nil {
		return c.Look(name)
	}
	_, err := exec.LookPath(name)
	return err == nil
}

func (c *Checker) tool(name string, args ...string) func(context.Context, string) error {
	return func(ctx context.Context, tmp string) error {
		a := make([]string, len(args))
		for i, x := range args {
			a[i] = strings.ReplaceAll(x, "{}", tmp)
		}
		out, err := c.run(ctx, name, a...)
		if err != nil {
			return fmt.Errorf("%w: %s", ErrCheck, tidy(out, tmp, err))
		}
		return nil
	}
}

func (c *Checker) whole(name string, args ...string) func(context.Context) error {
	return func(ctx context.Context) error {
		out, err := c.run(ctx, name, args...)
		if err != nil {
			return fmt.Errorf("%w: %s", ErrCheck, tidy(out, "", err))
		}
		return nil
	}
}

func tidy(out []byte, tmp string, err error) string {
	s := strings.TrimSpace(string(out))
	if s == "" {
		s = err.Error()
	}
	if tmp != "" {
		s = strings.ReplaceAll(s, tmp, filepath.Base(tmp))
	}
	if len(s) > 1500 {
		s = s[:1500] + "…"
	}
	return s
}

// checkOverride lets tests pick the check for any path.
var checkOverride func(p string) *Check

// For returns the check for a path, or nil when there is none (or the tool isn't installed).
func (c *Checker) For(p string) *Check {
	if checkOverride != nil {
		return checkOverride(p)
	}
	base := filepath.Base(p)
	ext := strings.ToLower(filepath.Ext(base))
	in := func(dirs ...string) bool {
		for _, d := range dirs {
			if strings.HasPrefix(p, d) {
				return true
			}
		}
		return false
	}
	switch {
	case p == "/etc/sudoers" || in("/etc/sudoers.d/"):
		if c.has("visudo") {
			return &Check{Name: "visudo -c", Before: c.tool("visudo", "-cf", "{}")}
		}
	case p == "/etc/ssh/sshd_config" || in("/etc/ssh/sshd_config.d/"):
		if c.has("sshd") && p == "/etc/ssh/sshd_config" {
			return &Check{Name: "sshd -t", Before: c.tool("sshd", "-t", "-f", "{}")}
		}
		if c.has("sshd") {
			return &Check{Name: "sshd -t", After: c.whole("sshd", "-t")}
		}
	case in("/etc/nginx/"):
		if c.has("nginx") {
			return &Check{Name: "nginx -t", After: c.whole("nginx", "-t")}
		}
	case in("/etc/apache2/", "/etc/httpd/"):
		for _, t := range []string{"apache2ctl", "apachectl"} {
			if c.has(t) {
				return &Check{Name: t + " configtest", After: c.whole(t, "configtest")}
			}
		}
	case base == "Caddyfile" || ext == ".caddyfile" || ext == ".caddy":
		if c.has("caddy") {
			return &Check{Name: "caddy validate", Before: c.tool("caddy", "validate", "--adapter", "caddyfile", "--config", "{}")}
		}
	case ext == ".php":
		if c.has("php") {
			return &Check{Name: "php -l", Before: c.tool("php", "-l", "{}")}
		}
	case ext == ".json":
		return &Check{Name: "JSON", Before: checkJSON}
	case ext == ".yml" || ext == ".yaml":
		return &Check{Name: "YAML", Before: checkYAML}
	case ext == ".service" || ext == ".timer" || ext == ".socket" || ext == ".mount" || ext == ".path" || ext == ".target":
		if c.has("systemd-analyze") {
			return &Check{Name: "systemd-analyze verify", Before: c.unit(base)}
		}
	}
	return nil
}

// unit checks a unit file under its own name (systemd-analyze reads the type from it).
func (c *Checker) unit(name string) func(context.Context, string) error {
	return func(ctx context.Context, tmp string) error {
		dir, err := os.MkdirTemp("", "fleet-unit-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		b, err := os.ReadFile(tmp)
		if err != nil {
			return err
		}
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, b, 0o644); err != nil {
			return err
		}
		out, err := c.run(ctx, "systemd-analyze", "verify", f)
		// verify also complains about other units on the box; only lines naming this file count.
		var mine []string
		for _, l := range strings.Split(string(out), "\n") {
			if strings.Contains(l, f) || strings.Contains(l, name+":") {
				mine = append(mine, strings.ReplaceAll(l, f, name))
			}
		}
		if err != nil && len(mine) > 0 {
			return fmt.Errorf("%w: %s", ErrCheck, strings.Join(mine, "\n"))
		}
		return nil
	}
}

func checkJSON(_ context.Context, tmp string) error {
	b, err := os.ReadFile(tmp)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		var se *json.SyntaxError
		if errors.As(err, &se) {
			line := bytes.Count(b[:min(int(se.Offset), len(b))], []byte("\n")) + 1
			return fmt.Errorf("%w: line %d: %s", ErrCheck, line, se.Error())
		}
		return fmt.Errorf("%w: %s", ErrCheck, err.Error())
	}
	return nil
}

func checkYAML(_ context.Context, tmp string) error {
	fh, err := os.Open(tmp)
	if err != nil {
		return err
	}
	defer fh.Close()
	dec := yaml.NewDecoder(fh)
	for {
		var v any
		if err := dec.Decode(&v); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("%w: %s", ErrCheck, err.Error())
		}
	}
}
