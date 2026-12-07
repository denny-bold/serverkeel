package caddy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// Fragments are the site blocks Fleet Console manages itself (App Store apps
// and web stack sites): one file each in fleet.d/ next to the Caddyfile,
// pulled in by a single import line. People keep editing the main file; the
// console only ever writes its own fragments.

const FragmentDir = "fleet.d"

var importLine = "import " + FragmentDir + "/*.caddy"

var fragmentName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,80}$`)

var fragMu sync.Mutex

var ErrNoHostCaddy = errors.New("no_host_caddy")

// HostCaddy returns the first editable Caddy running on the host itself
// (not in a container), which is the one that can reach 127.0.0.1 ports.
func (m *Monitor) HostCaddy() *Server {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.servers {
		if s.Kind == "host" && s.Editable() && (s.Adapter == "" || s.Adapter == "caddyfile") {
			return s
		}
	}
	return nil
}

func (s *Server) fragmentPath(name string) (string, error) {
	if !fragmentName.MatchString(name) {
		return "", fmt.Errorf("bad fragment name %q", name)
	}
	return filepath.Join(filepath.Dir(s.HostPath), FragmentDir, name+".caddy"), nil
}

// ensureImport adds the import line to the main Caddyfile once.
func (s *Server) ensureImport(ctx context.Context) (string, error) {
	cur, err := os.ReadFile(s.HostPath)
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(cur), "\n") {
		if strings.TrimSpace(l) == importLine {
			return "", nil
		}
	}
	if err := os.MkdirAll(filepath.Join(filepath.Dir(s.HostPath), FragmentDir), 0o755); err != nil {
		return "", err
	}
	next := append(bytes.TrimRight(cur, "\n"), []byte("\n\n# Sites and apps added by Fleet Console, one file each.\n"+importLine+"\n")...)
	_, out, err := s.Apply(ctx, next, Sum(cur))
	return out, err
}

// PutFragment writes (or replaces) one fragment, validates the whole config
// and reloads. On any failure the previous fragment (or none) is put back.
func (s *Server) PutFragment(ctx context.Context, name string, content []byte) (string, error) {
	if !s.Editable() {
		return s.NotEditableReason, ErrNotEditable
	}
	if s.Adapter != "" && s.Adapter != "caddyfile" {
		return "this Caddy uses a " + s.Adapter + " config; fragments need a Caddyfile", ErrNotEditable
	}
	path, err := s.fragmentPath(name)
	if err != nil {
		return "", err
	}
	fragMu.Lock()
	defer fragMu.Unlock()
	if out, err := s.ensureImport(ctx); err != nil {
		return out, err
	}
	old, hadOld := []byte(nil), false
	if b, err := os.ReadFile(path); err == nil {
		old, hadOld = b, true
	}
	restore := func() {
		if hadOld {
			_ = os.WriteFile(path, old, 0o644)
		} else {
			_ = os.Remove(path)
		}
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		return "", err
	}
	main, err := os.ReadFile(s.HostPath)
	if err != nil {
		restore()
		return "", err
	}
	if out, err := s.Validate(ctx, main); err != nil {
		restore()
		return out, err
	}
	if out, err := s.reload(ctx); err != nil {
		restore()
		out2, _ := s.reload(context.WithoutCancel(ctx))
		return strings.TrimSpace(out + "\n" + out2), ErrReloadFailed
	}
	return "", nil
}

// RemoveFragment deletes one fragment and reloads; a missing fragment is fine.
func (s *Server) RemoveFragment(ctx context.Context, name string) (string, error) {
	path, err := s.fragmentPath(name)
	if err != nil {
		return "", err
	}
	fragMu.Lock()
	defer fragMu.Unlock()
	old, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err := os.Remove(path); err != nil {
		return "", err
	}
	if out, err := s.reload(ctx); err != nil {
		_ = os.WriteFile(path, old, 0o644)
		_, _ = s.reload(context.WithoutCancel(ctx))
		return out, ErrReloadFailed
	}
	return "", nil
}

// Fragment returns a fragment's current content ("" when there is none).
func (s *Server) Fragment(name string) string {
	path, err := s.fragmentPath(name)
	if err != nil {
		return ""
	}
	b, _ := os.ReadFile(path)
	return string(b)
}

// SetServers replaces what the monitor knows, without scanning. For tests in
// packages that use the monitor (apps, stack).
func (m *Monitor) SetServers(s ...*Server) {
	m.mu.Lock()
	m.servers = s
	m.mu.Unlock()
}

// Fragments lists the fragment names Fleet Console has written.
func (s *Server) Fragments() []string {
	m, _ := filepath.Glob(filepath.Join(filepath.Dir(s.HostPath), FragmentDir, "*.caddy"))
	out := make([]string, 0, len(m))
	for _, p := range m {
		out = append(out, strings.TrimSuffix(filepath.Base(p), ".caddy"))
	}
	return out
}
