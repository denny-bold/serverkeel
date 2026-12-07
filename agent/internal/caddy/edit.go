package caddy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// MaxConfigBytes caps configs the agent will accept for validate/apply.
const MaxConfigBytes = 512 << 10

// KeepBackups is how many earlier versions are kept next to the config.
const KeepBackups = 10

// Errors that map to a CommandResult error code.
var (
	ErrNotEditable     = errors.New("not_editable")
	ErrChangedOnServer = errors.New("changed_on_server")
	ErrInvalid         = errors.New("invalid_config")
	ErrReloadFailed    = errors.New("reload_failed")
	ErrTooLarge        = errors.New("too_large")
)

func Sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Validate checks content as a config for this server without touching the
// live file. The candidate is written next to the real config (so relative
// imports resolve the same way) and validated with the server's own binary,
// environment and modules, then removed.
func (s *Server) Validate(ctx context.Context, content []byte) (output string, err error) {
	if len(content) > MaxConfigBytes {
		return "", ErrTooLarge
	}
	path, cleanup, err := s.stage(ctx, content)
	if err != nil {
		return "", err
	}
	defer cleanup()
	args := append([]string{"validate", "--config", path}, s.adapterArgs()...)
	out, err := s.run(ctx, 60*time.Second, nil, args...)
	if err != nil {
		return tidy(out, path, s.ConfigPath), ErrInvalid
	}
	return tidy(out, path, s.ConfigPath), nil
}

// stage writes a candidate config where the server can read it.
func (s *Server) stage(ctx context.Context, content []byte) (path string, cleanup func(), err error) {
	name := ".fleet-validate-" + fmt.Sprint(time.Now().UnixNano()) + "-" + filepath.Base(s.ConfigPath)
	path = filepath.Join(filepath.Dir(s.ConfigPath), name)
	if s.Kind == "docker" {
		// docker exec -i <c> sh -c 'cat > path'
		c := dockerSh(ctx, s.Container, content, "cat > "+shellQuote(path))
		if out, err := c.CombinedOutput(); err != nil {
			// The image may have no shell or a read-only /etc/caddy: fall back to /tmp.
			path = "/tmp/" + name
			c = dockerSh(ctx, s.Container, content, "cat > "+shellQuote(path))
			if out2, err2 := c.CombinedOutput(); err2 != nil {
				return "", nil, fmt.Errorf("copy config into %s: %s %s", s.Container, strings.TrimSpace(string(out)), strings.TrimSpace(string(out2)))
			}
		}
		return path, func() { _ = dockerSh(context.Background(), s.Container, nil, "rm -f "+shellQuote(path)).Run() }, nil
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		return "", nil, err
	}
	if s.UID > 0 && os.Geteuid() == 0 {
		_ = os.Chown(path, s.UID, s.GID) // validate runs as the server's own user
	}
	return path, func() { _ = os.Remove(path) }, nil
}

// Apply validates content, backs up the current file, writes the new one in
// place (keeping the inode, so single-file Docker bind mounts see it) and
// reloads the server. If the reload fails the old file is put back and the
// server is reloaded with it, so the file always matches what is running.
//
// expectSum is the SHA-256 of the file the editor started from; if the file
// changed on the server since, nothing is written.
func (s *Server) Apply(ctx context.Context, content []byte, expectSum string) (backup, output string, err error) {
	if !s.Editable() {
		return "", s.NotEditableReason, ErrNotEditable
	}
	if len(content) > MaxConfigBytes {
		return "", "", ErrTooLarge
	}
	current, err := os.ReadFile(s.HostPath)
	if err != nil {
		return "", "", err
	}
	if expectSum != "" && Sum(current) != expectSum {
		return "", "", ErrChangedOnServer
	}
	if out, err := s.Validate(ctx, content); err != nil {
		return "", out, err
	}

	backup = fmt.Sprintf("%s.fleet-%s.bak", s.HostPath, time.Now().UTC().Format("20060102T150405Z"))
	st, err := os.Stat(s.HostPath)
	if err != nil {
		return "", "", err
	}
	if err := os.WriteFile(backup, current, st.Mode().Perm()); err != nil {
		return "", "", fmt.Errorf("backup: %w", err)
	}
	pruneBackups(s.HostPath)

	if err := writeInPlace(s.HostPath, content); err != nil {
		_ = writeInPlace(s.HostPath, current)
		return backup, "", fmt.Errorf("write: %w", err)
	}
	out, rerr := s.reload(ctx)
	if rerr != nil {
		// Put the running version back on disk and make sure it is what runs,
		// even if the command was cancelled meanwhile.
		_ = writeInPlace(s.HostPath, current)
		out2, _ := s.reload(context.WithoutCancel(ctx))
		return backup, strings.TrimSpace(out + "\n" + out2), ErrReloadFailed
	}
	return backup, out, nil
}

func (s *Server) reload(ctx context.Context) (string, error) {
	args := append([]string{"reload", "--config", s.ConfigPath}, s.adapterArgs()...)
	out, err := s.run(ctx, 60*time.Second, nil, args...)
	return tidy(out, "", ""), err
}

func writeInPlace(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func pruneBackups(path string) {
	matches, _ := filepath.Glob(path + ".fleet-*.bak")
	if len(matches) <= KeepBackups {
		return
	}
	sort.Strings(matches) // timestamps sort lexically
	for _, m := range matches[:len(matches)-KeepBackups] {
		_ = os.Remove(m)
	}
}

// tidy makes Caddy's output readable: the staged file name becomes the real
// one, and JSON log lines become "level: msg (error)".
func tidy(out []byte, staged, real string) string {
	s := string(out)
	if staged != "" {
		s = strings.ReplaceAll(s, staged, real)
	}
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		lines = append(lines, logLine(l))
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
