// Package sysadmin manages the operating system around the apps: package
// updates and reboots, cron jobs and systemd timers, the firewall (ufw or
// firewalld), fail2ban, Linux users with their SSH keys, and the SSH
// server's login settings. Secrets (passwords) go to programs on stdin,
// never on a command line.
package sysadmin

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Errors the panel maps to codes.
var (
	ErrInvalid     = errors.New("invalid")
	ErrNotFound    = errors.New("not_found")
	ErrDenied      = errors.New("denied")
	ErrConflict    = errors.New("conflict")
	ErrUnsupported = errors.New("unsupported")
)

// Cmd is one program run.
type Cmd struct {
	Name   string
	Args   []string
	Env    []string
	Stdin  io.Reader
	Stdout io.Writer
}

// Result of a run: exit code and stderr (stdout goes to Cmd.Stdout).
type Result struct {
	Code   int
	Stderr string
}

// Runner runs a program. Tests replace it.
type Runner func(ctx context.Context, c Cmd) (Result, error)

func execRunner(ctx context.Context, c Cmd) (Result, error) {
	x := exec.CommandContext(ctx, c.Name, c.Args...)
	x.Env = append(append(os.Environ(), "LC_ALL=C", "LANG=C"), c.Env...)
	x.Stdin = c.Stdin
	x.Stdout = c.Stdout
	var errb tail
	x.Stderr = &errb
	x.WaitDelay = 10 * time.Second
	err := x.Run()
	res := Result{Stderr: strings.TrimSpace(errb.String())}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		res.Code = ee.ExitCode()
		return res, nil
	}
	return res, err
}

type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 16384 {
		t.b = t.b[len(t.b)-16384:]
	}
	return len(p), nil
}
func (t *tail) String() string { return string(t.b) }

// System is the machine's OS, with its programs and files injectable for tests.
type System struct {
	Run      Runner
	Look     func(name string) bool
	ReadFile func(path string) ([]byte, error)
	// WriteFile writes a file atomically with mode (and owner uid/gid when >= 0).
	WriteFile func(path string, data []byte, mode os.FileMode, uid, gid int) error
	Stat      func(path string) (os.FileInfo, error)
	ReadDir   func(path string) ([]os.DirEntry, error)
	MkdirAll  func(path string, mode os.FileMode, uid, gid int) error
	Now       func() time.Time
	// Fetch downloads a small file (package repository keys); nil uses HTTPS.
	Fetch func(ctx context.Context, url string) ([]byte, error)
	// Interfaces and SendUDP: network interfaces and a UDP send (Wake-on-LAN); nil uses the real ones.
	Interfaces func() []Nic
	SendUDP    func(addr string, b []byte) error
}

func (s *System) run(ctx context.Context, c Cmd) (Result, error) {
	if s.Run != nil {
		return s.Run(ctx, c)
	}
	return execRunner(ctx, c)
}

// out runs a program and returns stdout; a non-zero exit is an error with stderr.
func (s *System) out(ctx context.Context, name string, args ...string) (string, error) {
	var b bytes.Buffer
	r, err := s.run(ctx, Cmd{Name: name, Args: args, Stdout: &b})
	if err != nil {
		return b.String(), err
	}
	if r.Code != 0 {
		msg := r.Stderr
		if msg == "" {
			msg = strings.TrimSpace(b.String())
		}
		if msg == "" {
			msg = name + " exited with " + itoa(r.Code)
		}
		return b.String(), errors.New(msg)
	}
	return b.String(), nil
}

// code runs a program and returns stdout and its exit code (errors only when it couldn't start).
func (s *System) code(ctx context.Context, name string, args ...string) (string, int, error) {
	var b bytes.Buffer
	r, err := s.run(ctx, Cmd{Name: name, Args: args, Stdout: &b})
	return b.String(), r.Code, err
}

func (s *System) look(n string) bool {
	if s.Look != nil {
		return s.Look(n)
	}
	_, err := exec.LookPath(n)
	return err == nil
}

func (s *System) read(p string) ([]byte, error) {
	if s.ReadFile != nil {
		return s.ReadFile(p)
	}
	return os.ReadFile(p)
}

func (s *System) exists(p string) bool {
	st := s.Stat
	if st == nil {
		st = os.Stat
	}
	_, err := st(p)
	return err == nil
}

func (s *System) stat(p string) (os.FileInfo, error) {
	if s.Stat != nil {
		return s.Stat(p)
	}
	return os.Stat(p)
}

func (s *System) readDir(p string) ([]os.DirEntry, error) {
	if s.ReadDir != nil {
		return s.ReadDir(p)
	}
	return os.ReadDir(p)
}

func (s *System) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *System) write(p string, data []byte, mode os.FileMode, uid, gid int) error {
	if s.WriteFile != nil {
		return s.WriteFile(p, data, mode, uid, gid)
	}
	return atomicWrite(p, data, mode, uid, gid)
}

func (s *System) mkdirAll(p string, mode os.FileMode, uid, gid int) error {
	if s.MkdirAll != nil {
		return s.MkdirAll(p, mode, uid, gid)
	}
	if err := os.MkdirAll(p, mode); err != nil {
		return err
	}
	if uid >= 0 {
		return os.Chown(p, uid, gid)
	}
	return nil
}

func atomicWrite(p string, data []byte, mode os.FileMode, uid, gid int) error {
	dir := p[:strings.LastIndex(p, "/")+1]
	f, err := os.CreateTemp(dir, ".fleet-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if uid >= 0 {
		if err := f.Chown(uid, gid); err != nil {
			f.Close()
			return err
		}
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), p)
}

func itoa(n int) string {
	neg := n < 0
	if neg {
		n = -n
	}
	b := []byte{}
	for {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
		if n == 0 {
			break
		}
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimRight(l, "\r"); strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
