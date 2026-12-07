//go:build !windows

// Package terminal runs interactive login shells on a PTY for the panel's
// browser terminal. Each terminal belongs to the gateway stream it was opened
// on; when that stream drops, CloseAll hangs every shell up.
package terminal

import (
	"bufio"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/creack/pty"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

const (
	readChunk = 32 << 10
	killAfter = 3 * time.Second // SIGHUP first, SIGKILL if the shell ignores it
	drainWait = 200 * time.Millisecond
)

type Config struct {
	Enabled bool
	Max     int           // concurrent terminals
	Idle    time.Duration // close after no input or output for this long; 0 = never
	Shell   string        // empty = the agent user's login shell
	// GuestConsole allows TerminalOpen.guest: a Proxmox guest's console via
	// qm terminal (VMs with a serial port) or pct console (containers).
	GuestConsole bool
	PveRoot      string // Proxmox cluster filesystem; empty = /etc/pve
	ToolDir      string // where qm/pct live; empty = PATH, then /usr/sbin
	// ContainerShell allows TerminalOpen.container: a shell inside a running
	// Docker container (docker exec).
	ContainerShell bool
	DockerBin      string               // empty = docker on PATH
	Inspect        func(id string) bool // tests: is the container running
}

// Emit sends one message on the stream the terminal was opened on.
type Emit func(*fleetv1.AgentMessage)

type Manager struct {
	cfg Config
	log *slog.Logger

	mu    sync.Mutex
	terms map[string]*term
	wg    sync.WaitGroup
}

type term struct {
	id     string
	f      *os.File
	cmd    *exec.Cmd
	last   atomic.Int64 // unix nanos of last activity
	reason atomic.Value // string: why we closed it, "" when the shell exited on its own
	once   sync.Once
}

func New(cfg Config, log *slog.Logger) *Manager {
	if cfg.Max <= 0 {
		cfg.Max = 4
	}
	m := &Manager{cfg: cfg, log: log, terms: map[string]*term{}}
	if cfg.Idle > 0 {
		go m.reapIdle()
	}
	return m
}

// Count reports open terminals.
func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.terms)
}

// Open starts a shell. Failures are reported to the gateway as TerminalClosed.
func (m *Manager) Open(o *fleetv1.TerminalOpen, emit Emit) {
	id := o.GetSessionId()
	fail := func(code string) {
		emit(closed(id, -1, code))
	}
	if !m.cfg.Enabled {
		fail("terminal_disabled")
		return
	}
	if id == "" {
		fail("start_failed")
		return
	}

	m.mu.Lock()
	if _, dup := m.terms[id]; dup {
		m.mu.Unlock()
		return
	}
	if len(m.terms) >= m.cfg.Max {
		m.mu.Unlock()
		fail("too_many_terminals")
		return
	}
	t := &term{id: id}
	m.terms[id] = t // reserve the slot before the (slowish) start
	m.mu.Unlock()

	var cmd *exec.Cmd
	var err error
	guest := o.GetGuest()
	container := o.GetContainer()
	if container != nil {
		var code string
		if cmd, code = m.containerCommand(container); code != "" {
			m.remove(id)
			fail(code)
			return
		}
	} else if guest != nil {
		var code string
		if cmd, code = m.guestCommand(guest); code != "" {
			m.remove(id)
			fail(code)
			return
		}
	} else {
		cmd, err = m.shellCommand()
	}
	if err == nil {
		t.cmd = cmd
		t.f, err = pty.StartWithSize(cmd, size(o.GetCols(), o.GetRows()))
	}
	if err != nil {
		m.log.Error("terminal start failed", "session", id, "err", err)
		m.remove(id)
		fail("start_failed")
		return
	}
	t.reason.Store("")
	t.touch()
	if container != nil {
		m.log.Info("container shell opened", "session", id, "by", o.GetOpenedBy(), "container", container.GetId(), "user", container.GetUser(), "pid", cmd.Process.Pid)
	} else if guest != nil {
		m.log.Info("guest console opened", "session", id, "by", o.GetOpenedBy(), "kind", guest.GetKind(), "vmid", guest.GetVmid(), "pid", cmd.Process.Pid)
	} else {
		m.log.Info("terminal opened", "session", id, "by", o.GetOpenedBy(), "pid", cmd.Process.Pid)
	}

	m.wg.Add(1)
	go m.run(t, emit)
}

func (m *Manager) run(t *term, emit Emit) {
	defer m.wg.Done()

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, readChunk)
		for {
			n, err := t.f.Read(buf)
			if n > 0 {
				t.touch()
				data := make([]byte, n)
				copy(data, buf[:n])
				emit(&fleetv1.AgentMessage{Body: &fleetv1.AgentMessage_TerminalOutput{
					TerminalOutput: &fleetv1.TerminalOutput{SessionId: t.id, Data: data},
				}})
			}
			if err != nil {
				return // EIO once the shell and its children let go of the tty
			}
		}
	}()

	code := 0
	if err := t.cmd.Wait(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	// A background job can keep the tty open after the shell is gone; give the
	// last output a moment, then cut it off.
	select {
	case <-readDone:
	case <-time.After(drainWait):
	}
	killSession(t.cmd.Process.Pid, syscall.SIGKILL) // jobs left behind by the shell
	_ = t.f.Close()
	<-readDone

	m.remove(t.id)
	reason, _ := t.reason.Load().(string)
	emit(closed(t.id, int32(code), reason))
	m.log.Info("terminal closed", "session", t.id, "exit", code, "reason", reason)
}

// Input writes keystrokes. Unknown sessions are ignored.
func (m *Manager) Input(in *fleetv1.TerminalInput) {
	if t := m.get(in.GetSessionId()); t != nil && t.f != nil {
		t.touch()
		_, _ = t.f.Write(in.GetData())
	}
}

func (m *Manager) Resize(r *fleetv1.TerminalResize) {
	if t := m.get(r.GetSessionId()); t != nil && t.f != nil {
		_ = pty.Setsize(t.f, size(r.GetCols(), r.GetRows()))
	}
}

// Close hangs up one terminal (the browser tab went away).
func (m *Manager) Close(id string) {
	if t := m.get(id); t != nil {
		t.hangup("")
	}
}

// CloseAll hangs up every terminal and waits for them to finish.
func (m *Manager) CloseAll() {
	m.mu.Lock()
	all := make([]*term, 0, len(m.terms))
	for _, t := range m.terms {
		all = append(all, t)
	}
	m.mu.Unlock()
	for _, t := range all {
		t.hangup("stream_closed")
	}
	m.wg.Wait()
}

func (m *Manager) reapIdle() {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for range tick.C {
		cut := time.Now().Add(-m.cfg.Idle).UnixNano()
		m.mu.Lock()
		var idle []*term
		for _, t := range m.terms {
			if t.cmd != nil && t.last.Load() < cut {
				idle = append(idle, t)
			}
		}
		m.mu.Unlock()
		for _, t := range idle {
			t.hangup("idle_timeout")
		}
	}
}

func (m *Manager) get(id string) *term {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.terms[id]
}

func (m *Manager) remove(id string) {
	m.mu.Lock()
	delete(m.terms, id)
	m.mu.Unlock()
}

func (t *term) touch() { t.last.Store(time.Now().UnixNano()) }

// hangup sends SIGHUP to everything in the shell's session, then SIGKILL.
// The whole session, not just the shell's process group: with job control,
// foreground jobs (top, sleep, an editor) run in their own process groups
// and would otherwise keep running and hold the tty open.
func (t *term) hangup(reason string) {
	t.once.Do(func() {
		if t.cmd == nil || t.cmd.Process == nil {
			return
		}
		t.reason.Store(reason)
		sid := t.cmd.Process.Pid // pty.Start makes the shell a session leader
		killSession(sid, syscall.SIGHUP)
		time.AfterFunc(killAfter, func() { killSession(sid, syscall.SIGKILL) })
	})
}

// shellCommand builds a login shell for the user the agent runs as.
func (m *Manager) shellCommand() (*exec.Cmd, error) {
	home, shell := userEntry(os.Getuid())
	if m.cfg.Shell != "" {
		shell = m.cfg.Shell
	}
	for _, s := range []string{shell, "/bin/bash", "/bin/sh"} {
		if s == "" {
			continue
		}
		if st, err := os.Stat(s); err == nil && !st.IsDir() {
			shell = s
			break
		}
	}
	if shell == "" {
		return nil, errors.New("no shell found")
	}
	if home == "" {
		home = "/"
	}
	user := "root"
	if u := os.Getenv("USER"); u != "" {
		user = u
	} else if os.Getuid() != 0 {
		user = strconv.Itoa(os.Getuid())
	}
	lang := os.Getenv("LANG")
	if lang == "" {
		lang = "C.UTF-8"
	}

	cmd := &exec.Cmd{
		Path: shell,
		Args: []string{"-" + filepath.Base(shell)}, // leading dash = login shell
		Dir:  home,
		Env: []string{
			"TERM=xterm-256color", "COLORTERM=truecolor",
			"HOME=" + home, "SHELL=" + shell, "USER=" + user, "LOGNAME=" + user,
			"LANG=" + lang,
			"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"FLEET_TERMINAL=1",
		},
	}
	return cmd, nil
}

// userEntry reads home and shell for uid from /etc/passwd (no cgo).
func userEntry(uid int) (home, shell string) {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return "", ""
	}
	defer f.Close()
	want := strconv.Itoa(uid)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Split(sc.Text(), ":")
		if len(p) >= 7 && p[2] == want {
			return p[5], p[6]
		}
	}
	return "", ""
}

func size(cols, rows uint32) *pty.Winsize {
	if cols == 0 || cols > 1000 {
		cols = 120
	}
	if rows == 0 || rows > 500 {
		rows = 32
	}
	return &pty.Winsize{Cols: uint16(cols), Rows: uint16(rows)}
}

func closed(id string, code int32, reason string) *fleetv1.AgentMessage {
	return &fleetv1.AgentMessage{Body: &fleetv1.AgentMessage_TerminalClosed{
		TerminalClosed: &fleetv1.TerminalClosed{SessionId: id, ExitCode: code, Error: reason},
	}}
}
