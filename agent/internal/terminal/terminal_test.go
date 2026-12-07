//go:build !windows

package terminal

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

type sink struct {
	mu     sync.Mutex
	out    bytes.Buffer
	closed []*fleetv1.TerminalClosed
}

func (s *sink) emit(m *fleetv1.AgentMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o := m.GetTerminalOutput(); o != nil {
		s.out.Write(o.GetData())
	}
	if c := m.GetTerminalClosed(); c != nil {
		s.closed = append(s.closed, c)
	}
}

func (s *sink) wait(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		ok := cond()
		s.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t.Fatalf("timed out; output so far: %q closed: %v", s.out.String(), s.closed)
}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestShellRoundTripAndExitCode(t *testing.T) {
	m := New(Config{Enabled: true, Shell: "/bin/sh"}, quiet())
	s := &sink{}
	m.Open(&fleetv1.TerminalOpen{SessionId: "t1", Cols: 100, Rows: 30}, s.emit)

	m.Input(&fleetv1.TerminalInput{SessionId: "t1", Data: []byte("stty size; echo fleet-$((40+2))\n")})
	s.wait(t, func() bool { return strings.Contains(s.out.String(), "fleet-42") })
	if !strings.Contains(s.out.String(), "30 100") {
		t.Fatalf("pty size not applied: %q", s.out.String())
	}

	m.Resize(&fleetv1.TerminalResize{SessionId: "t1", Cols: 80, Rows: 24})
	m.Input(&fleetv1.TerminalInput{SessionId: "t1", Data: []byte("stty size; exit 7\n")})
	s.wait(t, func() bool { return len(s.closed) == 1 })
	if c := s.closed[0]; c.GetExitCode() != 7 || c.GetError() != "" || c.GetSessionId() != "t1" {
		t.Fatalf("closed = %+v", c)
	}
	if !strings.Contains(s.out.String(), "24 80") {
		t.Fatalf("resize not applied: %q", s.out.String())
	}
	if m.Count() != 0 {
		t.Fatal("terminal still registered")
	}
}

func TestCloseHangsUpTheShell(t *testing.T) {
	m := New(Config{Enabled: true, Shell: "/bin/sh"}, quiet())
	s := &sink{}
	m.Open(&fleetv1.TerminalOpen{SessionId: "t2"}, s.emit)
	m.Input(&fleetv1.TerminalInput{SessionId: "t2", Data: []byte("echo ready\n")})
	s.wait(t, func() bool { return strings.Contains(s.out.String(), "ready") })

	m.CloseAll()
	if len(s.closed) != 1 || s.closed[0].GetError() != "stream_closed" {
		t.Fatalf("closed = %v", s.closed)
	}
}

func TestDisabledAndLimit(t *testing.T) {
	s := &sink{}
	New(Config{Enabled: false}, quiet()).Open(&fleetv1.TerminalOpen{SessionId: "x"}, s.emit)
	if len(s.closed) != 1 || s.closed[0].GetError() != "terminal_disabled" {
		t.Fatalf("closed = %v", s.closed)
	}

	m := New(Config{Enabled: true, Max: 1, Shell: "/bin/sh"}, quiet())
	s2 := &sink{}
	m.Open(&fleetv1.TerminalOpen{SessionId: "a"}, s2.emit)
	m.Open(&fleetv1.TerminalOpen{SessionId: "b"}, s2.emit)
	s2.wait(t, func() bool { return len(s2.closed) == 1 })
	if s2.closed[0].GetSessionId() != "b" || s2.closed[0].GetError() != "too_many_terminals" {
		t.Fatalf("closed = %v", s2.closed)
	}
	m.CloseAll()
}

// Regression: with job control a foreground job runs in its own process group,
// so signalling only the shell's group left it running after Close.
func TestCloseKillsJobControlChildren(t *testing.T) {
	if _, err := os.Stat("/bin/bash"); err != nil {
		t.Skip("needs bash for job control")
	}
	m := New(Config{Enabled: true, Shell: "/bin/bash"}, quiet())
	s := &sink{}
	m.Open(&fleetv1.TerminalOpen{SessionId: "j"}, s.emit)
	marker := fmt.Sprintf("fleet-orphan-%d", time.Now().UnixNano())
	m.Input(&fleetv1.TerminalInput{SessionId: "j", Data: []byte("set -m; echo ready; (trap '' HUP; exec -a " + marker + " sleep 600) &\nfg\n")})
	s.wait(t, func() bool { return strings.Contains(s.out.String(), "ready") })
	time.Sleep(300 * time.Millisecond)
	m.CloseAll()
	s.wait(t, func() bool { return len(s.closed) == 1 })
	time.Sleep(4 * time.Second) // past the SIGHUP -> SIGKILL grace period
	if out, _ := exec.Command("pgrep", "-f", marker).Output(); len(out) > 0 {
		t.Fatalf("job survived close: pid %s", out)
	}
}

// Open runs synchronously, so input sent right behind it reaches the shell.
func TestInputImmediatelyAfterOpenIsNotLost(t *testing.T) {
	for i := 0; i < 20; i++ {
		m := New(Config{Enabled: true, Shell: "/bin/sh"}, quiet())
		s := &sink{}
		m.Open(&fleetv1.TerminalOpen{SessionId: "fast"}, s.emit)
		m.Input(&fleetv1.TerminalInput{SessionId: "fast", Data: []byte("echo fast-$((40+2)); exit\n")})
		s.wait(t, func() bool { return strings.Contains(s.out.String(), "fast-42") && len(s.closed) == 1 })
	}
}
