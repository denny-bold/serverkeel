//go:build windows

// Package terminal runs PowerShell on a Windows pseudo console (ConPTY) for
// the panel's browser terminal. Each terminal belongs to the gateway stream
// it was opened on; when that stream drops, CloseAll ends every shell. The
// shell and everything it starts live in a job object, so closing the
// terminal ends them all.
package terminal

import (
	"log/slog"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

const readChunk = 32 << 10

type Config struct {
	Enabled        bool
	Max            int           // concurrent terminals
	Idle           time.Duration // close after no input or output for this long; 0 = never
	Shell          string        // empty = pwsh.exe when installed, else Windows PowerShell
	GuestConsole   bool          // not on Windows
	ContainerShell bool          // not on Windows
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
	pc     windows.Handle // pseudo console
	in     *os.File       // our end: keystrokes
	out    *os.File       // our end: screen output
	proc   windows.Handle
	job    windows.Handle
	last   atomic.Int64
	reason atomic.Value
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

func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.terms)
}

func closed(id string, code int32, reason string) *fleetv1.AgentMessage {
	return &fleetv1.AgentMessage{Body: &fleetv1.AgentMessage_TerminalClosed{
		TerminalClosed: &fleetv1.TerminalClosed{SessionId: id, ExitCode: code, Error: reason},
	}}
}

func coord(cols, rows uint32) windows.Coord {
	if cols == 0 || cols > 1000 {
		cols = 120
	}
	if rows == 0 || rows > 500 {
		rows = 30
	}
	return windows.Coord{X: int16(cols), Y: int16(rows)}
}

// Open starts a shell. Failures are reported to the gateway as TerminalClosed.
func (m *Manager) Open(o *fleetv1.TerminalOpen, emit Emit) {
	id := o.GetSessionId()
	fail := func(code string) { emit(closed(id, -1, code)) }
	if !m.cfg.Enabled {
		fail("terminal_disabled")
		return
	}
	if id == "" {
		fail("start_failed")
		return
	}
	if o.GetGuest() != nil || o.GetContainer() != nil {
		fail("unsupported")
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
	m.terms[id] = t
	m.mu.Unlock()

	if err := m.start(t, coord(o.GetCols(), o.GetRows())); err != nil {
		m.log.Error("terminal start failed", "session", id, "err", err)
		m.remove(id)
		fail("start_failed")
		return
	}
	t.reason.Store("")
	t.touch()
	m.log.Info("terminal opened", "session", id, "by", o.GetOpenedBy())
	m.wg.Add(1)
	go m.run(t, emit)
}

func (m *Manager) shell() string {
	if m.cfg.Shell != "" {
		return m.cfg.Shell
	}
	if p, err := exec.LookPath("pwsh.exe"); err == nil {
		return p
	}
	if dir, err := windows.GetSystemDirectory(); err == nil {
		return dir + `\WindowsPowerShell\v1.0\powershell.exe`
	}
	return "powershell.exe"
}

func (m *Manager) start(t *term, size windows.Coord) (err error) {
	var ptyIn, inW, outR, ptyOut windows.Handle
	if err = windows.CreatePipe(&ptyIn, &inW, nil, 0); err != nil {
		return err
	}
	if err = windows.CreatePipe(&outR, &ptyOut, nil, 0); err != nil {
		windows.CloseHandle(ptyIn)
		windows.CloseHandle(inW)
		return err
	}
	// The pseudo console keeps its own copies of its ends.
	defer windows.CloseHandle(ptyIn)
	defer windows.CloseHandle(ptyOut)
	cleanup := func() {
		windows.CloseHandle(inW)
		windows.CloseHandle(outR)
	}
	if err = windows.CreatePseudoConsole(size, ptyIn, ptyOut, 0, &t.pc); err != nil {
		cleanup()
		return err
	}
	fail := func(e error) error {
		windows.ClosePseudoConsole(t.pc)
		cleanup()
		return e
	}

	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return fail(err)
	}
	defer attrs.Delete()
	// The attribute's value is the HPCON itself, not a pointer to it.
	if err = attrs.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, *(*unsafe.Pointer)(unsafe.Pointer(&t.pc)), unsafe.Sizeof(t.pc)); err != nil {
		return fail(err)
	}
	si := &windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(*si))
	si.Flags = windows.STARTF_USESTDHANDLES // no inherited std handles: the console provides them

	shell := m.shell()
	cmdLine, err := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{shell, "-NoLogo"}))
	if err != nil {
		return fail(err)
	}
	home := os.Getenv("SystemDrive") + `\`
	dir, _ := windows.UTF16PtrFromString(home)
	var pi windows.ProcessInformation
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_SUSPENDED)
	env := envBlock(append(os.Environ(), "TERM=xterm-256color"))
	if err = windows.CreateProcess(nil, cmdLine, nil, nil, false, flags, &env[0], dir, &si.StartupInfo, &pi); err != nil {
		return fail(err)
	}
	windows.CloseHandle(pi.Thread)

	// A job that ends everything the shell starts when the terminal closes.
	if job, jerr := windows.CreateJobObject(nil, nil); jerr == nil {
		info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
		info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
		if _, serr := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); serr == nil &&
			windows.AssignProcessToJobObject(job, pi.Process) == nil {
			t.job = job
		} else {
			windows.CloseHandle(job)
		}
	}
	if err = resume(pi.ThreadId); err != nil {
		windows.TerminateProcess(pi.Process, 1)
		windows.CloseHandle(pi.Process)
		if t.job != 0 {
			windows.CloseHandle(t.job)
		}
		return fail(err)
	}
	t.proc = pi.Process
	t.in = os.NewFile(uintptr(inW), "conpty-in")
	t.out = os.NewFile(uintptr(outR), "conpty-out")
	return nil
}

// resume starts the suspended main thread (the process was created
// suspended so it's in the job before it can start children).
func resume(threadID uint32) error {
	th, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, threadID)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(th)
	_, err = windows.ResumeThread(th)
	return err
}

// envBlock builds a UTF-16 environment block: KEY=value\0...\0\0.
func envBlock(env []string) []uint16 {
	var b []uint16
	for _, kv := range env {
		u, err := windows.UTF16FromString(kv)
		if err != nil {
			continue
		}
		b = append(b, u...)
	}
	return append(b, 0)
}

func (m *Manager) run(t *term, emit Emit) {
	defer m.wg.Done()
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		buf := make([]byte, readChunk)
		for {
			n, err := t.out.Read(buf)
			if n > 0 {
				t.touch()
				data := make([]byte, n)
				copy(data, buf[:n])
				emit(&fleetv1.AgentMessage{Body: &fleetv1.AgentMessage_TerminalOutput{
					TerminalOutput: &fleetv1.TerminalOutput{SessionId: t.id, Data: data},
				}})
			}
			if err != nil {
				return
			}
		}
	}()

	_, _ = windows.WaitForSingleObject(t.proc, windows.INFINITE)
	var code uint32
	if windows.GetExitCodeProcess(t.proc, &code) != nil {
		code = ^uint32(0)
	}
	// Closing the pseudo console flushes the last output and ends the reader.
	windows.ClosePseudoConsole(t.pc)
	select {
	case <-readDone:
	case <-time.After(2 * time.Second):
		_ = t.out.Close()
		<-readDone
	}
	_ = t.out.Close()
	_ = t.in.Close()
	if t.job != 0 {
		windows.CloseHandle(t.job) // ends anything the shell left running
	}
	windows.CloseHandle(t.proc)

	m.remove(t.id)
	reason, _ := t.reason.Load().(string)
	emit(closed(t.id, int32(code), reason))
	m.log.Info("terminal closed", "session", t.id, "exit", int32(code), "reason", reason)
}

// Input writes keystrokes. Unknown sessions are ignored.
func (m *Manager) Input(in *fleetv1.TerminalInput) {
	if t := m.get(in.GetSessionId()); t != nil && t.in != nil {
		t.touch()
		_, _ = t.in.Write(in.GetData())
	}
}

func (m *Manager) Resize(r *fleetv1.TerminalResize) {
	if t := m.get(r.GetSessionId()); t != nil && t.pc != 0 {
		_ = windows.ResizePseudoConsole(t.pc, coord(r.GetCols(), r.GetRows()))
	}
}

// Close ends one terminal (the browser tab went away).
func (m *Manager) Close(id string) {
	if t := m.get(id); t != nil {
		t.hangup("")
	}
}

// CloseAll ends every terminal and waits for them to finish.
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
			if t.proc != 0 && t.last.Load() < cut {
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

// hangup ends the shell and everything in its job.
func (t *term) hangup(reason string) {
	t.once.Do(func() {
		if t.proc == 0 {
			return
		}
		t.reason.Store(reason)
		if t.job != 0 {
			_ = windows.TerminateJobObject(t.job, 1)
		} else {
			_ = windows.TerminateProcess(t.proc, 1)
		}
	})
}
