// Package claudecode runs the official Claude Code CLI on this server for the
// console's Claude Studio, as a chosen Linux user, on that user's own Claude
// sign-in (or an API key the console passes for one run). The console never
// sees or keeps a claude.ai login.
//
//	claude.status   {user}                                 installed, version, signed in
//	claude.run      {user, cwd, prompt, session, fork, mode, model, allowed (JSON), api_key}
//	                streams Claude Code's stream-json events, one per line
//	claude.sessions {user, cwd}                            earlier conversations in that folder
//	claude.session  {user, cwd, id}                        one conversation's events (capped)
//	claude.remote   {user, cwd, name}                      start Remote Control; data: url, unit
//	claude.remote_stop {unit}
package claudecode

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	ErrInvalid  = errors.New("invalid")
	ErrNoClaude = errors.New("no_claude")

	reUser    = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	reSession = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reModel   = regexp.MustCompile(`^[a-z0-9][a-z0-9.\-\[\]]{1,60}$`)
	reTool    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\([^\x00\n]{0,300}\))?$`)
	reUnit    = regexp.MustCompile(`^fleet-claude-rc-[a-z0-9-]{1,60}$`)
	reURL     = regexp.MustCompile(`https://claude\.ai/code[^\s"'<>]*`)
	reName    = regexp.MustCompile(`^[^\x00\n]{1,80}$`)
	modes     = map[string]bool{"default": true, "plan": true, "acceptEdits": true, "bypassPermissions": true}
)

// Claude runs the CLI. Exec and Lookup are swapped in tests.
type Claude struct {
	Exec func(ctx context.Context, c *exec.Cmd) error
}

// Who is the Linux user Claude Code runs as.
type Who struct {
	Name     string
	UID, GID uint32
	Home     string
}

func lookup(name string) (*Who, error) {
	if !reUser.MatchString(name) {
		return nil, fmt.Errorf("%w: Linux user", ErrInvalid)
	}
	u, err := user.Lookup(name)
	if err != nil {
		return nil, fmt.Errorf("%w: no user %s on this server", ErrInvalid, name)
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	gid, _ := strconv.ParseUint(u.Gid, 10, 32)
	return &Who{Name: name, UID: uint32(uid), GID: uint32(gid), Home: u.HomeDir}, nil
}

// binary finds claude the way the user's own shell would.
func binary(w *Who) string {
	for _, p := range []string{filepath.Join(w.Home, ".local/bin/claude"), filepath.Join(w.Home, ".claude/local/claude"), "/usr/local/bin/claude", "/usr/bin/claude",
		filepath.Join(w.Home, ".npm-global/bin/claude"), "/opt/homebrew/bin/claude"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath("claude"); err == nil {
		return p
	}
	return ""
}

func env(w *Who, extra ...string) []string {
	path := strings.Join([]string{filepath.Join(w.Home, ".local/bin"), "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}, ":")
	e := []string{"HOME=" + w.Home, "USER=" + w.Name, "LOGNAME=" + w.Name, "PATH=" + path, "LANG=C.UTF-8", "TERM=dumb", "CLAUDE_CODE_ENTRYPOINT=serverkeel-studio"}
	return append(e, extra...)
}

func (c *Claude) command(ctx context.Context, w *Who, dir string, extraEnv []string, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = env(w, extraEnv...)
	if os.Geteuid() == 0 && w.UID != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: w.UID, Gid: w.GID}, Setpgid: true}
	} else {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM) }
	cmd.WaitDelay = 10 * time.Second
	return cmd
}

func (c *Claude) exec(ctx context.Context, cmd *exec.Cmd) error {
	if c.Exec != nil {
		return c.Exec(ctx, cmd)
	}
	return cmd.Run()
}

// Status is what the Studio page shows before the first message.
type Status struct {
	User      string `json:"user"`
	Home      string `json:"home"`
	Installed bool   `json:"installed"`
	Path      string `json:"path,omitempty"`
	Version   string `json:"version,omitempty"`
	SignedIn  bool   `json:"signed_in"`
	NPM       bool   `json:"npm"`
	Systemd   bool   `json:"systemd"`
}

func (c *Claude) Status(ctx context.Context, name string) (*Status, error) {
	w, err := lookup(name)
	if err != nil {
		return nil, err
	}
	st := &Status{User: w.Name, Home: w.Home, Path: binary(w)}
	st.Installed = st.Path != ""
	_, npmErr := exec.LookPath("npm")
	st.NPM = npmErr == nil
	_, sdErr := exec.LookPath("systemd-run")
	st.Systemd = sdErr == nil
	if st.Installed {
		var out bytes.Buffer
		cmd := c.command(ctx, w, w.Home, nil, st.Path, "--version")
		cmd.Stdout = &out
		if c.exec(ctx, cmd) == nil {
			st.Version = strings.TrimSpace(strings.SplitN(out.String(), "\n", 2)[0])
		}
	}
	for _, f := range []string{".claude/.credentials.json", ".claude.json"} {
		if b, err := os.ReadFile(filepath.Join(w.Home, f)); err == nil && (strings.Contains(string(b), "accessToken") || strings.Contains(string(b), "oauthAccount")) {
			st.SignedIn = true
		}
	}
	return st, nil
}

// Run is one turn: a prompt, maybe continuing a session.
type Run struct {
	User    string   `json:"user"`
	Cwd     string   `json:"cwd"`
	Prompt  string   `json:"prompt"`
	Session string   `json:"session"`
	Fork    bool     `json:"fork"`
	Mode    string   `json:"mode"`
	Model   string   `json:"model"`
	Allowed []string `json:"allowed"`
	APIKey  string   `json:"-"`
}

// Result is the run's last event, in short.
type Result struct {
	Session string  `json:"session_id"`
	Cost    float64 `json:"total_cost_usd"`
	Turns   int     `json:"num_turns"`
	IsError bool    `json:"is_error"`
	Text    string  `json:"result"`
}

func (r *Run) validate() error {
	if r.Prompt == "" || len(r.Prompt) > 100_000 || strings.ContainsRune(r.Prompt, 0) {
		return fmt.Errorf("%w: the message", ErrInvalid)
	}
	if !filepath.IsAbs(r.Cwd) || strings.Contains(r.Cwd, "..") {
		return fmt.Errorf("%w: the project folder is an absolute path", ErrInvalid)
	}
	if r.Session != "" && !reSession.MatchString(r.Session) {
		return fmt.Errorf("%w: session id", ErrInvalid)
	}
	if r.Mode == "" {
		r.Mode = "default"
	}
	if !modes[r.Mode] {
		return fmt.Errorf("%w: mode", ErrInvalid)
	}
	if r.Model != "" && !reModel.MatchString(r.Model) {
		return fmt.Errorf("%w: model", ErrInvalid)
	}
	if len(r.Allowed) > 100 {
		return fmt.Errorf("%w: too many allowed tools", ErrInvalid)
	}
	for _, t := range r.Allowed {
		if !reTool.MatchString(t) {
			return fmt.Errorf("%w: allowed tool %q", ErrInvalid, t)
		}
	}
	return nil
}

// Do runs claude -p and copies its stream-json events to out, one per line.
func (c *Claude) Do(ctx context.Context, r Run, out io.Writer) (*Result, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	w, err := lookup(r.User)
	if err != nil {
		return nil, err
	}
	if w.UID == 0 && r.Mode == "bypassPermissions" {
		return nil, fmt.Errorf("%w: Claude Code won't skip permission checks as root; pick another Linux user for the project", ErrInvalid)
	}
	bin := binary(w)
	if bin == "" {
		return nil, fmt.Errorf("%w: Claude Code is not installed for %s", ErrNoClaude, w.Name)
	}
	if fi, err := os.Stat(r.Cwd); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("%w: %s is not a folder", ErrInvalid, r.Cwd)
	}
	args := []string{"-p", r.Prompt, "--output-format", "stream-json", "--verbose", "--permission-mode", r.Mode}
	if r.Session != "" {
		args = append(args, "--resume", r.Session)
		if r.Fork {
			args = append(args, "--fork-session")
		}
	}
	if r.Model != "" {
		args = append(args, "--model", r.Model)
	}
	if len(r.Allowed) > 0 {
		args = append(args, "--allowedTools", strings.Join(r.Allowed, ","))
	}
	var extra []string
	if r.APIKey != "" {
		extra = append(extra, "ANTHROPIC_API_KEY="+r.APIKey)
	}
	cmd := c.command(ctx, w, r.Cwd, extra, bin, args...)
	pr, pw := io.Pipe()
	var stderr bytes.Buffer
	cmd.Stdout = pw
	cmd.Stderr = &stderr
	res := &Result{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64<<10), 8<<20)
		for sc.Scan() {
			line := sc.Bytes()
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			var ev struct {
				Type      string  `json:"type"`
				Subtype   string  `json:"subtype"`
				SessionID string  `json:"session_id"`
				Cost      float64 `json:"total_cost_usd"`
				Turns     int     `json:"num_turns"`
				IsError   bool    `json:"is_error"`
				Result    string  `json:"result"`
			}
			if json.Unmarshal(line, &ev) == nil {
				if ev.SessionID != "" {
					res.Session = ev.SessionID
				}
				if ev.Type == "result" {
					res.Cost, res.Turns, res.IsError, res.Text = ev.Cost, ev.Turns, ev.IsError, ev.Result
				}
			}
			_, _ = out.Write(append(append([]byte(nil), line...), '\n'))
		}
		_, _ = io.Copy(io.Discard, pr)
	}()
	err = c.exec(ctx, cmd)
	pw.Close()
	<-done
	if err != nil && res.Session == "" {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		if len(msg) > 2000 {
			msg = msg[len(msg)-2000:]
		}
		if strings.Contains(msg, "login") || strings.Contains(msg, "API key") || strings.Contains(msg, "authenticat") {
			return nil, fmt.Errorf("%w: Claude Code is not signed in for %s: %s", ErrNoClaude, w.Name, msg)
		}
		return nil, errors.New(msg)
	}
	return res, nil
}

// projectDir is where Claude Code keeps a folder's conversations.
func projectDir(w *Who, cwd string) string {
	return filepath.Join(w.Home, ".claude", "projects", regexp.MustCompile(`[^A-Za-z0-9]`).ReplaceAllString(cwd, "-"))
}

// Session is one earlier conversation.
type Session struct {
	ID       string `json:"id"`
	Modified int64  `json:"modified"`
	First    string `json:"first"`
	Bytes    int64  `json:"bytes"`
}

func (c *Claude) Sessions(name, cwd string) ([]Session, error) {
	w, err := lookup(name)
	if err != nil {
		return nil, err
	}
	dir := projectDir(w, filepath.Clean(cwd))
	ents, err := os.ReadDir(dir)
	if err != nil {
		return []Session{}, nil
	}
	var out []Session
	for _, e := range ents {
		id := strings.TrimSuffix(e.Name(), ".jsonl")
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") || !reSession.MatchString(id) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, Session{ID: id, Modified: fi.ModTime().Unix(), Bytes: fi.Size(), First: firstPrompt(filepath.Join(dir, e.Name()))})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Modified > out[j].Modified })
	if len(out) > 100 {
		out = out[:100]
	}
	return out, nil
}

func firstPrompt(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for i := 0; sc.Scan() && i < 50; i++ {
		var ev struct {
			Type    string `json:"type"`
			Message struct {
				Content json.RawMessage `json:"content"`
			} `json:"message"`
		}
		if json.Unmarshal(sc.Bytes(), &ev) != nil || ev.Type != "user" {
			continue
		}
		var s string
		if json.Unmarshal(ev.Message.Content, &s) == nil && s != "" {
			return trim(s, 140)
		}
		var parts []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		if json.Unmarshal(ev.Message.Content, &parts) == nil {
			for _, p := range parts {
				if p.Type == "text" && p.Text != "" {
					return trim(p.Text, 140)
				}
			}
		}
	}
	return ""
}

func trim(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len([]rune(s)) > n {
		return string([]rune(s)[:n]) + "…"
	}
	return s
}

// Transcript returns one conversation's events, the last max bytes of them.
func (c *Claude) Transcript(name, cwd, id string, max int64) ([]byte, error) {
	if !reSession.MatchString(id) {
		return nil, fmt.Errorf("%w: session id", ErrInvalid)
	}
	w, err := lookup(name)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(projectDir(w, filepath.Clean(cwd)), id+".jsonl"))
	if err != nil {
		return nil, fmt.Errorf("%w: no such conversation", ErrInvalid)
	}
	defer f.Close()
	fi, _ := f.Stat()
	if fi.Size() > max {
		_, _ = f.Seek(fi.Size()-max, io.SeekStart)
		r := bufio.NewReader(f)
		_, _ = r.ReadBytes('\n') // start at a whole line
		return io.ReadAll(r)
	}
	return io.ReadAll(f)
}

// Remote starts `claude remote-control` as a systemd unit and waits for its session address.
func (c *Claude) Remote(ctx context.Context, name, cwd, title string) (url, unit string, err error) {
	w, err := lookup(name)
	if err != nil {
		return "", "", err
	}
	if !filepath.IsAbs(cwd) || strings.Contains(cwd, "..") || !reName.MatchString(title) {
		return "", "", fmt.Errorf("%w: folder or name", ErrInvalid)
	}
	bin := binary(w)
	if bin == "" {
		return "", "", fmt.Errorf("%w: Claude Code is not installed for %s", ErrNoClaude, w.Name)
	}
	unit = "fleet-claude-rc-" + strings.Trim(regexp.MustCompile(`[^a-z0-9]+`).ReplaceAllString(strings.ToLower(w.Name+"-"+filepath.Base(cwd)), "-"), "-")
	if len(unit) > 70 {
		unit = unit[:70]
	}
	_ = c.exec(ctx, exec.CommandContext(ctx, "systemctl", "stop", unit+".service"))
	args := []string{"--unit", unit, "--collect", "--property=WorkingDirectory=" + cwd, "--uid=" + w.Name, "--gid=" + strconv.Itoa(int(w.GID))}
	for _, e := range env(w) {
		args = append(args, "--setenv="+e)
	}
	// Remote Control asks once to enable it; the person said yes in the console.
	args = append(args, "/bin/sh", "-c", `yes y 2>/dev/null | exec "$0" remote-control --name "$1"`, bin, title)
	if err := c.exec(ctx, exec.CommandContext(ctx, "systemd-run", args...)); err != nil {
		return "", "", fmt.Errorf("could not start Remote Control: %w", err)
	}
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		var out bytes.Buffer
		j := exec.CommandContext(ctx, "journalctl", "-u", unit, "--no-pager", "-o", "cat", "-n", "200")
		j.Stdout = &out
		_ = c.exec(ctx, j)
		if m := reURL.FindString(out.String()); m != "" {
			return m, unit, nil
		}
		if s := out.String(); strings.Contains(s, "not signed in") || strings.Contains(s, "requires a claude.ai") || strings.Contains(s, "/login") {
			return "", unit, fmt.Errorf("%w: Remote Control needs a claude.ai sign-in for %s (not an API key): %s", ErrNoClaude, w.Name, trim(s, 300))
		}
		select {
		case <-ctx.Done():
			return "", unit, ctx.Err()
		case <-time.After(1500 * time.Millisecond):
		}
	}
	return "", unit, errors.New("Remote Control started but showed no session address yet; check it on claude.ai/code or in the server's journal for " + unit)
}

func (c *Claude) RemoteStop(ctx context.Context, unit string) error {
	if !reUnit.MatchString(unit) {
		return fmt.Errorf("%w: unit", ErrInvalid)
	}
	return c.exec(ctx, exec.CommandContext(ctx, "systemctl", "stop", unit+".service"))
}
