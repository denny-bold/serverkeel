// Package scripts runs a script the panel sends (a saved playbook or a
// one-off), as root, for fleet-wide runs. It's the same power as the
// browser terminal, so it follows allow_terminal unless allow_scripts says
// otherwise. The script goes to a 0700 file in the agent's state folder,
// parameters arrive as environment variables (never spliced into the
// text), output streams back, and the exit code is the result.
package scripts

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

var envRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

// MaxScript is the largest script accepted.
const MaxScript = 256 << 10

// Runner runs scripts.
type Runner struct {
	Dir     string // where script files are written (0700)
	Enabled bool
}

// Request is one run.
type Request struct {
	Interpreter string
	Script      []byte
	Env         map[string]string
	Timeout     time.Duration
}

// Parse reads command args into a Request.
func Parse(a map[string]string) (Request, error) {
	r := Request{Interpreter: a["interpreter"], Env: map[string]string{}}
	if _, ok := Interpreters[r.Interpreter]; !ok {
		return r, errors.New(interpreterHelp)
	}
	b, err := base64.StdEncoding.DecodeString(a["script"])
	if err != nil || len(b) == 0 {
		return r, errors.New("script is base64 and not empty")
	}
	if len(b) > MaxScript {
		return r, fmt.Errorf("script over %d KB", MaxScript>>10)
	}
	r.Script = b
	if a["env"] != "" {
		if err := json.Unmarshal([]byte(a["env"]), &r.Env); err != nil {
			return r, errors.New("env is a JSON object")
		}
	}
	for k, v := range r.Env {
		if !envRe.MatchString(k) || len(v) > 8192 {
			return r, fmt.Errorf("bad parameter %q", k)
		}
		for _, c := range v {
			if c == 0 {
				return r, fmt.Errorf("parameter %s has a NUL", k)
			}
		}
	}
	secs, _ := strconv.Atoi(a["timeout"])
	if secs <= 0 || secs > 6*3600 {
		secs = 600
	}
	r.Timeout = time.Duration(secs) * time.Second
	return r, nil
}

func interpreter(name string) (string, error) {
	for _, p := range Interpreters[name] {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("%s isn't installed on this server", name)
}

// Run executes the script and returns its exit code. stdout/stderr go to the writers.
func (r *Runner) Run(ctx context.Context, req Request, stdout, stderr *streamWriter) (int, error) {
	bin, err := interpreter(req.Interpreter)
	if err != nil {
		return -1, err
	}
	if err := os.MkdirAll(r.Dir, 0o700); err != nil {
		return -1, err
	}
	f, err := os.CreateTemp(r.Dir, "run-*"+extension(req.Interpreter))
	if err != nil {
		return -1, err
	}
	defer os.Remove(f.Name())
	if err := f.Chmod(0o700); err != nil {
		f.Close()
		return -1, err
	}
	if _, err := f.Write(req.Script); err != nil {
		f.Close()
		return -1, err
	}
	if err := f.Close(); err != nil {
		return -1, err
	}
	ctx, cancel := context.WithTimeout(ctx, req.Timeout)
	defer cancel()
	c := command(bin, req.Interpreter, f.Name())
	for k, v := range req.Env {
		c.Env = append(c.Env, k+"="+v)
	}
	c.Stdout, c.Stderr = stdout, stderr
	if err := c.Start(); err != nil {
		return -1, err
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case err := <-done:
		stdout.Flush()
		stderr.Flush()
		if err == nil {
			return 0, nil
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), nil
		}
		return -1, err
	case <-ctx.Done():
		stop(c, false)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			stop(c, true)
			<-done
		}
		stdout.Flush()
		stderr.Flush()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return -1, fmt.Errorf("stopped after %s (timeout)", req.Timeout)
		}
		return -1, errors.New("cancelled")
	}
}

// RegisterCommands installs script.run.
func RegisterCommands(d *dispatch.Dispatcher, r *Runner) {
	d.Register("script.run", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !r.Enabled {
			return fail("disabled", "Scripts are turned off on this server (allow_scripts: false, or allow_terminal: false, in agent.yaml).")
		}
		req, err := Parse(cmd.GetArgs())
		if err != nil {
			return fail("invalid", err.Error())
		}
		start := time.Now()
		so := &streamWriter{out: out, stream: fleetv1.CommandOutput_STREAM_STDOUT, last: start}
		se := &streamWriter{out: out, stream: fleetv1.CommandOutput_STREAM_STDERR, last: start}
		code, err := r.Run(ctx, req, so, se)
		data := map[string]string{"exit_code": strconv.Itoa(code), "duration_ms": strconv.FormatInt(time.Since(start).Milliseconds(), 10)}
		if err != nil {
			data["message"] = err.Error()
			return &fleetv1.CommandResult{Error: "failed", Data: data}
		}
		if code != 0 {
			data["message"] = "exited with " + strconv.Itoa(code)
			return &fleetv1.CommandResult{Error: "exit", ExitCode: int32(code), Data: data}
		}
		return &fleetv1.CommandResult{Ok: true, ExitCode: int32(code), Data: data}
	})
}

// streamWriter sends output in chunks, at most every half second or 4 KB.
type streamWriter struct {
	out    dispatch.Output
	stream fleetv1.CommandOutput_Stream
	buf    []byte
	last   time.Time
}

func (w *streamWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	if len(w.buf) >= 4096 || time.Since(w.last) > 500*time.Millisecond {
		w.Flush()
	}
	return len(p), nil
}

func (w *streamWriter) Flush() {
	for len(w.buf) > 0 {
		n := min(len(w.buf), 32<<10)
		w.out(w.stream, append([]byte(nil), w.buf[:n]...))
		w.buf = w.buf[n:]
	}
	w.last = time.Now()
}

func fail(code, msg string) *fleetv1.CommandResult {
	return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": msg}}
}

// Dir is where script files go under the agent's state folder.
func Dir(stateDir string) string { return filepath.Join(stateDir, "scripts") }
