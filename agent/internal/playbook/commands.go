package playbook

import (
	"context"
	"encoding/json"
	"strconv"
	"sync"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs playbook.run. enabled follows allow_scripts.
func RegisterCommands(d *dispatch.Dispatcher, enabled bool) {
	d.Register("playbook.run", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return refuse("disabled", "Playbooks are turned off on this server (allow_scripts: false, or allow_terminal: false, in agent.yaml).")
		}
		steps, params, check, timeout, err := DecodeArgs(cmd.GetArgs())
		if err != nil {
			return refuse("invalid", err.Error())
		}
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		start := time.Now()
		w := &logWriter{out: out, last: start}
		r := &Runner{Enabled: true, Check: check, Env: BaseEnv(params)}
		if check {
			w.Write([]byte("Dry run: nothing is changed.\n\n"))
		}
		rep := r.Run(ctx, steps, w)
		w.Flush()
		js, _ := json.Marshal(rep.Steps)
		data := map[string]string{"ok": strconv.Itoa(rep.OK), "changed": strconv.Itoa(rep.Changed), "failed": strconv.Itoa(rep.Failed),
			"skipped": strconv.Itoa(rep.Skipped), "steps": string(js), "check": map[bool]string{true: "1", false: "0"}[check],
			"duration_ms": strconv.FormatInt(time.Since(start).Milliseconds(), 10)}
		if ctx.Err() != nil {
			data["message"] = "stopped after " + timeout.String() + " (timeout)"
			return &fleetv1.CommandResult{Error: "failed", Data: data}
		}
		if rep.Failed > 0 {
			for _, s := range rep.Steps {
				if s.Status == "failed" {
					data["message"] = "step " + strconv.Itoa(s.N) + " (" + s.Title + "): " + s.Message
					break
				}
			}
			return &fleetv1.CommandResult{Error: "failed", ExitCode: 1, Data: data}
		}
		return &fleetv1.CommandResult{Ok: true, Data: data}
	})
}

// logWriter sends output in chunks, at most every half second or 4 KB.
type logWriter struct {
	mu   sync.Mutex
	out  dispatch.Output
	buf  []byte
	last time.Time
}

func (w *logWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	if len(w.buf) >= 4096 || time.Since(w.last) > 500*time.Millisecond {
		w.flush()
	}
	return len(p), nil
}

func (w *logWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.flush()
}

func (w *logWriter) flush() {
	for len(w.buf) > 0 {
		n := min(len(w.buf), 32<<10)
		w.out(fleetv1.CommandOutput_STREAM_STDOUT, append([]byte(nil), w.buf[:n]...))
		w.buf = w.buf[n:]
	}
	w.last = time.Now()
}

func refuse(code, msg string) *fleetv1.CommandResult {
	return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": msg}}
}
