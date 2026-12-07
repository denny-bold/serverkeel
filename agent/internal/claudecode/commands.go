package claudecode

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// lines streams output in pieces, at least every half second.
type lines struct {
	mu   sync.Mutex
	out  dispatch.Output
	buf  []byte
	last time.Time
	hide string
}

func (w *lines) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := p
	if w.hide != "" {
		s = []byte(strings.ReplaceAll(string(p), w.hide, "[key]"))
	}
	w.buf = append(w.buf, s...)
	if len(w.buf) > 16<<10 || time.Since(w.last) > 500*time.Millisecond {
		w.flush()
	}
	return len(p), nil
}

func (w *lines) flush() {
	for len(w.buf) > 0 {
		n := min(len(w.buf), 32<<10)
		w.out(fleetv1.CommandOutput_STREAM_STDOUT, append([]byte(nil), w.buf[:n]...))
		w.buf = w.buf[n:]
	}
	w.last = time.Now()
}

func (w *lines) Flush() { w.mu.Lock(); w.flush(); w.mu.Unlock() }

func fail(err error) *fleetv1.CommandResult {
	code := "failed"
	switch {
	case errors.Is(err, ErrInvalid):
		code = "invalid"
	case errors.Is(err, ErrNoClaude):
		code = "no_claude"
	}
	msg := err.Error()
	for _, p := range []string{"invalid: ", "no_claude: "} {
		msg = strings.TrimPrefix(msg, p)
	}
	return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": msg}}
}

func ok(d map[string]string) *fleetv1.CommandResult {
	if d == nil {
		d = map[string]string{}
	}
	return &fleetv1.CommandResult{Ok: true, Data: d}
}

func emit(out dispatch.Output, v any) {
	b, _ := json.Marshal(v)
	for len(b) > 0 {
		n := min(len(b), 32<<10)
		out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
		b = b[n:]
	}
}

// RegisterCommands adds claude.*. claude: false in agent.yaml refuses them.
func RegisterCommands(d *dispatch.Dispatcher, c *Claude, enabled bool) {
	reg := func(kind string, h func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult) {
		d.Register(kind, func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
			if !enabled {
				return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "Claude Studio is turned off on this server (claude: false in agent.yaml)."}}
			}
			return h(ctx, cmd.GetArgs(), out)
		})
	}
	reg("claude.status", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		st, err := c.Status(ctx, a["user"])
		if err != nil {
			return fail(err)
		}
		emit(out, st)
		return ok(nil)
	})
	reg("claude.run", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		r := Run{User: a["user"], Cwd: a["cwd"], Prompt: a["prompt"], Session: a["session"], Fork: a["fork"] == "true", Mode: a["mode"], Model: a["model"], APIKey: a["api_key"]}
		if a["allowed"] != "" {
			if err := json.Unmarshal([]byte(a["allowed"]), &r.Allowed); err != nil {
				return fail(errors.Join(ErrInvalid, err))
			}
		}
		w := &lines{out: out, last: time.Now(), hide: r.APIKey}
		res, err := c.Do(ctx, r, w)
		w.Flush()
		if err != nil {
			return fail(err)
		}
		return ok(map[string]string{"session": res.Session, "cost": strconv.FormatFloat(res.Cost, 'f', 6, 64), "turns": strconv.Itoa(res.Turns), "is_error": strconv.FormatBool(res.IsError)})
	})
	reg("claude.sessions", func(_ context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		s, err := c.Sessions(a["user"], a["cwd"])
		if err != nil {
			return fail(err)
		}
		emit(out, s)
		return ok(map[string]string{"count": strconv.Itoa(len(s))})
	})
	reg("claude.session", func(_ context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		b, err := c.Transcript(a["user"], a["cwd"], a["id"], 4<<20)
		if err != nil {
			return fail(err)
		}
		w := &lines{out: out}
		_, _ = w.Write(b)
		w.Flush()
		return ok(nil)
	})
	reg("claude.remote", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		url, unit, err := c.Remote(ctx, a["user"], a["cwd"], a["name"])
		if err != nil {
			r := fail(err)
			r.Data["unit"] = unit
			return r
		}
		return ok(map[string]string{"url": url, "unit": unit})
	})
	reg("claude.remote_stop", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		if err := c.RemoteStop(ctx, a["unit"]); err != nil {
			return fail(err)
		}
		return ok(nil)
	})
}
