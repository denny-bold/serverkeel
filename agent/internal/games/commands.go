package games

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs:
//
//	game.templates                                     {"templates":[...]}
//	game.list                                          {"games":[...]} with state, CPU, memory and disk use
//	game.create {name, template, port, memory_mb, cpus, settings (JSON)}   progress
//	game.set {name, port, memory_mb, cpus, settings}   recreates the container
//	game.control {name, action: start|stop|restart|kill}
//	game.update {name}                                 pulls the image again and recreates
//	game.remove {name, keep_data}
//	game.logs {name, tail}
//	game.console {name, command}                       the reply on stdout
//	game.query {name}                                  {"online","max","names",...}
//	game.backup {name, keep}  game.backups {name}  game.restore {name, file}  game.backup_delete {name, file}
//
// enabled=false (agent.yaml games: false) refuses all of them.
func RegisterCommands(d *dispatch.Dispatcher, m *Manager, enabled bool) {
	reg := func(kind string, h func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult) {
		d.Register(kind, func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
			if !enabled {
				return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "Game servers are turned off on this server (games: false in /etc/fleet-agent/agent.yaml)"}}
			}
			return h(ctx, cmd.GetArgs(), out)
		})
	}
	reg("game.templates", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		list := make([]*Template, 0, len(Templates))
		for _, id := range IDs() {
			list = append(list, Templates[id])
		}
		emit(out, map[string]any{"templates": list})
		return ok(nil)
	})
	reg("game.list", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		list, err := m.List(ctx)
		if err != nil {
			return fail(err)
		}
		emit(out, map[string]any{"games": list})
		return ok(map[string]string{"count": strconv.Itoa(len(list))})
	})
	spec := func(a map[string]string) (Spec, error) {
		s := Spec{Name: a["name"], Template: a["template"]}
		s.Port, _ = strconv.Atoi(a["port"])
		s.MemoryMB, _ = strconv.Atoi(a["memory_mb"])
		s.CPUs, _ = strconv.ParseFloat(a["cpus"], 64)
		if a["settings"] != "" {
			if err := json.Unmarshal([]byte(a["settings"]), &s.Settings); err != nil {
				return s, errors.New("invalid: settings must be a JSON object of strings")
			}
		}
		return s, nil
	}
	reg("game.create", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		s, err := spec(a)
		if err != nil {
			return fail(err)
		}
		w := &lineWriter{out: out}
		g, err := m.Create(ctx, s, w)
		w.flush()
		if err != nil {
			return fail(err)
		}
		return ok(map[string]string{"name": g.Name, "ports": strings.Join(Templates[g.Template].HostPorts(g.Port), " ")})
	})
	reg("game.set", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		s, err := spec(a)
		if err != nil {
			return fail(err)
		}
		w := &lineWriter{out: out}
		g, err := m.Set(ctx, s, w)
		w.flush()
		if err != nil {
			return fail(err)
		}
		return ok(map[string]string{"name": g.Name, "ports": strings.Join(Templates[g.Template].HostPorts(g.Port), " ")})
	})
	reg("game.control", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := &lineWriter{out: out}
		err := m.Control(ctx, a["name"], a["action"], w)
		w.flush()
		if err != nil {
			return fail(err)
		}
		return ok(nil)
	})
	reg("game.update", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := &lineWriter{out: out}
		err := m.Update(ctx, a["name"], w)
		w.flush()
		if err != nil {
			return fail(err)
		}
		return ok(nil)
	})
	reg("game.remove", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := &lineWriter{out: out}
		kept, err := m.Remove(ctx, a["name"], a["keep_data"] == "true", w)
		w.flush()
		if err != nil {
			return fail(err)
		}
		return ok(map[string]string{"kept": kept})
	})
	reg("game.logs", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		tail, _ := strconv.Atoi(a["tail"])
		w := &lineWriter{out: out}
		err := m.Logs(ctx, a["name"], tail, w)
		w.flush()
		if err != nil {
			return fail(err)
		}
		return ok(nil)
	})
	reg("game.console", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		reply, err := m.Console(ctx, a["name"], a["command"])
		if err != nil {
			return fail(err)
		}
		if reply != "" {
			out(fleetv1.CommandOutput_STREAM_STDOUT, []byte(trim(reply, 64<<10)))
		}
		return ok(nil)
	})
	reg("game.query", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		p, err := m.Query(ctx, a["name"])
		if err != nil {
			return fail(err)
		}
		emit(out, p)
		return ok(map[string]string{"online": strconv.Itoa(p.Online), "max": strconv.Itoa(p.Max)})
	})
	reg("game.backup", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		keep, _ := strconv.Atoi(a["keep"])
		w := &lineWriter{out: out}
		b, err := m.MakeBackup(ctx, a["name"], keep, w)
		w.flush()
		if err != nil {
			return fail(err)
		}
		return ok(map[string]string{"file": b.File, "bytes": strconv.FormatInt(b.Bytes, 10)})
	})
	reg("game.backups", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		list, err := m.Backups(a["name"])
		if err != nil {
			return fail(err)
		}
		emit(out, map[string]any{"backups": list})
		return ok(map[string]string{"count": strconv.Itoa(len(list))})
	})
	reg("game.restore", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := &lineWriter{out: out}
		err := m.Restore(ctx, a["name"], a["file"], w)
		w.flush()
		if err != nil {
			return fail(err)
		}
		return ok(nil)
	})
	reg("game.backup_delete", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		if err := m.DeleteBackup(a["name"], a["file"]); err != nil {
			return fail(err)
		}
		return ok(nil)
	})
}

// lineWriter sends progress as it comes, a few lines at a time.
type lineWriter struct {
	out  dispatch.Output
	buf  []byte
	last time.Time
}

func (l *lineWriter) Write(p []byte) (int, error) {
	l.buf = append(l.buf, p...)
	if len(l.buf) > 8<<10 || time.Since(l.last) > 2*time.Second {
		l.flush()
	}
	return len(p), nil
}

func (l *lineWriter) flush() {
	if len(l.buf) > 0 {
		l.out(fleetv1.CommandOutput_STREAM_STDOUT, l.buf)
		l.buf = nil
	}
	l.last = time.Now()
}

func ok(data map[string]string) *fleetv1.CommandResult {
	return &fleetv1.CommandResult{Ok: true, Data: data}
}

func fail(err error) *fleetv1.CommandResult {
	code := "failed"
	switch {
	case errors.Is(err, ErrInvalid):
		code = "invalid"
	case errors.Is(err, ErrNotFound):
		code = "not_found"
	case errors.Is(err, ErrBusy):
		code = "busy"
	}
	msg := err.Error()
	for _, p := range []string{"invalid: ", "not_found: ", "busy: "} {
		msg = strings.TrimPrefix(msg, p)
	}
	return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": trim(msg, 1000)}}
}

func emit(out dispatch.Output, v any) {
	b, _ := json.Marshal(v)
	for len(b) > 0 {
		n := min(len(b), 32<<10)
		out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
		b = b[n:]
	}
}

func trim(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
