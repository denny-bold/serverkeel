package platform

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"sync"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs:
//
//	platform.list     {}                      JSON on stdout: catalog, host, installed
//	platform.check    {id, domain}            JSON on stdout: problems
//	platform.install  {id, domain, email, password, timezone, skip_clamav}
//	                  data: url, logins (JSON), note
//	platform.action   {id, action}            start | stop | restart
//	platform.status   {id}                    container table on stdout
//	platform.remove   {id, keep_data}
func RegisterCommands(d *dispatch.Dispatcher, m *Manager, enabled bool) {
	reg := func(kind string, fn func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error)) {
		d.Register(kind, func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
			if !enabled && kind != "platform.list" {
				return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "platforms are turned off on this server (platforms: false in /etc/fleet-agent/agent.yaml)"}}
			}
			w := &writer{out: out}
			data, err := fn(ctx, cmd.GetArgs(), w)
			if err != nil {
				code := "failed"
				switch {
				case errors.Is(err, ErrUnknown):
					code = "unknown_platform"
				case errors.Is(err, ErrNotFound):
					code = "not_found"
				case errors.Is(err, ErrPreflight):
					code = "preflight_failed"
				case ctx.Err() != nil:
					code = "timeout"
				}
				return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": err.Error()}}
			}
			return &fleetv1.CommandResult{Ok: true, Data: data}
		})
	}
	reg("platform.list", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		b, _ := json.Marshal(map[string]any{"catalog": Catalog, "host": m.host(ctx), "installed": m.Installed(), "enabled": enabled})
		_, _ = w.Write(b)
		return map[string]string{"installed": strconv.Itoa(len(m.Installed()))}, nil
	})
	reg("platform.check", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		h, p, err := m.Check(ctx, a["id"], a["domain"])
		if err != nil {
			return nil, err
		}
		if p == nil {
			p = []Problem{}
		}
		b, _ := json.Marshal(map[string]any{"host": h, "problems": p})
		_, _ = w.Write(b)
		return map[string]string{"ok": strconv.FormatBool(len(fatal(p)) == 0)}, nil
	})
	reg("platform.install", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		res, err := m.Install(ctx, InstallArgs{ID: a["id"], Domain: a["domain"], Email: a["email"], Password: a["password"],
			Timezone: a["timezone"], SkipClamAV: a["skip_clamav"] == "true"}, w)
		if err != nil {
			return nil, err
		}
		lj, _ := json.Marshal(res.Logins)
		in, _ := info(a["id"])
		return map[string]string{"url": res.URL, "logins": string(lj), "note": res.Note, "version": in.Version}, nil
	})
	reg("platform.action", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		return nil, m.Action(ctx, a["id"], a["action"], w)
	})
	reg("platform.status", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		s, err := m.Status(ctx, a["id"])
		_, _ = w.Write([]byte(s))
		return nil, err
	})
	reg("platform.remove", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		kept, err := m.Remove(ctx, a["id"], a["keep_data"] == "true", w)
		if err != nil {
			return nil, err
		}
		return map[string]string{"kept": kept}, nil
	})
}

type writer struct {
	mu  sync.Mutex
	out dispatch.Output
}

func (w *writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	total := len(p)
	for len(p) > 0 {
		n := min(len(p), 16<<10)
		w.out(fleetv1.CommandOutput_STREAM_STDOUT, append([]byte(nil), p[:n]...))
		p = p[n:]
	}
	return total, nil
}
