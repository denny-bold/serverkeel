package mounts

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs:
//
//	mounts.list                                   {"shares":[...]} on stdout
//	mounts.add {spec (JSON), password}            mounts and saves a share
//	mounts.test {spec (JSON), password}           mounts read-only in a scratch folder, lists it, unmounts
//	mounts.remove {name}                          unmounts and forgets a share
//
// enabled=false (agent.yaml media_mounts: false) refuses all of them.
func RegisterCommands(d *dispatch.Dispatcher, m *Manager, enabled bool) {
	reg := func(kind string, h func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult) {
		d.Register(kind, func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
			if !enabled {
				return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "NAS mounts are turned off on this server (media_mounts: false in /etc/fleet-agent/agent.yaml)"}}
			}
			return h(ctx, cmd.GetArgs(), out)
		})
	}
	spec := func(a map[string]string) (Spec, error) {
		var s Spec
		if err := json.Unmarshal([]byte(a["spec"]), &s); err != nil {
			return s, errors.New("no share given")
		}
		s.Password = a["password"]
		return s, nil
	}
	reg("mounts.list", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		list, err := m.List(ctx)
		if err != nil {
			return fail(err)
		}
		emit(out, map[string]any{"shares": list, "base": Base})
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"count": strconv.Itoa(len(list))}}
	})
	reg("mounts.add", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		s, err := spec(a)
		if err != nil {
			return fail(err)
		}
		sh, err := m.Add(ctx, s)
		if err != nil {
			return fail(err)
		}
		emit(out, sh)
		msg := sh.Source + " is mounted at " + sh.Path
		if sh.Total > 0 {
			msg += " (" + Size(sh.Used) + " of " + Size(sh.Total) + " used)"
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"message": msg + "."}}
	})
	reg("mounts.test", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		s, err := spec(a)
		if err != nil {
			return fail(err)
		}
		n, sample, err := m.Test(ctx, s)
		if err != nil {
			return fail(err)
		}
		msg := "Mounted fine; " + strconv.Itoa(n) + " items at the top"
		if len(sample) > 0 {
			msg += ": " + strings.Join(sample, ", ")
			if n > len(sample) {
				msg += "…"
			}
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"message": msg, "entries": strconv.Itoa(n)}}
	})
	reg("mounts.remove", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		if err := m.Remove(ctx, a["name"]); err != nil {
			return fail(err)
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"message": "Unmounted and removed " + a["name"] + "."}}
	})
}

func fail(err error) *fleetv1.CommandResult {
	code := "failed"
	switch {
	case errors.Is(err, ErrInvalid):
		code = "invalid"
	case errors.Is(err, ErrNotFound):
		code = "not_found"
	case errors.Is(err, ErrMissing):
		code = "unsupported"
	}
	msg := err.Error()
	for _, p := range []string{"invalid: ", "not_found: ", "missing_tool: "} {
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
