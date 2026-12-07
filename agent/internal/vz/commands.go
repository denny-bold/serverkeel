package vz

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs the Virtualizor commands (see the package doc).
// virtualizor: false in agent.yaml refuses them.
func RegisterCommands(d *dispatch.Dispatcher, v *VZ, enabled bool) {
	reg := func(kind string, h func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult) {
		d.Register(kind, func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
			if !enabled {
				return fail("disabled", "Virtualizor management is turned off on this server (virtualizor: false in agent.yaml).")
			}
			if !v.Available() {
				return fail("unsupported", "Virtualizor isn't installed on this server.")
			}
			return h(ctx, cmd.GetArgs(), out)
		})
	}
	params := func(a map[string]string) (map[string]any, error) {
		p := map[string]any{}
		if a["params"] == "" {
			return p, nil
		}
		if err := json.Unmarshal([]byte(a["params"]), &p); err != nil {
			return nil, errors.New("invalid: bad params")
		}
		return p, nil
	}

	reg("vz.info", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		emit(out, v.Info(ctx))
		return ok(nil)
	})
	reg("vz.list", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		page, _ := strconv.Atoi(a["page"])
		reslen, _ := strconv.Atoi(a["reslen"])
		r, err := v.List(ctx, a["what"], page, reslen, a)
		if err != nil {
			return failErr(err)
		}
		emit(out, r)
		return ok(nil)
	})
	reg("vz.resources", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		r, err := v.Resources(ctx)
		if err != nil {
			return failErr(err)
		}
		emit(out, r)
		return ok(nil)
	})
	reg("vz.action", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		msg, err := v.Action(ctx, a["vpsid"], a["action"], a["reason"])
		if err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"message": msg})
	})
	reg("vz.create", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		p, err := params(a)
		if err != nil {
			return fail("invalid", "bad params")
		}
		c, err := v.Create(ctx, p, a["rootpass"], a["user_pass"], a["vncpass"])
		if err != nil {
			return failErr(err)
		}
		emit(out, c)
		return ok(map[string]string{"vpsid": c.VPSID, "vps_name": c.Name, "ips": strings.Join(c.IPs, ",")})
	})
	reg("vz.manage", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		p, err := params(a)
		if err != nil {
			return fail("invalid", "bad params")
		}
		msg, err := v.Manage(ctx, a["vpsid"], p, a["rootpass"])
		if err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"message": msg})
	})
	reg("vz.rebuild", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		msg, err := v.Rebuild(ctx, a["vpsid"], a["osid"], a["newpass"], a["sshkey"], a["email"] == "true")
		if err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"message": msg})
	})
	reg("vz.vnc", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		info, err := v.VNC(ctx, a["vpsid"])
		if err != nil {
			return failErr(err)
		}
		emit(out, info)
		return ok(nil)
	})
	reg("vz.backups", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		b, err := v.Backups(ctx, a["vpsid"])
		if err != nil {
			return failErr(err)
		}
		emit(out, b)
		return ok(nil)
	})
	reg("vz.backup", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		msg, err := v.Backup(ctx, a["vpsid"])
		if err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"message": msg})
	})
	reg("vz.restore", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		msg, err := v.Restore(ctx, a["vpsid"], a["dir"], a["date"], a["file"])
		if err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"message": msg})
	})
	reg("vz.adduser", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		uid, err := v.AddUser(ctx, a["email"], a["password"], a["fname"], a["lname"])
		if err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"uid": uid})
	})
}

func emit(out dispatch.Output, x any) {
	b, _ := json.Marshal(x)
	for len(b) > 0 {
		n := min(len(b), 32<<10)
		out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
		b = b[n:]
	}
}

func ok(data map[string]string) *fleetv1.CommandResult {
	if data == nil {
		data = map[string]string{}
	}
	return &fleetv1.CommandResult{Ok: true, Data: data}
}

func fail(code, msg string) *fleetv1.CommandResult {
	return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": msg}}
}

func failErr(err error) *fleetv1.CommandResult {
	code := "failed"
	for _, e := range []error{ErrInvalid, ErrNoVz, ErrAPI} {
		if errors.Is(err, e) {
			code = e.Error()
		}
	}
	return fail(code, strings.TrimPrefix(err.Error(), code+": "))
}
