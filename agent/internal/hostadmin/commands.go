package hostadmin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs the panel's server management commands:
//
//	services.list                         JSON list of service units on stdout
//	services.show   {unit, lines}         JSON detail (properties + journal tail) on stdout
//	services.action {unit, action}        start|stop|restart|reload|enable|disable|mask|unmask
//	files.list      {path}                JSON entries on stdout
//	files.stat      {path}                JSON entry on stdout
//	files.read      {path, offset, length} raw bytes on stdout; data: size, sha256, binary
//	files.write     {path, content(b64), mode, expect, offset, check}  check=true runs the file's check (php -l, nginx -t, visudo…)
//	files.mkdir     {path}
//	files.delete    {path, recursive}
//	files.rename    {from, to, overwrite}
//	files.chmod     {path, mode, recursive}
//	files.chown     {path, owner, group, recursive}
//	files.zip       {paths (JSON list), dest}
//	files.extract   {path, dest}
//
// services=false or files=false in agent.yaml refuses that group.
func RegisterCommands(d *dispatch.Dispatcher, s *Services, f *Files, services, files bool) {
	svc := func(h func(context.Context, map[string]string, dispatch.Output) *fleetv1.CommandResult) dispatch.Handler {
		return func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
			if !services {
				return fail("disabled", "Service management is turned off on this server (services: false in agent.yaml).")
			}
			return h(ctx, cmd.GetArgs(), out)
		}
	}
	fil := func(h func(context.Context, map[string]string, dispatch.Output) *fleetv1.CommandResult) dispatch.Handler {
		return func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
			if !files {
				return fail("disabled", "File management is turned off on this server (files: false in agent.yaml).")
			}
			return h(ctx, cmd.GetArgs(), out)
		}
	}

	d.Register("services.list", svc(func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		list, err := s.List(ctx)
		if err != nil {
			return fail("failed", err.Error())
		}
		emit(out, toJSON(list))
		return ok(map[string]string{"count": strconv.Itoa(len(list))})
	}))
	d.Register("services.show", svc(func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		n, _ := strconv.Atoi(a["lines"])
		det, err := s.Show(ctx, a["unit"], n)
		if err != nil {
			return fail("failed", err.Error())
		}
		emit(out, toJSON(det))
		return ok(nil)
	}))
	d.Register("services.action", svc(func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		u, text, err := s.Act(ctx, a["unit"], a["action"])
		emit(out, []byte(text))
		if err != nil {
			return fail("failed", err.Error())
		}
		return ok(map[string]string{"active": u.Active, "sub": u.Sub, "enabled": u.Enabled})
	}))

	d.Register("files.list", fil(func(_ context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		ents, more, err := f.List(a["path"])
		if err != nil {
			return failErr(err)
		}
		emit(out, toJSON(ents))
		return ok(map[string]string{"count": strconv.Itoa(len(ents)), "truncated": strconv.FormatBool(more)})
	}))
	d.Register("files.stat", fil(func(_ context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		e, err := f.Stat(a["path"])
		if err != nil {
			return failErr(err)
		}
		emit(out, toJSON(e))
		return ok(nil)
	}))
	d.Register("files.read", fil(func(_ context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		off, _ := strconv.ParseInt(a["offset"], 10, 64)
		n, _ := strconv.ParseInt(a["length"], 10, 64)
		data, size, sum, bin, err := f.Read(a["path"], off, n)
		if err != nil {
			return failErr(err)
		}
		emit(out, data)
		return ok(map[string]string{"size": strconv.FormatInt(size, 10), "read": strconv.Itoa(len(data)), "sha256": sum, "binary": strconv.FormatBool(bin)})
	}))
	d.Register("files.write", fil(func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		content, err := base64.StdEncoding.DecodeString(a["content"])
		if err != nil {
			return fail("bad_args", "content must be base64")
		}
		off, _ := strconv.ParseInt(a["offset"], 10, 64)
		sum, err := f.WriteChecked(ctx, a["path"], content, a["mode"], a["expect"], off, a["check"] == "true")
		if err != nil {
			return failErr(err)
		}
		checked := ""
		if a["check"] == "true" {
			if c := f.Check.For(a["path"]); c != nil {
				checked = c.Name
			}
		}
		return ok(map[string]string{"sha256": sum, "bytes": strconv.Itoa(len(content)), "checked": checked})
	}))
	d.Register("files.check", fil(func(_ context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		p, err := f.Clean(a["path"])
		if err != nil {
			return failErr(err)
		}
		name := ""
		if c := f.Check.For(p); c != nil {
			name = c.Name
		}
		return ok(map[string]string{"check": name})
	}))
	d.Register("files.mkdir", fil(func(_ context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(f.Mkdir(a["path"]))
	}))
	d.Register("files.delete", fil(func(_ context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(f.Delete(a["path"], a["recursive"] == "true"))
	}))
	d.Register("files.rename", fil(func(_ context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(f.Rename(a["from"], a["to"], a["overwrite"] == "true"))
	}))
	d.Register("files.chmod", fil(func(_ context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(f.Chmod(a["path"], a["mode"], a["recursive"] == "true"))
	}))
	d.Register("files.chown", fil(func(_ context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(f.Chown(a["path"], a["owner"], a["group"], a["recursive"] == "true"))
	}))
	d.Register("files.zip", fil(func(_ context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		var paths []string
		if err := json.Unmarshal([]byte(a["paths"]), &paths); err != nil || len(paths) == 0 {
			return fail("bad_args", "paths must be a JSON list")
		}
		n, err := f.Zip(paths, a["dest"])
		if err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"files": strconv.Itoa(n)})
	}))
	d.Register("files.extract", fil(func(_ context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(f.Extract(a["path"], a["dest"]))
	}))
}

func emit(out dispatch.Output, b []byte) {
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

func result(err error) *fleetv1.CommandResult {
	if err != nil {
		return failErr(err)
	}
	return ok(nil)
}

func fail(code, msg string) *fleetv1.CommandResult {
	return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": msg}}
}

func failErr(err error) *fleetv1.CommandResult {
	code := "failed"
	for _, e := range []error{ErrDenied, ErrConflict, ErrExists, ErrNotFound, ErrCheck} {
		if errors.Is(err, e) {
			code = e.Error()
		}
	}
	msg := err.Error()
	if i := strings.Index(msg, ": "); i > 0 && code != "failed" {
		msg = msg[i+2:]
	}
	return fail(code, msg)
}
