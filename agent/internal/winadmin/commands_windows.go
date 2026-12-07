//go:build windows

package winadmin

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	"github.com/denny-bold/fleet-console/agent/internal/inventory"
	"github.com/denny-bold/fleet-console/agent/internal/sysinfo"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// Switches turn groups of commands on or off (from agent.yaml).
type Switches struct {
	Services bool // win.services, win.service, win.iis, win.iis_action
	Logs     bool // win.events, win.logs
	System   bool // win.updates*, win.reboot, win.certs, packages.list
	WorkDir  string
}

// RegisterCommands installs the Windows commands:
//
//	win.services                        {"services":[...]}
//	win.service {name, action}          start | stop | restart | auto | delayed | manual | disabled
//	win.logs                            {"logs":[...]}
//	win.events {log, levels (1,2,3), hours, max, source, id}
//	win.iis                             {"installed", "sites", "pools"}
//	win.iis_action {kind: site|pool, name, action}
//	win.updates                         pending updates, reboot needed
//	win.updates_install {ids (JSON list, empty = all), reboot: never|if_needed}   progress, then RESULT {...}
//	win.updates_history
//	win.reboot {minutes, cancel}
//	win.certs                           LocalMachine\My and WebHosting certificates
//	packages.list / packages.manual     installed programs (Programs and Features)
func RegisterCommands(d *dispatch.Dispatcher, sw Switches) {
	reg := func(kind string, on bool, what string, h func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult) {
		d.Register(kind, func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
			if !on {
				return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": what + " are turned off on this server (agent.yaml)."}}
			}
			return h(ctx, cmd.GetArgs(), out)
		})
	}
	reg("win.services", sw.Services, "Services", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		list, err := Services()
		if err != nil {
			return fail(err)
		}
		emit(out, map[string]any{"services": list})
		return ok(map[string]string{"count": strconv.Itoa(len(list))})
	})
	reg("win.service", sw.Services, "Services", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		msg, err := ServiceAction(a["name"], a["action"])
		if err != nil {
			return fail(err)
		}
		return ok(map[string]string{"message": msg})
	})
	reg("win.logs", sw.Logs, "Event logs", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		list, err := Logs(ctx)
		if err != nil {
			return fail(err)
		}
		emit(out, map[string]any{"logs": list})
		return ok(nil)
	})
	reg("win.events", sw.Logs, "Event logs", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		q := EventQuery{Log: a["log"], Provider: strings.TrimSpace(a["source"])}
		if q.Log == "" {
			q.Log = "System"
		}
		for _, l := range strings.Split(a["levels"], ",") {
			if n, err := strconv.Atoi(strings.TrimSpace(l)); err == nil {
				q.Levels = append(q.Levels, n)
			}
		}
		q.Hours, _ = strconv.Atoi(a["hours"])
		q.Max, _ = strconv.Atoi(a["max"])
		q.EventID, _ = strconv.Atoi(a["id"])
		list, err := Events(ctx, q)
		if err != nil {
			return fail(err)
		}
		emit(out, map[string]any{"events": list})
		return ok(map[string]string{"count": strconv.Itoa(len(list))})
	})
	reg("win.iis", sw.Services, "Services", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		sites, pools, installed, err := IIS(ctx)
		if err != nil {
			return fail(err)
		}
		if sites == nil {
			sites = []Site{}
		}
		if pools == nil {
			pools = []Pool{}
		}
		emit(out, map[string]any{"installed": installed, "sites": sites, "pools": pools})
		return ok(nil)
	})
	reg("win.iis_action", sw.Services, "Services", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		msg, err := IISAction(ctx, a["kind"], a["name"], a["action"])
		if err != nil {
			return fail(err)
		}
		return ok(map[string]string{"message": msg})
	})
	reg("win.updates", sw.System, "OS management commands", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		s, err := ScanUpdates(ctx, sw.WorkDir)
		if err != nil {
			return fail(err)
		}
		emit(out, s)
		sec := 0
		for _, u := range s.Updates {
			if u.Security {
				sec++
			}
		}
		return ok(map[string]string{"pending": strconv.Itoa(len(s.Updates)), "security": strconv.Itoa(sec), "reboot": strconv.FormatBool(s.RebootRequired)})
	})
	reg("win.updates_install", sw.System, "OS management commands", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		var ids []string
		if a["ids"] != "" {
			if err := json.Unmarshal([]byte(a["ids"]), &ids); err != nil {
				return fail(errors.New("invalid: ids is a JSON list"))
			}
		}
		w := &lineWriter{out: out}
		r, err := InstallUpdates(ctx, sw.WorkDir, ids, a["reboot"], w)
		w.flush()
		if err != nil {
			return fail(err)
		}
		data := map[string]string{"installed": strconv.Itoa(r.Installed), "failed": strconv.Itoa(r.Failed), "reboot": strconv.FormatBool(r.Reboot)}
		if r.Failed > 0 {
			data["message"] = strconv.Itoa(r.Failed) + " update(s) failed to install."
			return &fleetv1.CommandResult{Error: "partial", Data: data}
		}
		return ok(data)
	})
	reg("win.updates_history", sw.System, "OS management commands", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		b, err := UpdateHistory(ctx, sw.WorkDir)
		if err != nil {
			return fail(err)
		}
		out(fleetv1.CommandOutput_STREAM_STDOUT, b)
		return ok(nil)
	})
	reg("win.reboot", sw.System, "OS management commands", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		m, _ := strconv.Atoi(a["minutes"])
		msg, err := Reboot(ctx, m, a["cancel"] == "true")
		if err != nil {
			return fail(err)
		}
		return ok(map[string]string{"message": msg})
	})
	reg("win.certs", sw.System, "OS management commands", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		b, err := Certs(ctx, sw.WorkDir)
		if err != nil {
			return fail(err)
		}
		out(fleetv1.CommandOutput_STREAM_STDOUT, b)
		return ok(nil)
	})
	software := func(ctx context.Context, manual bool, out dispatch.Output) *fleetv1.CommandResult {
		progs := Software()
		sort.Slice(progs, func(i, j int) bool { return strings.ToLower(progs[i].Name) < strings.ToLower(progs[j].Name) })
		h := sysinfo.ReadHost()
		if manual {
			names := make([]string, 0, len(progs))
			for _, p := range progs {
				names = append(names, p.Name)
			}
			emit(out, inventory.Manual{Manager: "windows", Names: names})
			return ok(map[string]string{"count": strconv.Itoa(len(names)), "manager": "windows"})
		}
		r := inventory.Report{Manager: "windows", OS: inventory.OS{ID: "windows", VersionID: h.Kernel, Pretty: h.OSPretty}, Packages: [][3]string{}}
		for _, p := range progs {
			r.Packages = append(r.Packages, [3]string{p.Name, p.Version, p.Arch})
		}
		emit(out, r)
		return ok(map[string]string{"count": strconv.Itoa(len(r.Packages)), "manager": "windows"})
	}
	reg("packages.list", sw.System, "OS management commands", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		return software(ctx, false, out)
	})
	reg("packages.manual", sw.System, "OS management commands", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		return software(ctx, true, out)
	})
}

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
	}
	msg := err.Error()
	for _, p := range []string{"invalid: ", "not_found: "} {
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
