package wordpress

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs:
//
//	wp.scan {path?, cli}            sites as JSON on stdout ({"sites":[...],"cli":bool})
//	wp.update {path,url,core,plugins,themes,backup,keep}
//	                                log on stdout; result in data (site = fresh JSON)
//	wp.backup {path,label,keep}     log on stdout; data name/size
//	wp.backups {path}               JSON list on stdout
//	wp.restore {path,name}          log on stdout
//	wp.backup_delete {path,name}
//	wp.plugin {path,slug,action}    activate | deactivate | delete | auto_on | auto_off
//	wp.check {path}                 checksum comparison as JSON on stdout
//
// enabled=false (agent.yaml wordpress: false) refuses all but wp.scan and wp.backups.
func RegisterCommands(d *dispatch.Dispatcher, w *WP, enabled bool) {
	off := func() *fleetv1.CommandResult {
		return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "WordPress changes are turned off on this server (wordpress: false in /etc/fleet-agent/agent.yaml)"}}
	}
	d.Register("wp.scan", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		a := cmd.GetArgs()
		useCLI := a["cli"] != "false" && enabled
		if useCLI {
			if err := w.EnsureCLI(ctx); err != nil {
				useCLI = false
			}
		}
		var paths []string
		if p := a["path"]; p != "" {
			if _, err := checkPath(p); err != nil {
				return fail(err)
			}
			paths = []string{p}
		} else {
			paths = w.Find(500)
		}
		sites := make([]*Site, 0, len(paths))
		deadline := time.Now().Add(8 * time.Minute)
		for _, p := range paths {
			s := w.Read(p)
			if useCLI && time.Now().Before(deadline) {
				w.enrich(ctx, s)
			}
			sites = append(sites, s)
		}
		stream(out, map[string]any{"sites": sites, "cli": useCLI})
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"sites": strconv.Itoa(len(sites))}}
	})
	d.Register("wp.update", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return off()
		}
		a := cmd.GetArgs()
		keep, _ := strconv.Atoi(a["keep"])
		res, err := w.Update(ctx, UpdateArgs{Path: a["path"], URL: a["url"], Core: a["core"], Plugins: a["plugins"], Themes: a["themes"],
			Backup: a["backup"] != "false", Keep: keep}, writer(out))
		data := map[string]string{}
		if res != nil {
			b, _ := json.Marshal(res)
			data["result"] = string(b)
		}
		if s := w.fresh(ctx, a["path"]); s != "" {
			data["site"] = s
		}
		if err != nil {
			data["message"] = err.Error()
			return &fleetv1.CommandResult{Error: "update_failed", Data: data}
		}
		return &fleetv1.CommandResult{Ok: true, Data: data}
	})
	d.Register("wp.backup", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return off()
		}
		a := cmd.GetArgs()
		keep, _ := strconv.Atoi(a["keep"])
		b, err := w.MakeBackup(ctx, a["path"], a["label"], keep, writer(out))
		if err != nil {
			return fail(err)
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"name": b.Name, "size": strconv.FormatInt(b.Size, 10)}}
	})
	d.Register("wp.backups", func(_ context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		list, err := w.Backups(cmd.GetArgs()["path"])
		if err != nil {
			return fail(err)
		}
		stream(out, list)
		return &fleetv1.CommandResult{Ok: true}
	})
	d.Register("wp.restore", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return off()
		}
		a := cmd.GetArgs()
		if err := w.Restore(ctx, a["path"], a["name"], writer(out)); err != nil {
			return fail(err)
		}
		data := map[string]string{}
		if s := w.fresh(ctx, a["path"]); s != "" {
			data["site"] = s
		}
		return &fleetv1.CommandResult{Ok: true, Data: data}
	})
	d.Register("wp.backup_delete", func(_ context.Context, cmd *fleetv1.Command, _ dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return off()
		}
		a := cmd.GetArgs()
		if err := w.DeleteBackup(a["path"], a["name"]); err != nil {
			return fail(err)
		}
		return &fleetv1.CommandResult{Ok: true}
	})
	d.Register("wp.plugin", func(ctx context.Context, cmd *fleetv1.Command, _ dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return off()
		}
		a := cmd.GetArgs()
		if err := w.PluginAction(ctx, a["path"], a["slug"], a["action"]); err != nil {
			return fail(err)
		}
		data := map[string]string{}
		if s := w.fresh(ctx, a["path"]); s != "" {
			data["site"] = s
		}
		return &fleetv1.CommandResult{Ok: true, Data: data}
	})
	d.Register("wp.check", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return off()
		}
		r, err := w.Check(ctx, cmd.GetArgs()["path"])
		if err != nil {
			return fail(err)
		}
		stream(out, r)
		return &fleetv1.CommandResult{Ok: true}
	})
}

// fresh: the site as JSON after a change, for the panel's copy.
func (w *WP) fresh(ctx context.Context, path string) string {
	if _, err := checkPath(path); err != nil {
		return ""
	}
	s := w.Read(path)
	w.enrich(ctx, s)
	b, _ := json.Marshal(s)
	return string(b)
}

func fail(err error) *fleetv1.CommandResult {
	code := "failed"
	if errors.Is(err, ErrNoCLI) {
		code = "no_cli"
	}
	msg := err.Error()
	if len(msg) > 1000 {
		msg = msg[:1000]
	}
	return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": msg}}
}

func stream(out dispatch.Output, v any) {
	b, _ := json.Marshal(v)
	for len(b) > 0 {
		n := min(len(b), 32<<10)
		out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
		b = b[n:]
	}
}

type outWriter struct{ out dispatch.Output }

func (o outWriter) Write(p []byte) (int, error) {
	if len(p) > 0 {
		o.out(fleetv1.CommandOutput_STREAM_STDOUT, append([]byte(nil), p...))
	}
	return len(p), nil
}

func writer(out dispatch.Output) io.Writer { return outWriter{out} }
