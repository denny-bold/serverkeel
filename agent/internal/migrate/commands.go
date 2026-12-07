package migrate

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"sync"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs both ends of a move.
//
// Old server (cPanel or Plesk):
//
//	hosting.export_key   {id}                         data: public_key
//	hosting.export       {id, user | domain, host, port, host_key, remote_user, remote_dir}
//	hosting.export_clean {id}
//
// New server (web stack):
//
//	import.prepare {id, public_key}                   data: user, dir, port, host_key, warnings
//	import.run     {id, file, files, databases, mail} data: result (JSON, with any new passwords)
//	import.clean   {id}
//
// enabled=false (agent.yaml migrate: false) refuses all of them.
func RegisterCommands(d *dispatch.Dispatcher, e *Exporter, im *Importer, enabled bool) {
	reg := func(kind string, fn func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error)) {
		d.Register(kind, func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
			if !enabled {
				return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "moving sites is turned off on this server (migrate: false in /etc/fleet-agent/agent.yaml)"}}
			}
			w := &writer{out: out}
			data, err := fn(ctx, cmd.GetArgs(), w)
			if err != nil {
				code := "failed"
				switch {
				case errors.Is(err, ErrBadID):
					code = "bad_args"
				case ctx.Err() != nil:
					code = "timeout"
				}
				return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": err.Error()}}
			}
			return &fleetv1.CommandResult{Ok: true, Data: data}
		})
	}
	reg("hosting.export_key", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		k, err := e.Key(ctx, a["id"])
		if err != nil {
			return nil, err
		}
		return map[string]string{"public_key": k, "panel": e.Kind()}, nil
	})
	reg("hosting.export", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		port, _ := strconv.Atoi(a["port"])
		r, err := e.Export(ctx, ExportArgs{ID: a["id"], User: a["user"], Domain: a["domain"], Host: a["host"], Port: port, HostKey: a["host_key"],
			RemoteUser: a["remote_user"], RemoteDir: a["remote_dir"]}, w)
		if err != nil {
			return nil, err
		}
		return map[string]string{"panel": r.Panel, "bytes": strconv.FormatInt(r.Bytes, 10), "items": strconv.Itoa(r.Items)}, nil
	})
	reg("hosting.export_clean", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		return nil, e.Clean(a["id"])
	})
	reg("import.prepare", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		p, err := im.Prepare(ctx, a["id"], a["public_key"], w)
		if err != nil {
			return nil, err
		}
		warn, _ := json.Marshal(p.Warnings)
		return map[string]string{"user": p.User, "dir": p.Dir, "port": strconv.Itoa(p.Port), "host_key": p.HostKey, "warnings": string(warn)}, nil
	})
	reg("import.run", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		r, err := im.Import(ctx, ImportArgs{ID: a["id"], File: a["file"], Files: a["files"] != "false", Databases: a["databases"] != "false", Mail: a["mail"] == "true"}, w)
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(r)
		return map[string]string{"result": string(b), "sites": strconv.Itoa(len(r.Sites))}, nil
	})
	reg("import.clean", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		return nil, im.Clean(a["id"])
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
