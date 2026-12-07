package failover

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"sync"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs both ends of a failover pair.
//
//	failover.key     {id}                                     data: public_key
//	failover.prepare {id, public_key}                         data: user, dir, port, host_key, warnings
//	failover.push    {id, host, port, host_key, remote_user, remote_dir, paths, excludes, databases}
//	                                                          data: result (JSON PushResult)
//	failover.apply   {id, targets, databases}                 data: result (JSON ApplyResult)
//	failover.promote {instance, script}
//	failover.demote  {script}
//	failover.lag     {instance}                               data: lag, detail
//	failover.clean   {id}
//
// paths, excludes, targets and databases are JSON lists. enabled=false
// (agent.yaml failover: false) refuses all of them.
func RegisterCommands(d *dispatch.Dispatcher, m *Manager, enabled bool) {
	reg := func(kind string, fn func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error)) {
		d.Register(kind, func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
			if !enabled {
				return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "failover is turned off on this server (failover: false in agent.yaml)"}}
			}
			w := &writer{out: out}
			data, err := fn(ctx, cmd.GetArgs(), w)
			if err != nil {
				code := "failed"
				switch {
				case errors.Is(err, ErrBadArgs):
					code = "bad_args"
				case ctx.Err() != nil:
					code = "timeout"
				}
				return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": err.Error()}}
			}
			return &fleetv1.CommandResult{Ok: true, Data: data}
		})
	}
	list := func(raw string, into any) error {
		if raw == "" {
			return nil
		}
		if err := json.Unmarshal([]byte(raw), into); err != nil {
			return ErrBadArgs
		}
		return nil
	}
	reg("failover.key", func(ctx context.Context, a map[string]string, _ *writer) (map[string]string, error) {
		k, err := m.Key(ctx, a["id"])
		if err != nil {
			return nil, err
		}
		return map[string]string{"public_key": k}, nil
	})
	reg("failover.prepare", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		p, err := m.Prepare(ctx, a["id"], a["public_key"], w)
		if err != nil {
			return nil, err
		}
		warn, _ := json.Marshal(p.Warnings)
		return map[string]string{"user": p.User, "dir": p.Dir, "port": strconv.Itoa(p.Port), "host_key": p.HostKey, "warnings": string(warn)}, nil
	})
	reg("failover.push", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		port, _ := strconv.Atoi(a["port"])
		p := PushArgs{ID: a["id"], Host: a["host"], Port: port, HostKey: a["host_key"], RemoteUser: a["remote_user"], RemoteDir: a["remote_dir"]}
		if err := errors.Join(list(a["paths"], &p.Paths), list(a["excludes"], &p.Excludes), list(a["databases"], &p.Databases)); err != nil {
			return nil, ErrBadArgs
		}
		r, err := m.Push(ctx, p, w)
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(r)
		return map[string]string{"result": string(b)}, nil
	})
	reg("failover.apply", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		var t []Target
		var dbs []Database
		if err := errors.Join(list(a["targets"], &t), list(a["databases"], &dbs)); err != nil {
			return nil, ErrBadArgs
		}
		r, err := m.Apply(ctx, a["id"], t, dbs, w)
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(r)
		return map[string]string{"result": string(b)}, nil
	})
	reg("failover.promote", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		return map[string]string{}, m.Promote(ctx, a["instance"], a["script"], w)
	})
	reg("failover.demote", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		return map[string]string{}, m.Script(ctx, a["script"], w)
	})
	reg("failover.lag", func(ctx context.Context, a map[string]string, _ *writer) (map[string]string, error) {
		n, detail, err := m.Lag(ctx, a["instance"])
		if err != nil {
			return nil, err
		}
		return map[string]string{"lag": strconv.Itoa(n), "detail": detail}, nil
	})
	reg("failover.clean", func(_ context.Context, a map[string]string, _ *writer) (map[string]string, error) {
		return map[string]string{}, m.Clean(a["id"])
	})
}

type writer struct {
	mu  sync.Mutex
	out dispatch.Output
}

func (w *writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.out(fleetv1.CommandOutput_STREAM_STDOUT, append([]byte(nil), p...))
	return len(p), nil
}
