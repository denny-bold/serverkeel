package apps

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"sync"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs the App Store commands:
//
//	apps.install   {instance, recipe, sig, env(json), domain, public_ip}
//	apps.update    {instance, recipe, sig, env(json)}
//	apps.status    {instance?}                     JSON list on stdout
//	apps.control   {instance, action: start|stop|restart}
//	apps.logs      {instance, tail}
//	apps.backup    {instance}                      data: snapshot, repo_password (first time only)
//	apps.snapshots {instance}                      JSON list on stdout
//	apps.restore   {instance, snapshot}
//	apps.uninstall {instance, keep_data}
//
// Recipes must carry the vendor's signature; paths and commands never come
// from the panel. enabled=false (agent.yaml apps: false) refuses them all.
func RegisterCommands(d *dispatch.Dispatcher, m *Manager, enabled bool) {
	reg := func(kind string, fn func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error)) {
		d.Register(kind, func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
			if !enabled {
				return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "apps are turned off on this server (apps: false in /etc/fleet-agent/agent.yaml)"}}
			}
			w := &writer{out: out}
			data, err := fn(ctx, cmd.GetArgs(), w)
			if err != nil {
				code := "failed"
				switch {
				case errors.Is(err, ErrExists):
					code = "exists"
				case errors.Is(err, ErrNotFound):
					code = "not_found"
				case errors.Is(err, ErrNeedsConsent):
					code = "needs_consent"
				case ctx.Err() != nil:
					code = "timeout"
				}
				return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": err.Error()}}
			}
			return &fleetv1.CommandResult{Ok: true, Data: data}
		})
	}
	env := func(a map[string]string) (map[string]string, error) {
		v := map[string]string{}
		if a["env"] == "" {
			return v, nil
		}
		if err := json.Unmarshal([]byte(a["env"]), &v); err != nil {
			return nil, errors.New("env must be a JSON object of strings")
		}
		return v, nil
	}
	stateData := func(s *State) map[string]string {
		return map[string]string{"instance": s.Instance, "app": s.App, "version": s.Version, "port": strconv.Itoa(s.Port), "domain": s.Domain}
	}

	reg("apps.install", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		e, err := env(a)
		if err != nil {
			return nil, err
		}
		s, err := m.Install(ctx, InstallArgs{Instance: a["instance"], Recipe: []byte(a["recipe"]), Sig: a["sig"], Env: e, Domain: a["domain"], PublicIP: a["public_ip"], Elevated: a["elevated"] == "true", GPU: a["gpu"] == "true"}, w)
		if err != nil {
			return nil, err
		}
		return stateData(s), nil
	})
	reg("apps.update", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		e, err := env(a)
		if err != nil {
			return nil, err
		}
		s, err := m.Update(ctx, a["instance"], []byte(a["recipe"]), a["sig"], e, a["elevated"] == "true", w)
		if err != nil {
			return nil, err
		}
		return stateData(s), nil
	})
	reg("apps.status", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		st, err := m.Status(ctx, a["instance"])
		if err != nil {
			return nil, err
		}
		if st == nil {
			st = []Status{}
		}
		b, _ := json.Marshal(st)
		w.raw(b)
		ready := "yes"
		if m.dockerReady(ctx) != nil {
			ready = "no"
		}
		return map[string]string{"count": strconv.Itoa(len(st)), "docker": ready, "host_caddy": strconv.FormatBool(m.Caddy != nil && m.Caddy.HostCaddy() != nil), "web_front": strconv.FormatBool(m.front() != nil)}, nil
	})
	reg("apps.control", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		return nil, m.Control(ctx, a["instance"], a["action"], w)
	})
	reg("apps.logs", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		tail, _ := strconv.Atoi(a["tail"])
		return nil, m.Logs(ctx, a["instance"], tail, w)
	})
	reg("apps.backup", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		s, created, err := m.Backup(ctx, a["instance"], w)
		if err != nil {
			return nil, err
		}
		data := map[string]string{"snapshot": s.ID, "short": s.Short, "bytes": strconv.FormatInt(s.Bytes, 10)}
		if created {
			// The panel keeps the repository password in its vault, so the
			// backups can be read even if this server is lost.
			p, _, _ := m.RepoPassword()
			data["repo_password"] = p
		}
		return data, nil
	})
	reg("apps.snapshots", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		s, err := m.Snapshots(ctx, a["instance"])
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(s)
		w.raw(b)
		return map[string]string{"count": strconv.Itoa(len(s))}, nil
	})
	reg("apps.restore", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		return nil, m.Restore(ctx, a["instance"], a["snapshot"], w)
	})
	reg("apps.uninstall", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		kept, err := m.Uninstall(ctx, a["instance"], a["keep_data"] == "true", w)
		if err != nil {
			return nil, err
		}
		return map[string]string{"kept": kept}, nil
	})
}

// writer turns progress output into command output chunks.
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

func (w *writer) raw(b []byte) { _, _ = w.Write(b) }
