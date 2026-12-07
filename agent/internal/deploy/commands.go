package deploy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/caddy"
	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

type streamer struct {
	out     dispatch.Output
	buf     []byte
	last    time.Time
	secret  string
	secret2 string
}

func (w *streamer) Write(p []byte) (int, error) {
	s := p
	if w.secret != "" {
		s = []byte(strings.ReplaceAll(string(s), w.secret, "[token]"))
	}
	if w.secret2 != "" {
		s = []byte(strings.ReplaceAll(string(s), w.secret2, "[token]"))
	}
	w.buf = append(w.buf, s...)
	if len(w.buf) >= 4096 || time.Since(w.last) > 500*time.Millisecond {
		w.Flush()
	}
	return len(p), nil
}

func (w *streamer) Flush() {
	for len(w.buf) > 0 {
		n := min(len(w.buf), 32<<10)
		w.out(fleetv1.CommandOutput_STREAM_STDOUT, append([]byte(nil), w.buf[:n]...))
		w.buf = w.buf[n:]
	}
	w.last = time.Now()
}

func fail(err error) *fleetv1.CommandResult {
	code := "failed"
	switch {
	case errors.Is(err, ErrInvalid):
		code = "invalid"
	case errors.Is(err, ErrNoDocker):
		code = "no_docker"
	case errors.Is(err, ErrBusy):
		code = "busy"
	case errors.Is(err, ErrUnhealthy):
		code = "unhealthy"
	case errors.Is(err, caddy.ErrNoHostCaddy):
		code = "no_host_caddy"
	}
	return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": err.Error()}}
}

// RegisterCommands adds deploy.*. deploy: false in agent.yaml refuses them.
func RegisterCommands(d *dispatch.Dispatcher, dep *Deployer, enabled bool) {
	reg := func(kind string, h func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult) {
		d.Register(kind, func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
			if !enabled {
				return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "Deploys are turned off on this server (deploy: false in agent.yaml)."}}
			}
			return h(ctx, cmd.GetArgs(), out)
		})
	}
	reg("deploy.run", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		var spec Spec
		if err := json.Unmarshal([]byte(a["spec"]), &spec); err != nil {
			return fail(errors.Join(ErrInvalid, err))
		}
		env, err := base64.StdEncoding.DecodeString(a["env"])
		if err != nil {
			return fail(errors.Join(ErrInvalid, err))
		}
		w := &streamer{out: out, secret: a["token"], secret2: a["registry_token"]}
		st, err := dep.DeployWith(ctx, spec, env, a["token"], a["registry_token"], w)
		w.Flush()
		if err != nil {
			return fail(err)
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"sha": st.Sha, "message": st.Message, "host_port": strconv.Itoa(st.HostPort), "container": st.Container}}
	})
	reg("deploy.build", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		var spec Spec
		if err := json.Unmarshal([]byte(a["spec"]), &spec); err != nil {
			return fail(errors.Join(ErrInvalid, err))
		}
		w := &streamer{out: out, secret: a["token"], secret2: a["registry_token"]}
		img, sha, msg, err := dep.Build(ctx, spec, a["token"], a["registry_token"], w)
		w.Flush()
		if err != nil {
			return fail(err)
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"image": img, "sha": sha, "message": msg}}
	})
	reg("deploy.status", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		st, err := dep.Status(ctx, a["app"])
		if err != nil {
			return fail(err)
		}
		b, _ := json.Marshal(st)
		out(fleetv1.CommandOutput_STREAM_STDOUT, b)
		return &fleetv1.CommandResult{Ok: true}
	})
	reg("deploy.logs", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		tail, _ := strconv.Atoi(a["tail"])
		w := &streamer{out: out}
		err := dep.Logs(ctx, a["app"], tail, w)
		w.Flush()
		if err != nil {
			return fail(err)
		}
		return &fleetv1.CommandResult{Ok: true}
	})
	reg("deploy.remove", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := &streamer{out: out}
		err := dep.Remove(ctx, a["app"], a["volumes"] == "true", w)
		w.Flush()
		if err != nil {
			return fail(err)
		}
		return &fleetv1.CommandResult{Ok: true}
	})
}
