package docker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

type streamer struct {
	out  dispatch.Output
	buf  []byte
	last time.Time
}

func (w *streamer) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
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

func emit(out dispatch.Output, v any) {
	b, _ := json.Marshal(v)
	w := &streamer{out: out}
	_, _ = w.Write(b)
	w.Flush()
}

func fail(err error) *fleetv1.CommandResult {
	code := "failed"
	switch {
	case errors.Is(err, ErrInvalid):
		code = "invalid"
	case errors.Is(err, ErrNoDocker):
		code = "no_docker"
	}
	return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": err.Error()}}
}

func ok() *fleetv1.CommandResult { return &fleetv1.CommandResult{Ok: true} }

// RegisterCommands adds docker.*. docker: false in agent.yaml refuses them.
func RegisterCommands(d *dispatch.Dispatcher, dk *Docker, enabled bool) {
	reg := func(kind string, h func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult) {
		d.Register(kind, func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
			if !enabled {
				return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "The Docker manager is turned off on this server (docker: false in agent.yaml)."}}
			}
			return h(ctx, cmd.GetArgs(), out)
		})
	}
	reg("docker.overview", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		o, err := dk.Overview(ctx)
		if err != nil {
			return fail(err)
		}
		emit(out, o)
		return ok()
	})
	reg("docker.action", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := &streamer{out: out}
		defer w.Flush()
		if err := dk.Action(ctx, a["kind"], a["id"], a["action"], w); err != nil {
			return fail(err)
		}
		return ok()
	})
	reg("docker.logs", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := &streamer{out: out}
		defer w.Flush()
		tail, _ := strconv.Atoi(a["tail"])
		if err := dk.Logs(ctx, a["id"], tail, a["since"], w); err != nil {
			return fail(err)
		}
		return ok()
	})
	reg("docker.stats", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		s, err := dk.Stats(ctx)
		if err != nil {
			return fail(err)
		}
		emit(out, s)
		return ok()
	})
	reg("docker.inspect", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		s, err := dk.Inspect(ctx, a["kind"], a["id"])
		if err != nil {
			return fail(err)
		}
		w := &streamer{out: out}
		_, _ = w.Write([]byte(s))
		w.Flush()
		return ok()
	})
	reg("docker.pull", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := &streamer{out: out}
		defer w.Flush()
		if err := dk.Pull(ctx, a["image"], w); err != nil {
			return fail(err)
		}
		return ok()
	})
	reg("docker.prune", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := &streamer{out: out}
		defer w.Flush()
		if err := dk.Prune(ctx, a["what"], w); err != nil {
			return fail(err)
		}
		return ok()
	})
	reg("docker.run", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := &streamer{out: out}
		defer w.Flush()
		env, err := base64.StdEncoding.DecodeString(a["env"])
		if err != nil {
			return fail(fmt.Errorf("%w: env is not base64", ErrInvalid))
		}
		split := func(v, sep string) []string {
			var r []string
			for _, x := range strings.Split(v, sep) {
				if x = strings.TrimSpace(x); x != "" {
					r = append(r, x)
				}
			}
			return r
		}
		id, err := dk.RunImage(ctx, RunSpec{Image: a["image"], Name: a["name"], Ports: split(a["ports"], ","), Public: a["public"] == "true",
			Volumes: split(a["volumes"], "\n"), Env: env, Restart: a["restart"], Memory: a["memory"], Network: a["network"], Command: a["command"], By: a["by"]}, w)
		if err != nil {
			return fail(err)
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"id": id}}
	})
	reg("docker.remove", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := &streamer{out: out}
		defer w.Flush()
		if err := dk.Remove(ctx, a["kind"], a["id"], w); err != nil {
			return fail(err)
		}
		return ok()
	})
}
