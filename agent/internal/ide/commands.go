package ide

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

func fail(code, msg string) *fleetv1.CommandResult {
	return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": msg}}
}

type writer struct{ out dispatch.Output }

func (w writer) Write(p []byte) (int, error) {
	w.out(fleetv1.CommandOutput_STREAM_STDOUT, bytes.Clone(p))
	return len(p), nil
}

// RegisterCommands installs ide.start, ide.stop and ide.list. enabled follows the docker switch.
func RegisterCommands(d *dispatch.Dispatcher, m *Manager, enabled bool) {
	off := func() *fleetv1.CommandResult {
		return fail("disabled", "Docker management is turned off on this server (docker: false in agent.yaml), and the editor runs in Docker.")
	}
	d.Register("ide.start", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return off()
		}
		a := Start{Name: cmd.Args["name"], Domain: cmd.Args["domain"], Token: cmd.Args["token"], Folder: cmd.Args["folder"], Repo: cmd.Args["repo"], Branch: cmd.Args["branch"], Auth: cmd.Args["auth"]}
		st, err := m.Start(ctx, a, writer{out})
		if err != nil {
			return fail("failed", err.Error())
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"port": strconv.Itoa(st.Port), "folder": st.Folder, "domain": st.Domain}}
	})
	d.Register("ide.stop", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return off()
		}
		if err := m.Stop(ctx, cmd.Args["name"], cmd.Args["purge"] == "true"); err != nil {
			return fail("failed", err.Error())
		}
		return &fleetv1.CommandResult{Ok: true}
	})
	d.Register("ide.list", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		list, err := m.List(ctx)
		if err != nil {
			return fail("failed", err.Error())
		}
		b, _ := json.Marshal(list)
		out(fleetv1.CommandOutput_STREAM_STDOUT, b)
		return &fleetv1.CommandResult{Ok: true}
	})
}
