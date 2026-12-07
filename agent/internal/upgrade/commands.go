package upgrade

import (
	"context"
	"errors"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

type lineOut struct{ out dispatch.Output }

func (w lineOut) Write(p []byte) (int, error) {
	w.out(fleetv1.CommandOutput_STREAM_STDOUT, append([]byte(nil), p...))
	return len(p), nil
}

// RegisterCommands adds agent.upgrade. restart is called a moment after the
// result is sent, so the console hears back before the agent goes away.
func RegisterCommands(d *dispatch.Dispatcher, u *Upgrader, restart func(), enabled bool) {
	d.Register("agent.upgrade", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "Upgrades from the console are turned off on this server (self_upgrade: false in agent.yaml). Re-run the installer instead."}}
		}
		req, err := Parse(cmd.GetArgs())
		if err != nil {
			return &fleetv1.CommandResult{Error: "invalid", Data: map[string]string{"message": err.Error()}}
		}
		res, err := u.Apply(ctx, req, lineOut{out})
		if err != nil {
			var e *Error
			if !errors.As(err, &e) {
				e = &Error{"failed", err.Error()}
			}
			return &fleetv1.CommandResult{Error: e.Code, Data: map[string]string{"message": e.Msg}}
		}
		time.AfterFunc(2*time.Second, restart)
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"from": res.From, "to": res.To}}
	})
}
