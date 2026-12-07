package vault

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs:
//
//	vault.scan                 findings as JSON on stdout (no secret values)
//	vault.fetch {path, key}    that one secret on stdout
//
// enabled=false (agent.yaml vault_scan: false) refuses both.
func RegisterCommands(d *dispatch.Dispatcher, s *Scanner, enabled bool) {
	off := func() *fleetv1.CommandResult {
		return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "login discovery is turned off on this server (vault_scan: false in /etc/fleet-agent/agent.yaml)"}}
	}
	d.Register("vault.scan", func(ctx context.Context, _ *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return off()
		}
		found := s.Scan(ctx)
		if found == nil {
			found = []Finding{}
		}
		b, _ := json.Marshal(found)
		for len(b) > 0 {
			n := min(len(b), 32<<10)
			out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
			b = b[n:]
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"count": strconv.Itoa(len(found))}}
	})
	d.Register("vault.fetch", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return off()
		}
		v, err := s.Fetch(ctx, cmd.GetArgs()["path"], cmd.GetArgs()["key"])
		if err != nil {
			return &fleetv1.CommandResult{Error: err.Error(), Data: map[string]string{"message": "that value is no longer in the file, or the file is not a config this agent reads"}}
		}
		out(fleetv1.CommandOutput_STREAM_STDOUT, []byte(v))
		return &fleetv1.CommandResult{Ok: true}
	})
}
