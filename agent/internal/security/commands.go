package security

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs security.scan. enabled follows the system switch (OS management).
func RegisterCommands(d *dispatch.Dispatcher, s *Scanner, enabled bool) {
	d.Register("security.scan", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "OS management is turned off on this server (system: false in agent.yaml)."}}
		}
		var roots []string
		if r := cmd.GetArgs()["roots"]; r != "" {
			if err := json.Unmarshal([]byte(r), &roots); err != nil || len(roots) > 500 {
				return &fleetv1.CommandResult{Error: "invalid", Data: map[string]string{"message": "roots is a JSON list of folders"}}
			}
		}
		rep := s.Scan(ctx, roots)
		b, _ := json.Marshal(rep)
		for len(b) > 0 {
			n := min(len(b), 32<<10)
			out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
			b = b[n:]
		}
		fails := 0
		for _, c := range rep.Checks {
			if c.Status == "fail" {
				fails++
			}
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"failed_checks": strconv.Itoa(fails), "files": strconv.Itoa(len(rep.Files)), "listening": strconv.Itoa(len(rep.Listening))}}
	})
}
