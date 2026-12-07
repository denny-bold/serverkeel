package projects

import (
	"context"
	"encoding/json"
	"strconv"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs:
//
//	projects.scan                      project folders as JSON on stdout
//	projects.log {path, since, max}    commits and changed files as JSON
//
// enabled=false (agent.yaml projects_scan: false) refuses both.
func RegisterCommands(d *dispatch.Dispatcher, s *Scanner, enabled bool) {
	off := func() *fleetv1.CommandResult {
		return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "project discovery is turned off on this server (projects_scan: false in /etc/fleet-agent/agent.yaml)"}}
	}
	emit := func(out dispatch.Output, v any) {
		b, _ := json.Marshal(v)
		for len(b) > 0 {
			n := min(len(b), 32<<10)
			out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
			b = b[n:]
		}
	}
	d.Register("projects.scan", func(ctx context.Context, _ *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return off()
		}
		found := s.Scan(ctx)
		if found == nil {
			found = []Project{}
		}
		emit(out, found)
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"count": strconv.Itoa(len(found))}}
	})
	d.Register("projects.log", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return off()
		}
		a := cmd.GetArgs()
		since, _ := strconv.ParseInt(a["since"], 10, 64)
		max, _ := strconv.Atoi(a["max"])
		l, err := s.History(ctx, a["path"], since, max)
		if err != nil {
			msg := err.Error()
			if err == ErrNotFound {
				msg = "not a git repository this agent reports (moved or deleted?)"
			}
			return &fleetv1.CommandResult{Error: "log_failed", Data: map[string]string{"message": msg}}
		}
		emit(out, l)
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"commits": strconv.Itoa(len(l.Commits))}}
	})
}
