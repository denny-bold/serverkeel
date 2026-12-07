package media

import (
	"context"
	"encoding/json"
	"strconv"
	"sync"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs:
//
//	media.poll {targets}   JSON list of media, live and radio servers; {"results":[...]} on stdout
//
// enabled=false (agent.yaml media: false) refuses it.
func RegisterCommands(d *dispatch.Dispatcher, enabled bool) {
	d.Register("media.poll", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "Media and radio reads are turned off on this server (media: false in /etc/fleet-agent/agent.yaml)"}}
		}
		var targets []Target
		if err := json.Unmarshal([]byte(cmd.GetArgs()["targets"]), &targets); err != nil || len(targets) == 0 {
			return &fleetv1.CommandResult{Error: "failed", Data: map[string]string{"message": "no servers to read"}}
		}
		if len(targets) > 200 {
			targets = targets[:200]
		}
		results := make([]Result, len(targets))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 8)
		for i := range targets {
			wg.Add(1)
			sem <- struct{}{}
			go func(i int) {
				defer wg.Done()
				defer func() { <-sem }()
				tctx, cancel := context.WithTimeout(ctx, 40*time.Second)
				defer cancel()
				results[i] = Poll(tctx, targets[i])
			}(i)
		}
		wg.Wait()
		b, _ := json.Marshal(map[string]any{"results": results})
		for len(b) > 0 {
			n := min(len(b), 32<<10)
			out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
			b = b[n:]
		}
		n := 0
		for _, r := range results {
			if r.OK {
				n++
			}
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"read": strconv.Itoa(n), "of": strconv.Itoa(len(results))}}
	})
}
