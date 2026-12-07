package netdev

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
//	net.poll {netdevs}                 JSON list of targets; {"results":[...]} on stdout
//	net.act {netdev, action, device?}  data message
//	net.backup {netdev}                the configuration as text on stdout; data bytes, fingerprint
//	net.scan {cidr, communities, port} {"found":[...],"scanned":n} on stdout
//
// enabled=false (agent.yaml network_devices: false) refuses all of them;
// actions=false (network_actions: false) refuses net.act.
func RegisterCommands(d *dispatch.Dispatcher, enabled, actions bool) {
	off := func(what string) *fleetv1.CommandResult {
		return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": what + " are turned off on this server (/etc/fleet-agent/agent.yaml)"}}
	}
	d.Register("net.poll", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return off("Network device reads")
		}
		var targets []Target
		if err := json.Unmarshal([]byte(cmd.GetArgs()["netdevs"]), &targets); err != nil || len(targets) == 0 {
			return fail("no devices to read")
		}
		if len(targets) > 500 {
			targets = targets[:500]
		}
		results := make([]Result, len(targets))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 16)
		for i := range targets {
			wg.Add(1)
			sem <- struct{}{}
			go func(i int) {
				defer wg.Done()
				defer func() { <-sem }()
				tctx, cancel := context.WithTimeout(ctx, 45*time.Second)
				defer cancel()
				results[i] = Poll(tctx, targets[i])
			}(i)
		}
		wg.Wait()
		stream(out, map[string]any{"results": results})
		n := 0
		for _, r := range results {
			if r.OK {
				n++
			}
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"read": strconv.Itoa(n), "of": strconv.Itoa(len(results))}}
	})
	d.Register("net.act", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return off("Network device reads")
		}
		if !actions {
			return off("Network device actions")
		}
		a := cmd.GetArgs()
		var t Target
		if err := json.Unmarshal([]byte(a["netdev"]), &t); err != nil {
			return fail("no device")
		}
		msg, err := Act(ctx, t, a["action"], a["device"])
		if err != nil {
			return fail(err.Error())
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"message": msg}}
	})
	d.Register("net.backup", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return off("Network device reads")
		}
		var t Target
		if err := json.Unmarshal([]byte(cmd.GetArgs()["netdev"]), &t); err != nil {
			return fail("no device")
		}
		text, fp, err := Backup(ctx, t)
		if err != nil {
			r := fail(err.Error())
			r.Data["fingerprint"] = fp
			return r
		}
		b := []byte(text)
		for len(b) > 0 {
			n := min(len(b), 32<<10)
			out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
			b = b[n:]
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"bytes": strconv.Itoa(len(text)), "fingerprint": fp}}
	})
	d.Register("net.scan", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return off("Network device reads")
		}
		a := cmd.GetArgs()
		var comms []string
		_ = json.Unmarshal([]byte(a["communities"]), &comms)
		port, _ := strconv.Atoi(a["port"])
		if port <= 0 || port > 65535 {
			port = 161
		}
		sctx, cancel := context.WithTimeout(ctx, 100*time.Second)
		defer cancel()
		found, scanned, err := Scan(sctx, a["cidr"], comms, port)
		if err != nil {
			return fail(err.Error())
		}
		if found == nil {
			found = []Found{}
		}
		stream(out, map[string]any{"found": found, "scanned": scanned})
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"found": strconv.Itoa(len(found)), "scanned": strconv.Itoa(scanned)}}
	})
}

func fail(msg string) *fleetv1.CommandResult {
	return &fleetv1.CommandResult{Error: "failed", Data: map[string]string{"message": trim(msg, 1000)}}
}

func stream(out dispatch.Output, v any) {
	b, _ := json.Marshal(v)
	for len(b) > 0 {
		n := min(len(b), 32<<10)
		out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
		b = b[n:]
	}
}
