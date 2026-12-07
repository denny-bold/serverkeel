package dispatch

import (
	"context"
	"strconv"

	"github.com/denny-bold/fleet-console/agent/internal/buildinfo"
	"github.com/denny-bold/fleet-console/agent/internal/sysinfo"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// Stubbed kinds — wired into the protocol now, implemented in later blocks.
// "exec" is deliberately NOT implemented yet: running arbitrary commands needs
// the panel-side RBAC + audit trail in place first.
var stubKinds = []string{
	"exec",
	"metrics.snapshot",
	"logs.tail",
	"discovery.scan",
}

// RegisterBuiltins installs ping, sysinfo and the not_implemented stubs.
func RegisterBuiltins(d *Dispatcher) {
	d.Register("ping", func(ctx context.Context, cmd *fleetv1.Command, _ Output) *fleetv1.CommandResult {
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"pong": "1", "version": buildinfo.Version}}
	})

	d.Register("sysinfo", func(ctx context.Context, cmd *fleetv1.Command, _ Output) *fleetv1.CommandResult {
		h := sysinfo.ReadHost()
		s := sysinfo.ReadSnapshot()
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{
			"hostname":            h.Hostname,
			"os":                  h.OS,
			"arch":                h.Arch,
			"os_pretty":           h.OSPretty,
			"kernel":              h.Kernel,
			"uptime_s":            strconv.FormatUint(s.UptimeS, 10),
			"load1":               strconv.FormatFloat(s.Load1, 'f', 2, 64),
			"mem_total_bytes":     strconv.FormatUint(s.MemTotalBytes, 10),
			"mem_available_bytes": strconv.FormatUint(s.MemAvailableBytes, 10),
		}}
	})

	for _, k := range stubKinds {
		d.Register(k, func(ctx context.Context, cmd *fleetv1.Command, _ Output) *fleetv1.CommandResult {
			return &fleetv1.CommandResult{Error: "not_implemented"}
		})
	}
}
