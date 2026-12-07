package topology

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"sync"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs
//
//	topology.scan                                   the Report as JSON on stdout
//	guest.install {kind, vmid, url, sha256, token}  the agent inside a Proxmox guest on this node
//	guest.install {kind, vmid, url, sha256, upgrade: true}  upgrade the enrolled agent in it (no token)
//
// guestInstall=false (guest_install: false in agent.yaml) refuses guest.install.
func RegisterCommands(d *dispatch.Dispatcher, s *Scanner, in *Installer, guestInstall bool) {
	d.Register("topology.scan", func(ctx context.Context, _ *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		r := s.Scan(ctx)
		b, _ := json.Marshal(r)
		for len(b) > 0 {
			n := min(len(b), 32<<10)
			out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
			b = b[n:]
		}
		guests, vz := "0", "0"
		if r.Proxmox != nil {
			guests = strconv.Itoa(len(r.Proxmox.Guests))
		}
		if r.Virtualizor != nil {
			vz = strconv.Itoa(len(r.Virtualizor.Guests))
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"virt": r.Virt, "guests": guests, "vz_guests": vz}}
	})

	d.Register("guest.install", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !guestInstall {
			return &fleetv1.CommandResult{Ok: false, Error: "disabled", Data: map[string]string{
				"message": "Installing the agent in guests is turned off on this host (guest_install: false in agent.yaml)."}}
		}
		a := cmd.GetArgs()
		vmid, _ := strconv.Atoi(a["vmid"])
		req := InstallRequest{Kind: a["kind"], VMID: vmid, URL: a["url"], SHA256: a["sha256"], Token: a["token"], Upgrade: a["upgrade"] == "true"}
		stdout, stderr := &streamWriter{out: out, stream: fleetv1.CommandOutput_STREAM_STDOUT}, &streamWriter{out: out, stream: fleetv1.CommandOutput_STREAM_STDERR}
		res, err := in.Install(ctx, req, stdout, stderr)
		if err != nil {
			var ie *InstallError
			if errors.As(err, &ie) {
				return &fleetv1.CommandResult{Ok: false, Error: ie.Code, ExitCode: int32(res.Exit), Data: map[string]string{"message": ie.Msg}}
			}
			return &fleetv1.CommandResult{Ok: false, Error: "install_failed", Data: map[string]string{"message": err.Error()}}
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"already": strconv.FormatBool(res.Already)}}
	})
}

// streamWriter forwards installer output to the panel as it arrives.
type streamWriter struct {
	mu     sync.Mutex
	out    dispatch.Output
	stream fleetv1.CommandOutput_Stream
}

func (w *streamWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for b := p; len(b) > 0; {
		n := min(len(b), 16<<10)
		w.out(w.stream, append([]byte(nil), b[:n]...))
		b = b[n:]
	}
	return len(p), nil
}
