package pve

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs the Proxmox commands. proxmox: false in agent.yaml refuses them.
//
//	pve.guests  pve.detail {vmid}  pve.action {vmid, action}
//	pve.snapshot {vmid, name, description, vmstate}  pve.rollback {vmid, name}  pve.snapshot_delete {vmid, name}
//	pve.backup {vmid, storage, mode, notes, protect}  pve.backup_delete {volid}
//	pve.resources {node}  pve.template_download {node, storage, template}
//	pve.download {node, storage, content, url, filename, checksum, algo}
//	pve.create_ct / pve.create_vm {spec (JSON), password, install_url, install_sha256, install_token}
//	pve.resize {vmid, spec (JSON Resize)}  pve.migrate {vmid, target, local_disks, target_storage}
//	pve.clone {vmid, newid, name, full, target, storage, pool}  pve.make_template {vmid}  pve.destroy {vmid}
//	pve.gpu_info  pve.gpu_attach {vmid, device, restart}  pve.gpu_detach {vmid, device, restart}
func RegisterCommands(d *dispatch.Dispatcher, p *PVE, enabled bool) {
	reg := func(kind string, h func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult) {
		d.Register(kind, func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
			if !enabled {
				return fail("disabled", "Proxmox management is turned off on this server (proxmox: false in agent.yaml).")
			}
			if !p.Available() {
				return fail("unsupported", "This isn't a Proxmox VE host (no pvesh).")
			}
			return h(ctx, cmd.GetArgs(), out)
		})
	}
	vmid := func(a map[string]string) int { n, _ := strconv.Atoi(a["vmid"]); return n }

	reg("pve.guests", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		g, err := p.Guests(ctx)
		if err != nil {
			return failErr(err)
		}
		if g == nil {
			g = []Guest{}
		}
		emit(out, g)
		return ok(map[string]string{"count": strconv.Itoa(len(g))})
	})
	reg("pve.gpu_info", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		info, err := p.GPUInfo(ctx)
		if err != nil {
			return failErr(err)
		}
		emit(out, info)
		return ok(map[string]string{"gpus": strconv.Itoa(len(info.GPUs))})
	})
	for _, kind := range []string{"pve.gpu_attach", "pve.gpu_detach"} {
		reg(kind, func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
			w := newLines(out)
			do := p.GPUAttach
			if kind == "pve.gpu_detach" {
				do = p.GPUDetach
			}
			msg, err := do(ctx, vmid(a), a["device"], a["restart"] == "true", w)
			w.Flush()
			if err != nil {
				return failErr(err)
			}
			return ok(map[string]string{"message": msg})
		})
	}
	reg("pve.detail", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		d, err := p.Detail(ctx, vmid(a))
		if err != nil {
			return failErr(err)
		}
		emit(out, d)
		return ok(nil)
	})
	reg("pve.action", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := newLines(out)
		upid, err := p.Action(ctx, vmid(a), a["action"], w)
		w.Flush()
		if err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"upid": upid})
	})
	reg("pve.snapshot", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := newLines(out)
		defer w.Flush()
		return result(p.TakeSnapshot(ctx, vmid(a), a["name"], a["description"], a["vmstate"] == "true", w))
	})
	reg("pve.rollback", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := newLines(out)
		defer w.Flush()
		return result(p.Rollback(ctx, vmid(a), a["name"], w))
	})
	reg("pve.snapshot_delete", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := newLines(out)
		defer w.Flush()
		return result(p.DeleteSnapshot(ctx, vmid(a), a["name"], w))
	})
	reg("pve.backup", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := newLines(out)
		defer w.Flush()
		return result(p.RunBackup(ctx, vmid(a), a["storage"], a["mode"], a["notes"], a["protect"] == "true", w))
	})
	reg("pve.backup_delete", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(p.DeleteBackup(ctx, a["volid"]))
	})
	reg("pve.resources", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		r, err := p.Resources(ctx, a["node"])
		if err != nil {
			return failErr(err)
		}
		emit(out, r)
		return ok(map[string]string{"node": r.Node, "nextid": strconv.Itoa(r.NextID)})
	})
	reg("pve.template_download", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := newLines(out)
		defer w.Flush()
		return result(p.DownloadTemplate(ctx, a["node"], a["storage"], a["template"], w))
	})
	reg("pve.download", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := newLines(out)
		defer w.Flush()
		return result(p.DownloadURL(ctx, a["node"], a["storage"], a["content"], a["url"], a["filename"], a["checksum"], a["algo"], w))
	})
	install := func(a map[string]string) *Install {
		if a["install_token"] == "" {
			return nil
		}
		return &Install{URL: a["install_url"], SHA256: a["install_sha256"], Token: a["install_token"]}
	}
	reg("pve.create_ct", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		var s CTSpec
		if err := json.Unmarshal([]byte(a["spec"]), &s); err != nil {
			return fail("invalid", "bad container spec")
		}
		s.Password = a["password"]
		w := newLines(out)
		defer w.Flush()
		if err := p.CreateCT(ctx, s, install(a), w); err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"vmid": strconv.Itoa(s.VMID), "node": s.Node})
	})
	reg("pve.create_vm", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		var s VMSpec
		if err := json.Unmarshal([]byte(a["spec"]), &s); err != nil {
			return fail("invalid", "bad VM spec")
		}
		s.Password = a["password"]
		w := newLines(out)
		defer w.Flush()
		if err := p.CreateVM(ctx, s, install(a), w); err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"vmid": strconv.Itoa(s.VMID), "node": s.Node})
	})
	reg("pve.clone", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		newid, _ := strconv.Atoi(a["newid"])
		w := newLines(out)
		defer w.Flush()
		return result(p.Clone(ctx, vmid(a), newid, a["name"], a["full"] == "true", a["target"], a["storage"], a["pool"], w))
	})
	reg("pve.resize", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		var r Resize
		if err := json.Unmarshal([]byte(a["spec"]), &r); err != nil {
			return fail("invalid", "bad resize spec")
		}
		w := newLines(out)
		defer w.Flush()
		pending, err := p.ResizeGuest(ctx, vmid(a), r, w)
		if err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"pending": strconv.FormatBool(pending)})
	})
	reg("pve.migrate", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := newLines(out)
		defer w.Flush()
		return result(p.Migrate(ctx, vmid(a), a["target"], a["local_disks"] == "true", a["target_storage"], w))
	})
	reg("pve.make_template", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := newLines(out)
		defer w.Flush()
		return result(p.MakeTemplate(ctx, vmid(a), w))
	})
	reg("pve.destroy", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := newLines(out)
		defer w.Flush()
		return result(p.Destroy(ctx, vmid(a), w))
	})
}

// lines streams task log lines as command output, a few at a time.
type lines struct {
	out  dispatch.Output
	buf  []byte
	last time.Time
}

func newLines(out dispatch.Output) *lines { return &lines{out: out, last: time.Now()} }

func (w *lines) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	if len(w.buf) > 4096 || time.Since(w.last) > time.Second {
		w.Flush()
	}
	return len(p), nil
}

func (w *lines) Flush() {
	for len(w.buf) > 0 {
		n := min(len(w.buf), 32<<10)
		w.out(fleetv1.CommandOutput_STREAM_STDOUT, append([]byte(nil), w.buf[:n]...))
		w.buf = w.buf[n:]
	}
	w.last = time.Now()
}

func emit(out dispatch.Output, v any) {
	b, _ := json.Marshal(v)
	for len(b) > 0 {
		n := min(len(b), 32<<10)
		out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
		b = b[n:]
	}
}

func ok(data map[string]string) *fleetv1.CommandResult {
	if data == nil {
		data = map[string]string{}
	}
	return &fleetv1.CommandResult{Ok: true, Data: data}
}

func result(err error) *fleetv1.CommandResult {
	if err != nil {
		return failErr(err)
	}
	return ok(nil)
}

func fail(code, msg string) *fleetv1.CommandResult {
	return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": msg}}
}

func failErr(err error) *fleetv1.CommandResult {
	code := "failed"
	for _, e := range []error{ErrInvalid, ErrNotFound, ErrNoPVE} {
		if errors.Is(err, e) {
			code = e.Error()
		}
	}
	return fail(code, strings.TrimPrefix(err.Error(), code+": "))
}
