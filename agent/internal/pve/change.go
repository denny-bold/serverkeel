package pve

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// Resize is a change to a guest's size. Zero fields stay as they are.
// Disks only grow (Proxmox can't shrink them); GrowGB is added to Disk.
type Resize struct {
	Cores    int    `json:"cores"`
	Sockets  int    `json:"sockets"`
	CPULimit string `json:"cpulimit"` // "0" = no limit, "1.5" = one and a half cores
	MemoryMB int    `json:"memory_mb"`
	Balloon  *int   `json:"balloon_mb"` // VMs: minimum memory with ballooning, 0 = off (nil leaves it)
	SwapMB   *int   `json:"swap_mb"`    // containers (nil leaves it)
	Disk     string `json:"disk"`       // rootfs, mp0, scsi0, virtio1 …
	GrowGB   int    `json:"grow_gb"`
}

var (
	diskRe  = regexp.MustCompile(`^(rootfs|mp\d{1,3}|(scsi|virtio|sata|ide|efidisk|tpmstate)\d{1,2})$`)
	limitRe = regexp.MustCompile(`^\d{1,3}(\.\d{1,2})?$`)
)

func (p *PVE) set(ctx context.Context, path string, args ...string) (string, error) {
	out, err := p.run(ctx, "pvesh", append([]string{"set", path, "--output-format", "json"}, args...)...)
	if err != nil {
		return "", clean(err)
	}
	var s string
	if json.Unmarshal(out, &s) == nil {
		return s, nil
	}
	return strings.TrimSpace(string(out)), nil
}

// ResizeGuest changes cores, memory and swap, then grows one disk. Running
// guests take the change live where Proxmox allows it; the rest applies at the
// next start, and the message says so.
func (p *PVE) ResizeGuest(ctx context.Context, vmid int, r Resize, w io.Writer) (pending bool, err error) {
	g, err := p.find(ctx, vmid)
	if err != nil {
		return false, err
	}
	if g.Template == 1 {
		return false, bad("templates can't be resized; clone it first")
	}
	if r.Cores < 0 || r.Cores > 512 || r.Sockets < 0 || r.Sockets > 16 || r.MemoryMB < 0 || r.MemoryMB > 16<<20 ||
		r.GrowGB < 0 || r.GrowGB > 65536 || r.Balloon != nil && (*r.Balloon < 0 || *r.Balloon > 16<<20) || r.SwapMB != nil && (*r.SwapMB < 0 || *r.SwapMB > 1<<20) {
		return false, bad("size out of range")
	}
	if r.MemoryMB > 0 && r.MemoryMB < 16 {
		return false, bad("at least 16 MB of memory")
	}
	if r.CPULimit != "" && !limitRe.MatchString(r.CPULimit) {
		return false, bad("CPU limit")
	}
	lxc := g.Type == "lxc"
	if lxc && (r.Sockets > 0 || r.Balloon != nil) || !lxc && r.SwapMB != nil {
		return false, bad("sockets and ballooning are for VMs, swap is for containers")
	}
	var a []string
	add := func(k string, v int) {
		if v > 0 {
			a = append(a, "--"+k, strconv.Itoa(v))
		}
	}
	add("cores", r.Cores)
	add("sockets", r.Sockets)
	add("memory", r.MemoryMB)
	if r.CPULimit != "" {
		a = append(a, "--cpulimit", r.CPULimit)
	}
	if r.SwapMB != nil {
		a = append(a, "--swap", strconv.Itoa(*r.SwapMB))
	}
	if r.Balloon != nil {
		if r.MemoryMB > 0 && *r.Balloon > r.MemoryMB {
			return false, bad("ballooning minimum is above the memory")
		}
		a = append(a, "--balloon", strconv.Itoa(*r.Balloon))
	}
	if len(a) > 0 {
		fmt.Fprintf(w, "Setting %s\n", strings.Join(a, " "))
		if _, err := p.set(ctx, base(g)+"/config", a...); err != nil {
			return false, err
		}
	}
	if r.GrowGB > 0 {
		if !diskRe.MatchString(r.Disk) {
			return false, bad("which disk to grow")
		}
		fmt.Fprintf(w, "Growing %s by %d GB\n", r.Disk, r.GrowGB)
		upid, err := p.set(ctx, base(g)+"/resize", "--disk", r.Disk, "--size", "+"+strconv.Itoa(r.GrowGB)+"G")
		if err != nil {
			return false, err
		}
		if err := p.wait(ctx, g.Node, upid, w); err != nil {
			return false, err
		}
	}
	if len(a) == 0 && r.GrowGB == 0 {
		return false, bad("nothing to change")
	}
	if g.Status == "running" && len(a) > 0 {
		var pend []map[string]any
		if p.get(ctx, base(g)+"/pending", &pend) == nil {
			for _, x := range pend {
				if _, ok := x["pending"]; ok {
					pending = true
				}
			}
		}
	}
	return pending, nil
}

// Migrate moves a guest to another node of the cluster. Running VMs move live
// (with their local disks when asked); running containers restart on the new
// node, because containers can't move live.
func (p *PVE) Migrate(ctx context.Context, vmid int, target string, localDisks bool, targetStorage string, w io.Writer) error {
	g, err := p.find(ctx, vmid)
	if err != nil {
		return err
	}
	if !nodeRe.MatchString(target) || targetStorage != "" && !storageRe.MatchString(targetStorage) {
		return bad("target node or storage")
	}
	if target == g.Node {
		return bad("it is on " + target + " already")
	}
	var nodes []struct {
		Node   string `json:"node"`
		Status string `json:"status"`
	}
	if err := p.get(ctx, "/nodes", &nodes); err != nil {
		return err
	}
	found := false
	for _, n := range nodes {
		if n.Node == target {
			if n.Status != "online" {
				return bad(target + " is offline")
			}
			found = true
		}
	}
	if !found {
		return fmt.Errorf("%w: no node %s in this cluster", ErrNotFound, target)
	}
	a := []string{"--target", target}
	running := g.Status == "running"
	if g.Type == "lxc" {
		if running {
			a = append(a, "--restart", "1")
		}
		if targetStorage != "" {
			a = append(a, "--target-storage", targetStorage)
		}
	} else {
		if running {
			a = append(a, "--online", "1")
		}
		if localDisks {
			a = append(a, "--with-local-disks", "1")
		}
		if targetStorage != "" {
			a = append(a, "--targetstorage", targetStorage)
		}
	}
	fmt.Fprintf(w, "Moving %d (%s) from %s to %s\n", vmid, g.Name, g.Node, target)
	upid, err := p.create(ctx, base(g)+"/migrate", a...)
	if err != nil {
		return err
	}
	return p.wait(ctx, g.Node, upid, w)
}
