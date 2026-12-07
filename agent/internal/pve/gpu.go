package pve

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// GPU is a graphics device on this Proxmox host that containers can use for
// video transcoding (VAAPI / Quick Sync through /dev/dri).
type GPU struct {
	Path   string `json:"path"`             // /dev/dri/renderD128
	Card   string `json:"card,omitempty"`   // /dev/dri/card0
	Driver string `json:"driver,omitempty"` // i915, xe, amdgpu, nvidia
	Vendor string `json:"vendor,omitempty"` // Intel, AMD, NVIDIA
	PCI    string `json:"pci,omitempty"`    // 0000:00:02.0
	VAAPI  bool   `json:"vaapi"`            // usable for VAAPI/QSV in containers
	Note   string `json:"note,omitempty"`
}

// GPUInfo is what the host has and which containers use it.
type GPUInfo struct {
	Node    string     `json:"node"`
	Version string     `json:"pve_version,omitempty"`
	DevOK   bool       `json:"dev_passthrough"` // Proxmox 8.1+ (devN: options)
	GPUs    []GPU      `json:"gpus"`
	Guests  []GPUGuest `json:"guests"`
}

// GPUGuest is a container with a /dev/dri device passed through.
type GPUGuest struct {
	VMID    int    `json:"vmid"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Key     string `json:"key"`  // dev0
	Path    string `json:"path"` // /dev/dri/renderD128
	GID     string `json:"gid,omitempty"`
	Pending bool   `json:"pending,omitempty"` // takes effect at the next restart
}

var (
	renderRe = regexp.MustCompile(`^/dev/dri/renderD(12[89]|1[3-9]\d|2[0-5]\d)$`)
	devKeyRe = regexp.MustCompile(`^dev(\d{1,3})$`)
	gidRe    = regexp.MustCompile(`^\d{1,7}$`)
	pveVerRe = regexp.MustCompile(`^(\d+)\.(\d+)`)
)

// gpuNode is this host's node name; GPU passthrough works on guests here.
func (p *PVE) gpuNode(ctx context.Context) (string, error) {
	n := p.localNode(ctx)
	if !nodeRe.MatchString(n) {
		return "", fmt.Errorf("%w: can't tell which node this is", ErrInvalid)
	}
	return n, nil
}

// hostGPUs reads /sys/class/drm for render nodes.
func (p *PVE) hostGPUs() []GPU {
	sys := filepath.Join(p.root(), "sys/class/drm")
	ents, _ := os.ReadDir(sys)
	var out []GPU
	for _, e := range ents {
		n := e.Name()
		if !strings.HasPrefix(n, "renderD") {
			continue
		}
		g := GPU{Path: "/dev/dri/" + n}
		dev := filepath.Join(sys, n, "device")
		if l, err := os.Readlink(filepath.Join(dev, "driver")); err == nil {
			g.Driver = filepath.Base(l)
		}
		if b, err := os.ReadFile(filepath.Join(dev, "vendor")); err == nil {
			switch strings.TrimSpace(string(b)) {
			case "0x8086":
				g.Vendor = "Intel"
			case "0x1002":
				g.Vendor = "AMD"
			case "0x10de":
				g.Vendor = "NVIDIA"
			default:
				g.Vendor = strings.TrimSpace(string(b))
			}
		}
		if b, err := os.ReadFile(filepath.Join(dev, "uevent")); err == nil {
			for _, ln := range strings.Split(string(b), "\n") {
				if v, ok := strings.CutPrefix(ln, "PCI_SLOT_NAME="); ok {
					g.PCI = strings.TrimSpace(v)
				}
			}
		}
		if cards, _ := filepath.Glob(filepath.Join(dev, "drm", "card*")); len(cards) > 0 {
			g.Card = "/dev/dri/" + filepath.Base(cards[0])
		}
		switch g.Driver {
		case "i915", "xe", "amdgpu", "radeon":
			g.VAAPI = true
		case "nvidia":
			g.Note = "NVIDIA needs the NVIDIA driver and container toolkit inside the guest (NVENC); ServerKeel's GPU option covers Intel and AMD."
		case "":
			g.Note = "no kernel driver loaded for this device"
		default:
			g.Note = "driver " + g.Driver + " may not support VAAPI"
		}
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// GPUInfo lists the host's GPUs, whether this Proxmox can pass devices to
// containers, and which containers on this node already have one.
func (p *PVE) GPUInfo(ctx context.Context) (*GPUInfo, error) {
	node, err := p.gpuNode(ctx)
	if err != nil {
		return nil, err
	}
	info := &GPUInfo{Node: node, GPUs: p.hostGPUs(), Guests: []GPUGuest{}}
	var v struct {
		Version string `json:"version"`
	}
	if p.get(ctx, "/version", &v) == nil {
		info.Version = v.Version
		if m := pveVerRe.FindStringSubmatch(v.Version); m != nil {
			maj, _ := strconv.Atoi(m[1])
			minor, _ := strconv.Atoi(m[2])
			info.DevOK = maj > 8 || (maj == 8 && minor >= 1)
		}
	}
	list, err := p.Guests(ctx)
	if err != nil {
		return nil, err
	}
	for _, g := range list {
		if g.Type != "lxc" || g.Node != node || g.Template == 1 {
			continue
		}
		cfg, pending, err := p.ctConfig(ctx, g)
		if err != nil {
			continue
		}
		for k, val := range cfg {
			if !devKeyRe.MatchString(k) {
				continue
			}
			path, gid := parseDev(val)
			if strings.HasPrefix(path, "/dev/dri/") {
				info.Guests = append(info.Guests, GPUGuest{VMID: g.VMID, Name: g.Name, Status: g.Status, Key: k, Path: path, GID: gid, Pending: pending[k]})
			}
		}
	}
	sort.Slice(info.Guests, func(i, j int) bool {
		if info.Guests[i].VMID != info.Guests[j].VMID {
			return info.Guests[i].VMID < info.Guests[j].VMID
		}
		return info.Guests[i].Key < info.Guests[j].Key
	})
	return info, nil
}

// ctConfig reads a container's config; pending marks keys that change at the next restart.
func (p *PVE) ctConfig(ctx context.Context, g Guest) (map[string]string, map[string]bool, error) {
	var raw map[string]any
	if err := p.get(ctx, base(g)+"/config", &raw); err != nil {
		return nil, nil, err
	}
	cfg := map[string]string{}
	for k, v := range raw {
		if s, ok := v.(string); ok {
			cfg[k] = s
		}
	}
	pending := map[string]bool{}
	var pend []struct {
		Key     string `json:"key"`
		Pending any    `json:"pending"`
		Delete  int    `json:"delete"`
	}
	if p.get(ctx, base(g)+"/pending", &pend) == nil {
		for _, x := range pend {
			if x.Pending != nil || x.Delete == 1 {
				pending[x.Key] = true
				if s, ok := x.Pending.(string); ok && x.Delete != 1 {
					cfg[x.Key] = s
				}
			}
		}
	}
	return cfg, pending, nil
}

func parseDev(v string) (path, gid string) {
	parts := strings.Split(v, ",")
	path = parts[0]
	for _, p := range parts[1:] {
		if g, ok := strings.CutPrefix(p, "gid="); ok {
			gid = g
		}
		if pp, ok := strings.CutPrefix(p, "path="); ok {
			path = pp
		}
	}
	return path, gid
}

// GPUAttach passes a render device to a container on this node, owned by the
// container's render group so apps in it (Jellyfin, Plex…) can use it.
// It reports whether the change waits for a restart.
func (p *PVE) GPUAttach(ctx context.Context, vmid int, device string, restart bool, w io.Writer) (string, error) {
	if !renderRe.MatchString(device) {
		return "", fmt.Errorf("%w: pick a render device like /dev/dri/renderD128", ErrInvalid)
	}
	found := false
	for _, g := range p.hostGPUs() {
		if g.Path == device {
			found = true
		}
	}
	if !found {
		return "", fmt.Errorf("%w: %s isn't on this host", ErrNotFound, device)
	}
	g, err := p.localCT(ctx, vmid)
	if err != nil {
		return "", err
	}
	info, err := p.GPUInfo(ctx)
	if err != nil {
		return "", err
	}
	if !info.DevOK {
		return "", fmt.Errorf("%w: passing devices to containers needs Proxmox VE 8.1 or newer (this is %s)", ErrInvalid, info.Version)
	}
	cfg, _, err := p.ctConfig(ctx, g)
	if err != nil {
		return "", err
	}
	used := map[int]bool{}
	for k, v := range cfg {
		if m := devKeyRe.FindStringSubmatch(k); m != nil {
			n, _ := strconv.Atoi(m[1])
			used[n] = true
			if path, _ := parseDev(v); path == device {
				return "", fmt.Errorf("%w: %s already has %s (%s)", ErrInvalid, g.Name, device, k)
			}
		}
	}
	slot := 0
	for used[slot] {
		slot++
	}
	gid := p.ctRenderGID(ctx, g)
	key := "dev" + strconv.Itoa(slot)
	fmt.Fprintf(w, "Giving %s (%d) %s as %s, group id %s\n", g.Name, g.VMID, device, key, gid)
	if _, err := p.set(ctx, base(g)+"/config", "--"+key, device+",gid="+gid+",mode=0660"); err != nil {
		return "", err
	}
	return p.applyCT(ctx, g, restart, w, fmt.Sprintf("%s now has %s.", g.Name, device))
}

// GPUDetach removes a /dev/dri device from a container.
func (p *PVE) GPUDetach(ctx context.Context, vmid int, device string, restart bool, w io.Writer) (string, error) {
	if !strings.HasPrefix(device, "/dev/dri/") || strings.Contains(device, "..") {
		return "", fmt.Errorf("%w: not a /dev/dri device", ErrInvalid)
	}
	g, err := p.localCT(ctx, vmid)
	if err != nil {
		return "", err
	}
	cfg, _, err := p.ctConfig(ctx, g)
	if err != nil {
		return "", err
	}
	var keys []string
	for k, v := range cfg {
		if devKeyRe.MatchString(k) {
			if path, _ := parseDev(v); path == device {
				keys = append(keys, k)
			}
		}
	}
	if len(keys) == 0 {
		return "", fmt.Errorf("%w: %s doesn't have %s", ErrNotFound, g.Name, device)
	}
	sort.Strings(keys)
	fmt.Fprintf(w, "Removing %s from %s (%s)\n", device, g.Name, strings.Join(keys, ", "))
	if _, err := p.set(ctx, base(g)+"/config", "--delete", strings.Join(keys, ",")); err != nil {
		return "", err
	}
	return p.applyCT(ctx, g, restart, w, fmt.Sprintf("%s no longer has %s.", g.Name, device))
}

func (p *PVE) localCT(ctx context.Context, vmid int) (Guest, error) {
	g, err := p.find(ctx, vmid)
	if err != nil {
		return Guest{}, err
	}
	if g.Type != "lxc" {
		return Guest{}, fmt.Errorf("%w: %d is a VM; GPU passthrough here is for containers (VMs need PCI passthrough with IOMMU, set up in Proxmox)", ErrInvalid, vmid)
	}
	node, err := p.gpuNode(ctx)
	if err != nil {
		return Guest{}, err
	}
	if g.Node != node {
		return Guest{}, fmt.Errorf("%w: %s runs on node %s; use the agent on that node (the GPU is local to it)", ErrInvalid, g.Name, g.Node)
	}
	return g, nil
}

// ctRenderGID is the render (or video) group's id inside a running
// container; 104 (Debian and Ubuntu's render group) when it can't be read.
func (p *PVE) ctRenderGID(ctx context.Context, g Guest) string {
	if g.Status == "running" {
		for _, grp := range []string{"render", "video"} {
			out, err := p.run(ctx, "pct", "exec", strconv.Itoa(g.VMID), "--", "getent", "group", grp)
			if err != nil {
				continue
			}
			f := strings.Split(strings.TrimSpace(string(out)), ":")
			if len(f) >= 3 && gidRe.MatchString(f[2]) {
				return f[2]
			}
		}
	}
	return "104"
}

func (p *PVE) applyCT(ctx context.Context, g Guest, restart bool, w io.Writer, done string) (string, error) {
	if g.Status != "running" {
		return done + " It applies when the container starts.", nil
	}
	_, pending, err := p.ctConfig(ctx, g)
	if err == nil && len(pending) == 0 {
		return done, nil // hot-plugged
	}
	if !restart {
		return done + " Restart the container to apply it.", nil
	}
	fmt.Fprintf(w, "Restarting %s\n", g.Name)
	upid, err := p.create(ctx, base(g)+"/status/reboot")
	if err != nil {
		return "", err
	}
	if err := p.wait(ctx, g.Node, upid, w); err != nil {
		return "", err
	}
	return done + " The container restarted.", nil
}
