package pve

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func gpuHost(t *testing.T) (*PVE, *fake) {
	t.Helper()
	p, f := newPVE()
	p.Root = t.TempDir()
	dev := filepath.Join(p.Root, "sys/devices/pci0000:00/0000:00:02.0")
	must(t, os.MkdirAll(filepath.Join(dev, "drm/card0"), 0o755))
	must(t, os.MkdirAll(filepath.Join(p.Root, "sys/bus/pci/drivers/i915"), 0o755))
	must(t, os.Symlink(filepath.Join(p.Root, "sys/bus/pci/drivers/i915"), filepath.Join(dev, "driver")))
	must(t, os.WriteFile(filepath.Join(dev, "vendor"), []byte("0x8086\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(dev, "uevent"), []byte("DRIVER=i915\nPCI_SLOT_NAME=0000:00:02.0\n"), 0o644))
	drm := filepath.Join(p.Root, "sys/class/drm/renderD128")
	must(t, os.MkdirAll(drm, 0o755))
	must(t, os.Symlink(dev, filepath.Join(drm, "device")))
	f.answers["hostname"] = "pve2\n"
	f.answers["pvesh get /version"] = `{"version":"8.3.2","release":"8.3"}`
	f.answers["pvesh get /cluster/resources"] = `[{"vmid":200,"type":"lxc","name":"jelly","node":"pve2","status":"running"},{"vmid":201,"type":"lxc","name":"far","node":"pve1","status":"running"},{"vmid":101,"type":"qemu","name":"vm","node":"pve2","status":"running"}]`
	f.answers["pvesh get /nodes/pve2/lxc/200/config"] = `{"hostname":"jelly","dev0":"/dev/net/tun"}`
	f.answers["pvesh get /nodes/pve2/lxc/200/pending"] = `[]`
	f.answers["pct exec 200 -- getent group render"] = "render:x:993:\n"
	return p, f
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestGPUInfo(t *testing.T) {
	p, f := gpuHost(t)
	f.answers["pvesh get /nodes/pve2/lxc/200/config"] = `{"hostname":"jelly","dev1":"/dev/dri/renderD128,gid=993"}`
	info, err := p.GPUInfo(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !info.DevOK || len(info.GPUs) != 1 {
		t.Fatalf("%+v", info)
	}
	g := info.GPUs[0]
	if g.Path != "/dev/dri/renderD128" || g.Driver != "i915" || g.Vendor != "Intel" || !g.VAAPI || g.PCI != "0000:00:02.0" || g.Card != "/dev/dri/card0" {
		t.Fatalf("%+v", g)
	}
	if len(info.Guests) != 1 || info.Guests[0].VMID != 200 || info.Guests[0].Key != "dev1" || info.Guests[0].GID != "993" {
		t.Fatalf("%+v", info.Guests)
	}
}

func TestGPUAttach(t *testing.T) {
	p, f := gpuHost(t)
	var w bytes.Buffer
	msg, err := p.GPUAttach(context.Background(), 200, "/dev/dri/renderD128", false, &w)
	if err != nil {
		t.Fatal(err)
	}
	if !f.called("pvesh set /nodes/pve2/lxc/200/config --output-format json --dev1 /dev/dri/renderD128,gid=993,mode=0660") {
		t.Fatalf("%v", f.calls)
	}
	if !strings.Contains(msg, "jelly now has") {
		t.Fatal(msg)
	}

	// Pending change, restart asked: reboots the container.
	f.answers["pvesh get /nodes/pve2/lxc/200/pending"] = `[{"key":"memory","pending":2048}]`
	f.answers["pvesh create /nodes/pve2/lxc/200/status/reboot"] = `"UPID:pve2:1:2:3:vzreboot:200:root@pam:"`
	f.answers["pvesh get /nodes/pve2/tasks/UPID:pve2:1:2:3:vzreboot:200:root@pam:/status"] = `{"status":"stopped","exitstatus":"OK"}`
	f.answers["pvesh get /nodes/pve2/lxc/200/config"] = `{"hostname":"jelly"}`
	msg, err = p.GPUAttach(context.Background(), 200, "/dev/dri/renderD128", true, &w)
	if err != nil || !f.called("pvesh create /nodes/pve2/lxc/200/status/reboot") || !strings.Contains(msg, "restarted") {
		t.Fatalf("%v %s %v", err, msg, f.calls)
	}
}

func TestGPUAttachRefuses(t *testing.T) {
	p, f := gpuHost(t)
	ctx := context.Background()
	var w bytes.Buffer
	cases := map[string]func() error{
		"vm":        func() error { _, err := p.GPUAttach(ctx, 101, "/dev/dri/renderD128", false, &w); return err },
		"elsewhere": func() error { _, err := p.GPUAttach(ctx, 201, "/dev/dri/renderD128", false, &w); return err },
		"not dri":   func() error { _, err := p.GPUAttach(ctx, 200, "/dev/sda", false, &w); return err },
		"absent":    func() error { _, err := p.GPUAttach(ctx, 200, "/dev/dri/renderD129", false, &w); return err },
	}
	for name, c := range cases {
		if err := c(); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	f.answers["pvesh get /version"] = `{"version":"7.4-3"}`
	if _, err := p.GPUAttach(ctx, 200, "/dev/dri/renderD128", false, &w); err == nil || !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "8.1") {
		t.Fatal(err)
	}
	if f.called("pvesh set") {
		t.Fatal("changed a config it should have refused")
	}
}

func TestGPUDetach(t *testing.T) {
	p, f := gpuHost(t)
	f.answers["pvesh get /nodes/pve2/lxc/200/config"] = `{"hostname":"jelly","dev0":"/dev/net/tun","dev2":"/dev/dri/renderD128,gid=993"}`
	var w bytes.Buffer
	if _, err := p.GPUDetach(context.Background(), 200, "/dev/dri/renderD128", false, &w); err != nil {
		t.Fatal(err)
	}
	if !f.called("pvesh set /nodes/pve2/lxc/200/config --output-format json --delete dev2") {
		t.Fatalf("%v", f.calls)
	}
}
