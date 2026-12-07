package topology

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func put(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestProxmoxHost(t *testing.T) {
	root := t.TempDir()
	put(t, root, "etc/hostname", "pve1\n")
	put(t, root, "sys/class/dmi/id/sys_vendor", "Supermicro\n")
	put(t, root, "sys/class/dmi/id/product_name", "SYS-5019\n")
	put(t, root, "sys/class/dmi/id/product_uuid", "00000000-AAAA-BBBB-CCCC-0000000000FF\n")
	put(t, root, "etc/pve/.members", `{"nodename":"pve1","version":4,"cluster":{"name":"bold","version":2,"nodes":2,"quorate":1}}`)
	put(t, root, "etc/pve/nodes/pve1/qemu-server/101.conf", "boot: order=scsi0\ncores: 4\nmemory: 8192\nname: web-01\nsmbios1: uuid=6F1A2B3C-0000-4000-8000-ABCDEF012345\n\n[snap1]\nname: old-name\n")
	put(t, root, "etc/pve/nodes/pve1/lxc/200.conf", "hostname: db-01\nmemory: 4096\ncores: 2\n")
	put(t, root, "etc/pve/nodes/pve2/qemu-server/300.conf", "name: tmpl\ntemplate: 1\n")
	put(t, root, "proc/net/tcp", "hdr\n 0: 00000000:20FB 00000000:0000 0A 0\n 1: 0100007F:0019 00000000:0000 0A 0\n 2: 0500000A:01BB 0600000A:C000 01 0\n")
	s := &Scanner{Root: root, Pvesh: func(context.Context) ([]byte, error) {
		return []byte(`[{"vmid":101,"status":"running"},{"vmid":200,"status":"stopped"}]`), nil
	}}
	r := s.Scan(context.Background())
	if r.Virt != "none" || r.UUID != "00000000-aaaa-bbbb-cccc-0000000000ff" || r.Hostname != "pve1" {
		t.Fatalf("%+v", r)
	}
	if r.Proxmox == nil || r.Proxmox.Node != "pve1" || r.Proxmox.Cluster != "bold" || len(r.Proxmox.Guests) != 3 {
		t.Fatalf("%+v", r.Proxmox)
	}
	g := r.Proxmox.Guests
	if g[0].Name != "web-01" || g[0].UUID != "6f1a2b3c-0000-4000-8000-abcdef012345" || g[0].Status != "running" || g[0].Cores != 4 || g[0].MemoryMB != 8192 {
		t.Fatalf("qemu %+v", g[0])
	}
	if g[1].Type != "lxc" || g[1].Hostname != "db-01" || g[1].Name != "db-01" || g[1].Status != "stopped" {
		t.Fatalf("lxc %+v", g[1])
	}
	if g[2].Node != "pve2" || !g[2].Template {
		t.Fatalf("other node %+v", g[2])
	}
	if len(r.Listening) != 1 || r.Listening[0] != 8443 {
		t.Fatalf("listening %v", r.Listening)
	}
}

func TestGuestsKnowWhatTheyAre(t *testing.T) {
	vm := t.TempDir()
	put(t, vm, "etc/hostname", "web-01")
	put(t, vm, "sys/class/dmi/id/sys_vendor", "QEMU")
	put(t, vm, "sys/class/dmi/id/product_name", "Standard PC (Q35 + ICH9, 2009)")
	put(t, vm, "sys/class/dmi/id/product_uuid", "6F1A2B3C-0000-4000-8000-ABCDEF012345")
	if r := (&Scanner{Root: vm}).Scan(context.Background()); r.Virt != "kvm" || r.UUID != "6f1a2b3c-0000-4000-8000-abcdef012345" || r.Proxmox != nil {
		t.Fatalf("vm %+v", r)
	}
	ct := t.TempDir()
	put(t, ct, "etc/hostname", "db-01")
	put(t, ct, "run/systemd/container", "lxc\n")
	put(t, ct, "sys/class/dmi/id/product_uuid", "00000000-aaaa-bbbb-cccc-0000000000ff") // the host's, shows through
	if r := (&Scanner{Root: ct}).Scan(context.Background()); r.Virt != "lxc" || r.UUID != "" {
		t.Fatalf("lxc %+v", r)
	}
}
