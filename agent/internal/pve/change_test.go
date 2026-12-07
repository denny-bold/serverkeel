package pve

import (
	"context"
	"errors"
	"io"
	"testing"
)

func ip(n int) *int { return &n }

func TestResizeGuest(t *testing.T) {
	p, f := newPVE()
	f.answers["pvesh set /nodes/pve1/qemu/101/resize"] = `"UPID:pve1:1:2:3:resize:101:root@pam:"`
	f.answers["pvesh get /nodes/pve1/tasks/"] = `{"status":"stopped","exitstatus":"OK"}`
	f.answers["pvesh get /nodes/pve1/qemu/101/pending"] = `[{"key":"memory","value":4096,"pending":8192}]`
	pend, err := p.ResizeGuest(context.Background(), 101, Resize{Cores: 6, MemoryMB: 8192, Balloon: ip(2048), Disk: "scsi0", GrowGB: 20}, io.Discard)
	if err != nil || !pend {
		t.Fatal(pend, err, f.calls)
	}
	if c := line(f, "pvesh set /nodes/pve1/qemu/101/config"); c != "pvesh set /nodes/pve1/qemu/101/config --output-format json --cores 6 --memory 8192 --balloon 2048" {
		t.Fatal(c)
	}
	if c := line(f, "pvesh set /nodes/pve1/qemu/101/resize"); c != "pvesh set /nodes/pve1/qemu/101/resize --output-format json --disk scsi0 --size +20G" {
		t.Fatal(c)
	}
	// containers: swap yes, sockets no
	p, f = newPVE()
	if _, err := p.ResizeGuest(context.Background(), 200, Resize{MemoryMB: 2048, SwapMB: ip(0)}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if c := line(f, "pvesh set /nodes/pve2/lxc/200/config"); c != "pvesh set /nodes/pve2/lxc/200/config --output-format json --memory 2048 --swap 0" {
		t.Fatal(c)
	}
	for _, r := range []Resize{{Sockets: 2}, {}, {GrowGB: 5, Disk: "../x"}, {CPULimit: "lots"}} {
		if _, err := p.ResizeGuest(context.Background(), 200, r, io.Discard); !errors.Is(err, ErrInvalid) {
			t.Fatal(r, err)
		}
	}
	if _, err := p.ResizeGuest(context.Background(), 9000, Resize{Cores: 2}, io.Discard); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestMigrate(t *testing.T) {
	p, f := newPVE()
	f.answers["pvesh get /nodes --output-format"] = `[{"node":"pve1","status":"online"},{"node":"pve2","status":"online"},{"node":"pve3","status":"offline"}]`
	f.answers["pvesh create /nodes/pve1/qemu/101/migrate"] = `"UPID:pve1:1:2:3:qmigrate:101:root@pam:"`
	f.answers["pvesh get /nodes/pve1/tasks/"] = `{"status":"stopped","exitstatus":"OK"}`
	if err := p.Migrate(context.Background(), 101, "pve2", true, "local-zfs", io.Discard); err != nil {
		t.Fatal(err)
	}
	if c := line(f, "pvesh create /nodes/pve1/qemu/101/migrate"); c != "pvesh create /nodes/pve1/qemu/101/migrate --output-format json --target pve2 --online 1 --with-local-disks 1 --targetstorage local-zfs" {
		t.Fatal(c)
	}
	if err := p.Migrate(context.Background(), 200, "pve1", false, "", io.Discard); err != nil {
		t.Fatal(err)
	}
	if c := line(f, "pvesh create /nodes/pve2/lxc/200/migrate"); c != "pvesh create /nodes/pve2/lxc/200/migrate --output-format json --target pve1" {
		t.Fatal(c)
	}
	if err := p.Migrate(context.Background(), 101, "pve3", false, "", io.Discard); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := p.Migrate(context.Background(), 101, "pve9", false, "", io.Discard); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := p.Migrate(context.Background(), 101, "pve1", false, "", io.Discard); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}
