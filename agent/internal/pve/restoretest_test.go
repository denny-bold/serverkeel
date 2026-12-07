package pve

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func rtPVE(t *testing.T, kind string) (*PVE, *fake) {
	t.Helper()
	p, f := newPVE()
	f.answers["hostname"] = "pve2\n"
	f.answers["pvesh get /nodes/pve2/storage --output-format json --content backup"] = `[{"storage":"pbs","type":"pbs"},{"storage":"local","type":"dir"}]`
	vol := "local:backup/vzdump-lxc-200-2026_11_30-01_00_00.tar.zst"
	newer := "pbs:backup/ct/200/2026-12-01T01:00:00Z"
	if kind == "qemu" {
		vol, newer = "local:backup/vzdump-qemu-101-2026_11_30-01_00_00.vma.zst", "pbs:backup/vm/101/2026-12-01T01:00:00Z"
	}
	id := "200"
	if kind == "qemu" {
		id = "101"
	}
	f.answers["pvesh get /nodes/pve2/storage/local/content"] = `[{"volid":"` + vol + `","size":1000,"ctime":1764464400}]`
	f.answers["pvesh get /nodes/pve2/storage/pbs/content"] = `[{"volid":"` + newer + `","size":2000,"ctime":1764550800}]`
	f.answers["pvesh create /nodes/pve2/"+kind+" "] = `"UPID:pve2:1:2:3:restore:9900:root@pam:"`
	f.answers["pvesh get /nodes/pve2/tasks/"] = `{"status":"stopped","exitstatus":"OK"}`
	if kind == "lxc" {
		f.answers["pvesh get /nodes/pve2/lxc/9900/config"] = `{"hostname":"db","net0":"name=eth0,bridge=vmbr0,hwaddr=AA:BB:CC:00:00:01,ip=dhcp","mp0":"/srv/data,mp=/data","mp1":"local-lvm:vm-9900-disk-1,mp=/var/lib/mysql","dev0":"/dev/ttyUSB0"}`
	} else {
		f.answers["pvesh get /nodes/pve2/qemu/9900/config"] = `{"name":"web","net0":"virtio=AA:BB:CC:00:00:02,bridge=vmbr0","hostpci0":"0000:01:00.0","agent":"1"}`
	}
	f.answers["pvesh set "] = `""`
	f.answers["pvesh create /nodes/pve2/"+kind+"/9900/status/"] = `"UPID:pve2:1:2:3:start:9900:root@pam:"`
	f.answers["pvesh delete /nodes/pve2/"+kind+"/9900"] = `"UPID:pve2:1:2:3:destroy:9900:root@pam:"`
	_ = id
	return p, f
}

func TestRestoreTestContainer(t *testing.T) {
	p, f := rtPVE(t, "lxc")
	f.answers["pct exec 9900 -- sh -c if command"] = "running\n"
	f.answers["pct exec 9900 -- sh -c systemctl is-active 'mariadb'"] = "active\n"
	f.answers["pct exec 9900 -- sh -c (ss"] = ""
	f.hook = func(line string) (string, bool) {
		if strings.HasPrefix(line, "pvesh get /cluster/resources") && f.called("pvesh create /nodes/pve2/lxc ") {
			return `[{"vmid":200,"type":"lxc","name":"db","node":"pve2","status":"running"},{"vmid":9900,"type":"lxc","name":"db","node":"pve2","status":"running"}]`, true
		}
		return "", false
	}
	var log bytes.Buffer
	r, err := p.RestoreTest(context.Background(), RTSpec{VMID: 200, Checks: []RTCheck{{Type: "service", Value: "mariadb"}, {Type: "port", Value: "3306"}}}, &log)
	if err != nil {
		t.Fatal(err)
	}
	// Newest backup (on PBS) picked; restored as a container with new MACs, not started.
	if r.Backup != "pbs:backup/ct/200/2026-12-01T01:00:00Z" || r.Scratch != "9900" {
		t.Fatalf("%+v", r)
	}
	if !f.called("pvesh create /nodes/pve2/lxc --output-format json --vmid 9900 --unique 1 --start 0 --ostemplate pbs:backup/ct/200/2026-12-01T01:00:00Z --restore 1") {
		t.Fatalf("%v", f.calls)
	}
	// Cut off: NIC, device and the bind mount (live data) removed; the volume mount stays.
	var set string
	for _, c := range f.calls {
		if strings.HasPrefix(c, "pvesh set /nodes/pve2/lxc/9900/config") {
			set = c
		}
	}
	if !strings.Contains(set, "--delete dev0,mp0,net0") || strings.Contains(set, "mp1") || !strings.Contains(set, Marker) || !strings.Contains(set, "--onboot 0") {
		t.Fatal(set)
	}
	levels := map[string]string{}
	for _, c := range r.Checks {
		levels[c.Name] = c.Level
	}
	if levels["restores"] != "ok" || levels["isolated"] != "ok" || levels["starts"] != "ok" || levels["boots"] != "ok" || levels["service mariadb"] != "ok" || levels["port 3306"] != "ok" {
		t.Fatalf("%+v", r.Checks)
	}
	if r.Failed() || !r.Cleaned || !f.called("pvesh delete /nodes/pve2/lxc/9900 --output-format json --purge 1 --destroy-unreferenced-disks 1") {
		t.Fatalf("should pass and clean up: %+v", r)
	}
}

func TestRestoreTestVMWithoutNetworkAndCleanupOnFailure(t *testing.T) {
	p, f := rtPVE(t, "qemu")
	f.answers["qm guest exec 9900 --timeout 60 -- sh -c if command"] = `{"exitcode":0,"out-data":"degraded\n","exited":1}`
	f.answers["qm guest exec 9900 --timeout 60 -- sh -c systemctl --failed"] = `{"exitcode":0,"out-data":"cron.service ","exited":1}`
	f.answers["qm guest exec 9900 --timeout 60 -- sh -c c=$(curl"] = `{"exitcode":0,"out-data":"502\n","exited":1}`
	f.hook = func(line string) (string, bool) {
		if !strings.HasPrefix(line, "pvesh get /cluster/resources") {
			return "", false
		}
		if f.called("pvesh create /nodes/pve2/qemu ") {
			return `[{"vmid":101,"type":"qemu","name":"web","node":"pve2","status":"running"},{"vmid":9900,"type":"qemu","name":"web","node":"pve2","status":"running"}]`, true
		}
		return `[{"vmid":101,"type":"qemu","name":"web","node":"pve2","status":"running"}]`, true
	}
	r, err := p.RestoreTest(context.Background(), RTSpec{VMID: 101, Storage: "local-lvm", Checks: []RTCheck{{Type: "http", Value: "http://localhost/health"}}}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if !f.called("pvesh create /nodes/pve2/qemu --output-format json --vmid 9900 --unique 1 --start 0 --archive pbs:backup/vm/101/2026-12-01T01:00:00Z --storage local-lvm") {
		t.Fatalf("%v", f.calls)
	}
	var set string
	for _, c := range f.calls {
		if strings.HasPrefix(c, "pvesh set /nodes/pve2/qemu/9900/config") {
			set = c
		}
	}
	if !strings.Contains(set, "--net0 virtio=AA:BB:CC:00:00:02,bridge=vmbr0,link_down=1") || !strings.Contains(set, "--delete hostpci0") {
		t.Fatal(set)
	}
	levels := map[string]string{}
	for _, c := range r.Checks {
		levels[c.Name] = c.Level + " " + c.Detail
	}
	if !strings.HasPrefix(levels["boots"], "warn") || !strings.Contains(levels["boots"], "cron.service") || !strings.HasPrefix(levels["http://localhost/health"], "fail") {
		t.Fatalf("%+v", r.Checks)
	}
	if !r.Failed() || !r.Cleaned || !f.called("pvesh create /nodes/pve2/qemu/9900/status/stop") || !f.called("pvesh delete /nodes/pve2/qemu/9900 --output-format json --purge 1") {
		t.Fatalf("%+v %v", r, f.calls)
	}
}

func TestRestoreTestRefusals(t *testing.T) {
	p, f := rtPVE(t, "lxc")
	ctx := context.Background()
	for name, s := range map[string]RTSpec{
		"bad http":       {VMID: 200, Checks: []RTCheck{{Type: "http", Value: "http://evil.example.com/"}}},
		"quote in url":   {VMID: 200, Checks: []RTCheck{{Type: "http", Value: "http://localhost/'$(reboot)'"}}},
		"bad service":    {VMID: 200, Checks: []RTCheck{{Type: "service", Value: "x; reboot"}}},
		"bad port":       {VMID: 200, Checks: []RTCheck{{Type: "port", Value: "99999"}}},
		"inside range":   {VMID: 9950},
		"bad storage":    {VMID: 200, Storage: "a b"},
		"foreign backup": {VMID: 200, VolID: "local:backup/vzdump-lxc-300-2026.tar.zst"},
	} {
		if _, err := p.RestoreTest(ctx, s, &bytes.Buffer{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// No free scratch id.
	f.answers["pvesh get /cluster/resources"] = `[{"vmid":200,"type":"lxc","name":"db","node":"pve2"},{"vmid":9900,"type":"lxc","name":"x","node":"pve2"}]`
	if _, err := p.RestoreTest(ctx, RTSpec{VMID: 200, Min: 9900, Max: 9900}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "no free guest id") {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "pvesh create") || strings.HasPrefix(c, "pvesh delete") {
			t.Fatalf("changed something: %s", c)
		}
	}
}

func TestIsolateKeepsVolumeMounts(t *testing.T) {
	set, del := isolate("lxc", map[string]any{"net1": "x", "mp2": "/mnt/nas,mp=/nas", "mp3": "local:vm-1-disk-3,mp=/x", "startup": "order=1"})
	if len(set) != 0 || strings.Join(del, ",") != "mp2,net1,startup" {
		t.Fatal(set, del)
	}
}
