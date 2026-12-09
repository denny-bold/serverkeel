package topology

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// Real output from a Proxmox 9 node (z840), trimmed.
const pveResources = `[{"disk":5524422656,"id":"lxc/200","maxcpu":4,"maxdisk":68719476736,"maxmem":8589934592,"name":"serverkeel-console","node":"pve2","status":"running","template":0,"type":"lxc","uptime":51179,"vmid":200},
{"id":"qemu/300","maxcpu":16,"maxdisk":214748364800,"maxmem":34359738368,"name":"voxwave","node":"pve2","status":"running","tags":"prod;voxwave","template":0,"type":"qemu","uptime":42842,"vmid":300},
{"id":"lxc/201","maxcpu":1,"maxdisk":8589934592,"maxmem":536870912,"name":"dhcp-ct","node":"pve2","status":"running","template":0,"type":"lxc","uptime":10,"vmid":201},
{"id":"qemu/400","maxcpu":2,"maxdisk":34359738368,"maxmem":2147483648,"name":"other-node","node":"pve3","status":"running","template":0,"type":"qemu","uptime":10,"vmid":400}]`

const qmInterfaces = `[{"name":"lo","ip-addresses":[{"ip-address":"127.0.0.1","ip-address-type":"ipv4","prefix":8}]},
{"name":"eth0","ip-addresses":[{"ip-address":"10.10.10.20","ip-address-type":"ipv4","prefix":24},{"ip-address":"fe80::be24:11ff:fe1b:2cbf","ip-address-type":"ipv6","prefix":64}]},
{"name":"eth1","ip-addresses":[{"ip-address":"47.22.57.118","ip-address-type":"ipv4","prefix":27}]},
{"name":"docker0","ip-addresses":[{"ip-address":"172.17.0.1","ip-address-type":"ipv4","prefix":16}]}]`

func pveTree(t *testing.T) string {
	root := t.TempDir()
	put(t, root, "etc/hostname", "pve2\n")
	put(t, root, "etc/pve/.members", `{"nodename":"pve2","version":4}`)
	put(t, root, "etc/pve/nodes/pve2/lxc/200.conf", "#ServerKeel console\narch: amd64\ncores: 4\nhostname: serverkeel-console\nmemory: 8192\n"+
		"net0: name=eth0,bridge=vmbr1,gw=10.10.10.1,hwaddr=BC:24:11:25:FE:96,ip=10.10.10.10/24,type=veth\nostype: debian\n")
	put(t, root, "etc/pve/nodes/pve2/lxc/201.conf", "hostname: dhcp-ct\nnet0: name=eth0,bridge=vmbr0,ip=dhcp,ip6=auto,type=veth\n")
	put(t, root, "etc/pve/nodes/pve2/qemu-server/300.conf", "agent: enabled=1,fstrim_cloned_disks=1\ncores: 8\nsockets: 2\nipconfig0: ip=10.10.10.20/24\n"+
		"ipconfig1: ip=47.22.57.118/27,gw=47.22.57.97\nmemory: 32768\nname: voxwave\nostype: l26\nsmbios1: uuid=ABED8010-BCF4-4FD6-BFB7-922818E370BE\n"+
		"tags: prod;voxwave\n\n[snap]\nname: old\nipconfig0: ip=10.9.9.9/24\n")
	put(t, root, "etc/pve/nodes/pve3/qemu-server/400.conf", "agent: 1\nname: other-node\n")
	return root
}

func TestProxmoxGuestDetails(t *testing.T) {
	var calls []string
	var callsMu sync.Mutex
	s := &Scanner{Root: pveTree(t),
		Pvesh: func(context.Context) ([]byte, error) { return []byte(pveResources), nil },
		Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
			// The scanner runs guest lookups concurrently.
			callsMu.Lock()
			calls = append(calls, name+" "+strings.Join(args, " "))
			callsMu.Unlock()
			switch {
			case name == "qm" && args[2] == "300":
				return []byte(qmInterfaces), nil
			case name == "lxc-info" && args[1] == "201":
				return []byte("192.168.1.50\n172.17.0.1\nfe80::1\n"), nil
			}
			return nil, errors.New("unexpected")
		}}
	px := s.Scan(context.Background()).Proxmox
	if px == nil || len(px.Guests) != 4 {
		t.Fatalf("%+v", px)
	}
	ct, dhcp, vm, far := px.Guests[0], px.Guests[1], px.Guests[2], px.Guests[3]
	if ct.Status != "running" || ct.DiskGB != 64 || ct.OSType != "debian" || strings.Join(ct.IPs, ",") != "10.10.10.10" || ct.UptimeS != 51179 {
		t.Fatalf("ct %+v", ct)
	}
	if strings.Join(dhcp.IPs, ",") != "192.168.1.50,172.17.0.1" || dhcp.MemoryMB != 512 || dhcp.Cores != 1 {
		t.Fatalf("dhcp ct %+v", dhcp)
	}
	if !vm.GuestAgent || vm.Cores != 16 || vm.DiskGB != 200 || strings.Join(vm.Tags, ",") != "prod,voxwave" ||
		strings.Join(vm.IPs, ",") != "10.10.10.20,47.22.57.118" || vm.UUID != "abed8010-bcf4-4fd6-bfb7-922818e370be" {
		t.Fatalf("vm %+v", vm)
	}
	if far.Node != "pve3" || !far.GuestAgent || len(far.IPs) != 0 {
		t.Fatalf("guest on another node is not asked: %+v", far)
	}
	if len(calls) != 2 {
		t.Fatalf("only this node's running guests are asked: %v", calls)
	}
}

func TestAgentFlag(t *testing.T) {
	for v, want := range map[string]bool{"1": true, "0": false, "enabled=1,fstrim_cloned_disks=1": true, "enabled=0": false, "": false, "fstrim_cloned_disks=1": false} {
		if agentEnabled(v) != want {
			t.Errorf("agent: %q", v)
		}
	}
}

const universalMaster = `<?php
$globals['path'] = '/usr/local/virtualizor';
$globals['slave'] = 0;
$globals['masterip'] = '';
$globals['key'] = 'lf6klmphhpyrxqacmuebs2ioxlzrc37g';
$globals['pass'] = 'ti3thxss38v8jj6cybhwdc1xvghyetob';
$globals['kernel'] = 'kvm';
`

const vzPage = `{"title":"Virtual Servers","vs":{
"3332":{"vpsid":"3332","vps_name":"v1983","uuid":"xpkbf3m6uzkcdqfr","virt":"kvm","hostname":"web.example.com","ram":"2048","cores":"2","space":"40","os_name":"ubuntu-24.04-x86_64","server_name":"node-a","email":"a@example.com","ips":{"11":"203.0.113.7"},"suspended":"0","status":1},
"3333":{"vpsid":"3333","vps_name":"v1984","virt":"kvm","hostname":"db.example.com","ram":"4096","cores":"4","space":"80","server_name":"node-b","ips":[],"suspended":"1"}}}`

func TestVirtualizorMasterUsesItsOwnKey(t *testing.T) {
	root := t.TempDir()
	put(t, root, "etc/hostname", "vz-master")
	put(t, root, "usr/local/virtualizor/universal.php", universalMaster)
	var asked []string
	s := &Scanner{Root: root,
		VzHTTP: func(_ context.Context, raw string) ([]byte, error) {
			asked = append(asked, raw)
			return []byte(vzPage), nil
		},
		Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name != "virsh" {
				return nil, errors.New("no")
			}
			if args[0] == "list" {
				return []byte("v1983\n\n"), nil
			}
			return []byte("Id:             3\nName:           v1983\nUUID:           1B4E28BA-2FA1-11D2-883F-0016D3CCA427\nState:          running\nCPU(s):         2\nMax memory:     2097152 KiB\n"), nil
		}}
	vz := s.Scan(context.Background()).Virtualizor
	if vz == nil || vz.Role != "master" || vz.Source != "api" || vz.Kernel != "kvm" || len(vz.Guests) != 2 {
		t.Fatalf("%+v", vz)
	}
	u, _ := url.Parse(asked[0])
	if u.Host != "127.0.0.1:4085" || u.Query().Get("adminapikey") != "lf6klmphhpyrxqacmuebs2ioxlzrc37g" || u.Query().Get("act") != "vs" {
		t.Fatalf("asked %s", asked[0])
	}
	a, b := vz.Guests[0], vz.Guests[1]
	if a.VPSID != 3332 || a.Name != "v1983" || a.MemoryMB != 2048 || a.DiskGB != 40 || a.Server != "node-a" || a.User != "a@example.com" ||
		strings.Join(a.IPs, ",") != "203.0.113.7" || !a.Local || a.UUID != "1b4e28ba-2fa1-11d2-883f-0016d3cca427" || a.Status != "running" {
		t.Fatalf("a %+v", a)
	}
	if b.Status != "suspended" || b.Local || b.UUID != "" {
		t.Fatalf("b %+v", b)
	}
}

func TestVirtualizorSlaveFallsBackToLibvirt(t *testing.T) {
	root := t.TempDir()
	put(t, root, "usr/local/virtualizor/universal.php", strings.NewReplacer("'slave'] = 0", "'slave'] = 1", "'masterip'] = ''", "'masterip'] = '198.51.100.1'").Replace(universalMaster))
	s := &Scanner{Root: root,
		VzHTTP: func(context.Context, string) ([]byte, error) {
			t.Fatal("a slave without a configured key must not call the API")
			return nil, nil
		},
		Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if args[0] == "list" {
				return []byte("v2001\n"), nil
			}
			return []byte("UUID: aaaaaaaa-0000-4000-8000-000000000001\nState: shut off\nCPU(s): 1\nMax memory: 1048576 KiB\n"), nil
		}}
	vz := s.Scan(context.Background()).Virtualizor
	if vz.Role != "slave" || vz.Master != "198.51.100.1" || vz.Source != "local" || len(vz.Guests) != 1 {
		t.Fatalf("%+v", vz)
	}
	if g := vz.Guests[0]; g.Name != "v2001" || g.Status != "stopped" || g.MemoryMB != 1024 || !g.Local {
		t.Fatalf("%+v", g)
	}
}

func TestVirtualizorAPIErrorKeepsKeyOut(t *testing.T) {
	root := t.TempDir()
	put(t, root, "usr/local/virtualizor/universal.php", universalMaster)
	s := &Scanner{Root: root, VzHTTP: func(context.Context, string) ([]byte, error) {
		return []byte(`{"error":["Invalid API Key"]}`), nil
	}}
	vz := s.Scan(context.Background()).Virtualizor
	if vz.Source != "local" || !strings.Contains(vz.Error, "Invalid API Key") || strings.Contains(vz.Error, "lf6k") {
		t.Fatalf("%+v", vz)
	}
}

type fakeRun struct {
	calls  [][]string
	status string
	exit   int
	stdout string
}

func (f *fakeRun) run(_ context.Context, stdout, _ io.Writer, name string, args ...string) (int, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if len(args) > 0 && args[0] == "status" {
		_, _ = io.WriteString(stdout, f.status)
		return 0, nil
	}
	if len(args) > 1 && args[0] == "agent" {
		return 0, nil
	}
	_, _ = io.WriteString(stdout, f.stdout)
	return f.exit, nil
}

func goodRequest(kind string, vmid int) InstallRequest {
	return InstallRequest{Kind: kind, VMID: vmid, URL: "https://console.serverkeel.com/agent/install.sh",
		SHA256: strings.Repeat("ab", 32), Token: "fe1.eyJ0aWQiOiJ4In0.abcdefghijklmnopqrstuvwx"}
}

func TestGuestInstallInContainer(t *testing.T) {
	root := pveTree(t)
	f := &fakeRun{status: "status: running\n", stdout: "Enrolled.\n"}
	in := &Installer{PveRoot: root + "/etc/pve/nodes/pve2", Run: f.run}
	var out bytes.Buffer
	res, err := in.Install(context.Background(), goodRequest("lxc", 200), &out, io.Discard)
	if err != nil || res.Already {
		t.Fatal(res, err)
	}
	last := f.calls[len(f.calls)-1]
	if strings.Join(last[:5], " ") != "pct exec 200 -- sh" || !strings.Contains(last[6], "FLEET_ENROLL_TOKEN='fe1.") || !strings.Contains(last[6], "sha256sum -c") {
		t.Fatalf("%q", last)
	}
	if out.String() != "Enrolled.\n" {
		t.Fatalf("output %q", out.String())
	}

	f.exit = alreadyEnrolled
	if res, err := in.Install(context.Background(), goodRequest("lxc", 200), io.Discard, io.Discard); err != nil || !res.Already {
		t.Fatal("already enrolled is not an error", res, err)
	}
	f.status = "status: stopped\n"
	if _, err := in.Install(context.Background(), goodRequest("lxc", 200), io.Discard, io.Discard); err == nil || err.(*InstallError).Code != "not_running" {
		t.Fatal(err)
	}
}

func TestGuestInstallInVM(t *testing.T) {
	root := pveTree(t)
	f := &fakeRun{status: "status: running\n", stdout: `{"exitcode":0,"exited":1,"out-data":"Fleet agent installed\n"}`}
	in := &Installer{PveRoot: root + "/etc/pve/nodes/pve2", Run: f.run}
	var out bytes.Buffer
	if _, err := in.Install(context.Background(), goodRequest("qemu", 300), &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	last := f.calls[len(f.calls)-1]
	if strings.Join(last[:7], " ") != "qm guest exec 300 --timeout 590 --" || out.String() != "Fleet agent installed\n" {
		t.Fatalf("%q %q", last, out.String())
	}
	f.stdout = `{"exitcode":7,"exited":1,"err-data":"curl: (7) Failed to connect"}`
	if res, err := in.Install(context.Background(), goodRequest("qemu", 300), io.Discard, io.Discard); err == nil || res.Exit != 7 {
		t.Fatal(res, err)
	}
	put(t, root, "etc/pve/nodes/pve2/qemu-server/301.conf", "name: no-agent\n")
	if _, err := in.Install(context.Background(), goodRequest("qemu", 301), io.Discard, io.Discard); err == nil || err.(*InstallError).Code != "no_guest_agent" {
		t.Fatal(err)
	}
	if _, err := in.Install(context.Background(), goodRequest("qemu", 999), io.Discard, io.Discard); err == nil || err.(*InstallError).Code != "guest_not_found" {
		t.Fatal(err)
	}
}

func TestGuestInstallRejectsAnythingElse(t *testing.T) {
	in := &Installer{PveRoot: t.TempDir(), Run: func(context.Context, io.Writer, io.Writer, string, ...string) (int, error) {
		t.Fatal("nothing may run for a bad request")
		return 0, nil
	}}
	bad := []func(*InstallRequest){
		func(r *InstallRequest) { r.Kind = "kvm" },
		func(r *InstallRequest) { r.VMID = 5 },
		func(r *InstallRequest) { r.URL = "https://evil.example/x.sh" },
		func(r *InstallRequest) { r.URL = "https://a.example/agent/install.sh';rm -rf /;'" },
		func(r *InstallRequest) { r.URL = "https://user:pw@a.example/agent/install.sh" },
		func(r *InstallRequest) { r.URL = "file:///agent/install.sh" },
		func(r *InstallRequest) { r.SHA256 = "abc" },
		func(r *InstallRequest) { r.Token = "fe1.a'b.c" },
	}
	for i, mut := range bad {
		r := goodRequest("lxc", 200)
		mut(&r)
		if _, err := in.Install(context.Background(), r, io.Discard, io.Discard); err == nil || err.(*InstallError).Code != "invalid" {
			t.Errorf("case %d: %v", i, err)
		}
	}
}

func TestGuestUpgradeInContainer(t *testing.T) {
	root := pveTree(t)
	f := &fakeRun{status: "status: running\n", stdout: "already enrolled — upgrade only\n"}
	in := &Installer{PveRoot: root + "/etc/pve/nodes/pve2", Run: f.run}
	req := goodRequest("lxc", 200)
	req.Token, req.Upgrade = "", true
	if _, err := in.Install(context.Background(), req, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	script := f.calls[len(f.calls)-1][6]
	if strings.Contains(script, "FLEET_ENROLL_TOKEN") || !strings.Contains(script, "[ ! -s /var/lib/fleet-agent/identity.json ]") || !strings.Contains(script, "sha256sum -c") {
		t.Fatalf("%s", script)
	}
	f.exit = notEnrolled
	if _, err := in.Install(context.Background(), req, io.Discard, io.Discard); err == nil || err.(*InstallError).Code != "not_enrolled" {
		t.Fatal(err)
	}
	req.Token = "fe1.eyJ0aWQiOiJ4In0.abcdefghijklmnopqrstuvwx"
	if _, err := in.Install(context.Background(), req, io.Discard, io.Discard); err == nil || err.(*InstallError).Code != "invalid" {
		t.Fatal("upgrade with a token accepted")
	}
}
