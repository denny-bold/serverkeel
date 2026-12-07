package pve

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denny-bold/fleet-console/agent/internal/topology"
)

func line(f *fake, prefix string) string {
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return c
		}
	}
	return ""
}

func TestResources(t *testing.T) {
	p, f := newPVE()
	f.answers["hostname"] = "pve1.example.com\n" // a full hostname still means node pve1
	f.answers["pvesh get /nodes --output-format"] = `[{"node":"pve2","status":"online","maxmem":100},{"node":"pve1","status":"online","maxmem":200}]`
	f.answers["pvesh get /version"] = `{"version":"9.3.1"}`
	f.answers["pvesh get /cluster/nextid"] = `"105"`
	f.answers["pvesh get /nodes/pve1/storage"] = `[{"storage":"local","content":"iso,vztmpl,import,backup","active":1},{"storage":"local-lvm","content":"rootdir,images","active":1}]`
	f.answers["pvesh get /nodes/pve1/network"] = `[{"iface":"vmbr1","type":"bridge","active":1},{"iface":"vmbr0","type":"bridge","active":1,"cidr":"10.0.0.2/24"}]`
	f.answers["pvesh get /nodes/pve1/storage/local/content --output-format json --content vztmpl"] = `[{"volid":"local:vztmpl/debian-13-standard_13.1-1_amd64.tar.zst","size":120}]`
	f.answers["pvesh get /nodes/pve1/storage/local/content --output-format json --content iso"] = `[{"volid":"local:iso/ubuntu-24.04.iso","size":3000}]`
	f.answers["pvesh get /nodes/pve1/storage/local/content --output-format json --content import"] = `[{"volid":"local:import/noble.qcow2","size":600}]`
	f.answers["pvesh get /nodes/pve1/aplinfo"] = `[{"template":"debian-13-standard_13.1-1_amd64.tar.zst","os":"debian-13","section":"system"}]`
	f.answers["pvesh get /pools"] = `[{"poolid":"clients"}]`
	r, err := p.Resources(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if r.Node != "pve1" || r.NextID != 105 || r.Version != "9.3.1" || len(r.Nodes) != 2 || r.Nodes[0].Node != "pve1" || r.Bridges[0].Iface != "vmbr0" ||
		len(r.Templates) != 1 || len(r.ISOs) != 1 || len(r.Images) != 1 || len(r.Appliances) != 1 || r.Pools[0] != "clients" {
		t.Fatalf("%+v", r)
	}
	if _, err := p.Resources(context.Background(), "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func ctSpec() CTSpec {
	return CTSpec{Common: Common{Node: "pve1", VMID: 150, Name: "app-01", Cores: 2, MemoryMB: 2048, Start: true, OnBoot: true, Order: 2, Pool: "clients", Tags: []string{"web", "prod"},
		NICs:    []NIC{{Bridge: "vmbr0", IP: "10.0.0.50/24", GW: "10.0.0.1", VLAN: 20, Firewall: true}, {Bridge: "vmbr1", IP: "dhcp"}},
		SSHKeys: []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq1mFLbWbcF8Ge5D7d0bH3o5UuGmRSZx1F2GWWbVkmE denny@laptop"}, Nameserver: "1.1.1.1 9.9.9.9"},
		Template: "local:vztmpl/debian-13-standard_13.1-1_amd64.tar.zst", Storage: "local-lvm", DiskGB: 16, SwapMB: 512, Unprivileged: true, Nesting: true, Keyctl: true,
		Mounts: []Mount{{Storage: "bulk-ct", SizeGB: 100, Path: "/srv/data", Backup: true}, {Host: "/mnt/media", Path: "/media", RO: true}}, Devices: []string{"/dev/dri/renderD128"}}
}

func TestCreateCTAndInstall(t *testing.T) {
	p, f := newPVE()
	f.answers["pvesh create /nodes/pve1/lxc --output-format"] = `"UPID:pve1:0001:create"`
	f.answers["pvesh create /nodes/pve1/lxc/150/status/start"] = `"UPID:pve1:0002:start"`
	f.answers["pvesh get /nodes/pve1/tasks/"] = `{"status":"stopped","exitstatus":"OK"}`
	var installed topology.InstallRequest
	p.GuestInstall = func(_ context.Context, r topology.InstallRequest, _ io.Writer) error { installed = r; return nil }
	s := ctSpec()
	s.Password = "s3cret-pass"
	var out bytes.Buffer
	if err := p.CreateCT(context.Background(), s, &Install{URL: "https://console.test/agent/install.sh", SHA256: strings.Repeat("a", 64), Token: "tok"}, &out); err != nil {
		t.Fatal(err, out.String())
	}
	c := line(f, "pvesh create /nodes/pve1/lxc --output-format")
	for _, want := range []string{"--hostname app-01", "--ostemplate local:vztmpl/debian-13-standard_13.1-1_amd64.tar.zst", "--rootfs local-lvm:16", "--swap 512", "--vmid 150", "--cores 2", "--memory 2048",
		"--nameserver 1.1.1.1 9.9.9.9", "--onboot 1", "--startup order=2", "--pool clients", "--tags web;prod", "--unprivileged 1", "--features nesting=1,keyctl=1",
		"--net0 name=eth0,bridge=vmbr0,ip=10.0.0.50/24,gw=10.0.0.1,tag=20,firewall=1", "--net1 name=eth1,bridge=vmbr1,ip=dhcp",
		"--mp0 bulk-ct:100,mp=/srv/data,backup=1", "--mp1 /mnt/media,mp=/media,ro=1", "--dev0 /dev/dri/renderD128", "--ssh-public-keys ssh-ed25519 ", "--password s3cret-pass"} {
		if !strings.Contains(c, want) {
			t.Errorf("missing %q in %s", want, c)
		}
	}
	if !f.called("pvesh create /nodes/pve1/lxc/150/status/start") || installed.VMID != 150 || installed.Kind != "lxc" || installed.Token != "tok" {
		t.Fatalf("start/install: %v %+v", f.calls, installed)
	}
	// Taken ids and bad input are refused before Proxmox is asked.
	s.VMID = 101
	if err := p.CreateCT(context.Background(), s, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "taken by web") {
		t.Fatal(err)
	}
	for _, mut := range []func(*CTSpec){
		func(s *CTSpec) { s.Name = "Bad_Name" },
		func(s *CTSpec) { s.Template = "local:iso/x.iso" },
		func(s *CTSpec) { s.NICs[0].Bridge = "vmbr0;rm" },
		func(s *CTSpec) { s.Mounts[0].Path = "/srv/../etc" },
		func(s *CTSpec) { s.Devices = []string{"/etc/shadow"} },
		func(s *CTSpec) { s.SSHKeys = []string{"not a key"} },
		func(s *CTSpec) { s.Tags = []string{"Has Space"} },
		func(s *CTSpec) { s.NICs[0].IP = "10.0.0.5" },
	} {
		s := ctSpec()
		s.VMID = 151
		mut(&s)
		if err := p.CreateCT(context.Background(), s, nil, io.Discard); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted %+v: %v", s, err)
		}
	}
}

func TestCreateVMFromCloudImage(t *testing.T) {
	p, f := newPVE()
	p.Root = t.TempDir()
	snip := filepath.Join(p.Root, "srv", "files")
	f.answers["pvesh get /nodes/pve1/storage --output-format json --enabled 1 --content snippets"] = `[{"storage":"files","content":"snippets","active":1}]`
	f.answers["pvesh get /storage/files"] = `{"path":"/srv/files"}`
	f.answers["pvesh create /nodes/pve1/qemu --output-format"] = `"UPID:pve1:0003:create"`
	f.answers["pvesh create /nodes/pve1/qemu/160/status/start"] = `"UPID:pve1:0004:start"`
	f.answers["pvesh get /nodes/pve1/tasks/"] = `{"status":"stopped","exitstatus":"OK"}`
	s := VMSpec{Common: Common{Node: "pve1", VMID: 160, Name: "vm-01", Cores: 4, MemoryMB: 4096, Start: true, NICs: []NIC{{Bridge: "vmbr0", IP: "dhcp", Queues: 4}},
		SSHKeys: []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq1mFLbWbcF8Ge5D7d0bH3o5UuGmRSZx1F2GWWbVkmE denny@laptop"}},
		BIOS: "ovmf", EFIStorage: "ssd-vm", TPM: true, NUMA: true, BalloonMB: 1024, CloudInit: true, CIUser: "denny", GuestAgent: true, Serial: true,
		Disks: []Disk{{Storage: "ssd-vm", SizeGB: 40, Discard: true, IOThread: true, SSD: true, Import: "local:import/noble.qcow2"}, {Storage: "bulk-ct", SizeGB: 200}},
		PCI:   []string{"0000:01:00"}, PCIPrimaryGPU: true, USB: []string{"046d:c52b"}}
	var out bytes.Buffer
	if err := p.CreateVM(context.Background(), s, &Install{URL: "https://console.test/agent/install.sh", SHA256: strings.Repeat("b", 64), Token: "tok-vm"}, &out); err != nil {
		t.Fatal(err, out.String())
	}
	c := line(f, "pvesh create /nodes/pve1/qemu --output-format")
	for _, want := range []string{"--name vm-01", "--ostype l26", "--machine q35", "--bios ovmf", "--cpu host", "--sockets 1", "--scsihw virtio-scsi-single", "--numa 1", "--balloon 1024",
		"--efidisk0 ssd-vm:1,efitype=4m,pre-enrolled-keys=0", "--tpmstate0 ssd-vm:1,version=v2.0",
		"--scsi0 ssd-vm:0,import-from=local:import/noble.qcow2,cache=none,discard=on,iothread=1,ssd=1", "--scsi1 bulk-ct:200,cache=none",
		"--net0 virtio,bridge=vmbr0,queues=4", "--boot order=scsi0", "--agent enabled=1", "--serial0 socket --vga serial0", "--hostpci0 0000:01:00,pcie=1,x-vga=1", "--usb0 host=046d:c52b",
		"--ide0 ssd-vm:cloudinit", "--ciuser denny", "--sshkeys ssh-ed25519%20AAAA", "--ipconfig0 ip=dhcp", "--cicustom vendor=files:snippets/fleet-160.yaml"} {
		if !strings.Contains(c, want) {
			t.Errorf("missing %q in %s", want, c)
		}
	}
	if !f.called("pvesh set /nodes/pve1/qemu/160/resize --disk scsi0 --size 40G") || !f.called("pvesh create /nodes/pve1/qemu/160/status/start") {
		t.Fatalf("resize/start: %v", f.calls)
	}
	b, err := os.ReadFile(filepath.Join(snip, "snippets", "fleet-160.yaml"))
	if err != nil || !strings.Contains(string(b), "qemu-guest-agent") || !strings.Contains(string(b), "FLEET_ENROLL_TOKEN='tok-vm'") || !strings.HasPrefix(string(b), "#cloud-config") {
		t.Fatalf("snippet: %q %v", b, err)
	}
	// Destroy removes the snippet too.
	f.answers["pvesh get /cluster/resources"] = `[{"vmid":160,"type":"qemu","name":"vm-01","node":"pve1","status":"stopped"}]`
	f.answers["pvesh delete /nodes/pve1/qemu/160"] = `"UPID:pve1:0005:destroy"`
	if err := p.Destroy(context.Background(), 160, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line(f, "pvesh delete /nodes/pve1/qemu/160"), "--purge 1 --destroy-unreferenced-disks 1") {
		t.Fatal(f.calls)
	}
	if _, err := os.Stat(filepath.Join(snip, "snippets", "fleet-160.yaml")); !os.IsNotExist(err) {
		t.Fatal("snippet left behind")
	}
}

func TestDownloadsCloneTemplate(t *testing.T) {
	p, f := newPVE()
	f.answers["pvesh create /nodes/pve1/storage/local/download-url"] = `"UPID:pve1:0006:dl"`
	f.answers["pvesh get /nodes/pve1/tasks/"] = `{"status":"stopped","exitstatus":"OK"}`
	if err := p.DownloadURL(context.Background(), "pve1", "local", "import", "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img", "noble.img", strings.Repeat("c", 64), "sha256", io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line(f, "pvesh create /nodes/pve1/storage/local/download-url"), "--content import --url https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img --filename noble.img --checksum "+strings.Repeat("c", 64)+" --checksum-algorithm sha256") {
		t.Fatal(f.calls)
	}
	for _, args := range [][]string{{"iso", "ftp://x/y.iso", "y.iso"}, {"iso", "https://x.test/y.iso", "y.qcow2"}, {"import", "https://u:p@x.test/a.img", "a.img"}, {"rootdir", "https://x.test/a", "a"}} {
		if err := p.DownloadURL(context.Background(), "pve1", "local", args[0], args[1], args[2], "", "", io.Discard); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted %v", args)
		}
	}
	f.answers["pvesh create /nodes/pve1/aplinfo"] = `"UPID:pve1:0007:apl"`
	if err := p.DownloadTemplate(context.Background(), "pve1", "local", "debian-13-standard_13.1-1_amd64.tar.zst", io.Discard); err != nil {
		t.Fatal(err)
	}
	f.answers["pvesh create /nodes/pve1/qemu/9000/clone"] = `"UPID:pve1:0008:clone"`
	if err := p.Clone(context.Background(), 9000, 170, "from-tmpl", false, "", "", "", io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := p.Clone(context.Background(), 101, 171, "copy", false, "", "", "", io.Discard); !errors.Is(err, ErrInvalid) {
		t.Fatal("linked clone of a non-template")
	}
	if err := p.MakeTemplate(context.Background(), 101, io.Discard); !errors.Is(err, ErrInvalid) {
		t.Fatal("running guest can't become a template")
	}
	if err := p.Destroy(context.Background(), 101, io.Discard); !errors.Is(err, ErrInvalid) {
		t.Fatal("running guest can't be destroyed")
	}
}

func TestFixedAddressInUse(t *testing.T) {
	p, f := newPVE()
	p.Root = t.TempDir()
	dir := filepath.Join(p.Root, "etc/pve/nodes/pve2/qemu-server")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// A VM whose address comes from cloud-init; an old snapshot section is ignored.
	_ = os.WriteFile(filepath.Join(dir, "300.conf"), []byte("name: voxwave\nipconfig0: ip=10.10.10.20/24\nnet0: virtio=BC:24:11:1B:2C:BF,bridge=vmbr1\n[snap1]\nipconfig0: ip=10.10.10.40/24\n"), 0o644)
	nic := func(ip string) []NIC { return []NIC{{Bridge: "vmbr1", IP: ip, GW: "10.10.10.1"}} }
	if err := p.addressesFree(context.Background(), nic("10.10.10.20/24")); err == nil || !strings.Contains(err.Error(), "guest 300") {
		t.Fatalf("10.10.10.20 is taken by VM 300: %v", err)
	}
	if err := p.addressesFree(context.Background(), nic("10.10.10.40/24")); err != nil {
		t.Fatalf("only a snapshot had .40: %v", err)
	}
	f.answers["ping -c 1 -W 1 10.10.10.41"] = "1 packets transmitted, 1 received, 0% packet loss"
	if err := p.addressesFree(context.Background(), nic("10.10.10.41/24")); err == nil {
		t.Fatal("an address that answers a ping is taken")
	}
	for _, ip := range []string{"dhcp", "", "manual", "10.10.10.42/24"} {
		if err := p.addressesFree(context.Background(), nic(ip)); err != nil {
			t.Fatalf("%q: %v", ip, err)
		}
	}
}
