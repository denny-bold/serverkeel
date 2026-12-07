// Package topology reports where this machine sits: bare metal, a VM or a
// container (with the DMI system UUID a Proxmox host knows its VMs by), and,
// on a Proxmox VE or Virtualizor host, the guests it runs. The panel imports
// those guests, matches them to enrolled machines and draws hosts as frames
// around them.
package topology

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Report struct {
	Virt        string       `json:"virt"`              // none | kvm | vmware | hyperv | xen | lxc | docker | other
	Vendor      string       `json:"vendor,omitempty"`  // DMI sys_vendor
	Product     string       `json:"product,omitempty"` // DMI product_name
	UUID        string       `json:"uuid,omitempty"`    // DMI product_uuid, lowercase
	Hostname    string       `json:"hostname"`
	Proxmox     *Proxmox     `json:"proxmox,omitempty"`
	Virtualizor *Virtualizor `json:"virtualizor,omitempty"`
	Listening   []int        `json:"listening"` // TCP ports listening on a non-loopback address
}

type Proxmox struct {
	Node    string  `json:"node"`
	Cluster string  `json:"cluster,omitempty"`
	Guests  []Guest `json:"guests"`
}

type Guest struct {
	VMID       int      `json:"vmid"`
	Type       string   `json:"type"` // qemu | lxc
	Name       string   `json:"name"`
	Node       string   `json:"node"`
	UUID       string   `json:"uuid,omitempty"`     // qemu smbios1 uuid
	Hostname   string   `json:"hostname,omitempty"` // lxc
	Status     string   `json:"status,omitempty"`   // running | stopped | paused (from pvesh, when available)
	Cores      int      `json:"cores,omitempty"`
	MemoryMB   int      `json:"memory_mb,omitempty"`
	DiskGB     int      `json:"disk_gb,omitempty"`
	OSType     string   `json:"ostype,omitempty"`      // l26, win11, debian, ubuntu, ...
	GuestAgent bool     `json:"guest_agent,omitempty"` // qemu: QEMU guest agent enabled in the config
	IPs        []string `json:"ips,omitempty"`         // live addresses first, then the configured ones
	Tags       []string `json:"tags,omitempty"`
	UptimeS    int64    `json:"uptime_s,omitempty"`
	Template   bool     `json:"template,omitempty"`
}

// Exec runs a helper (qm, lxc-info, virsh) and returns its stdout.
type Exec func(ctx context.Context, name string, args ...string) ([]byte, error)

type Scanner struct {
	Root string // "/" in production; a fixture tree in tests
	// Pvesh lists guests with status and sizes; nil runs the real pvesh when it exists.
	Pvesh func(ctx context.Context) ([]byte, error)
	// Exec runs qm / lxc-info / virsh; nil runs the real binary when it exists.
	Exec Exec
	// Virtualizor admin API overrides (agent.yaml). Empty: read the master's own
	// key from /usr/local/virtualizor/universal.php and call https://127.0.0.1:4085.
	VzKey, VzPass, VzURL string
	// VzHTTP fetches an admin API URL; nil uses a real HTTPS client.
	VzHTTP func(ctx context.Context, url string) ([]byte, error)
}

func (s *Scanner) path(p string) string { return filepath.Join(s.root(), p) }

func (s *Scanner) root() string {
	if s.Root == "" {
		return "/"
	}
	return s.Root
}

func (s *Scanner) fixture() bool { return s.Root != "" && s.Root != "/" }

func (s *Scanner) read(p string) string {
	b, err := os.ReadFile(s.path(p))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (s *Scanner) exec(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if s.Exec != nil {
		return s.Exec(ctx, name, args...)
	}
	if s.fixture() {
		return nil, os.ErrNotExist // fixture trees never touch the real host
	}
	if _, err := exec.LookPath(name); err != nil {
		return nil, err
	}
	return exec.CommandContext(ctx, name, args...).Output()
}

func (s *Scanner) Scan(ctx context.Context) Report {
	r := Report{Hostname: s.read("etc/hostname")}
	if r.Hostname == "" {
		r.Hostname, _ = os.Hostname()
	}
	r.Vendor = s.read("sys/class/dmi/id/sys_vendor")
	r.Product = s.read("sys/class/dmi/id/product_name")
	r.UUID = strings.ToLower(s.read("sys/class/dmi/id/product_uuid"))
	r.Virt = s.virt(r.Vendor, r.Product)
	if r.Virt == "lxc" || r.Virt == "docker" {
		r.UUID, r.Vendor, r.Product = "", "", "" // the host's DMI shows through; it is not ours
	}
	if px := s.proxmox(ctx); px != nil {
		r.Proxmox = px
	}
	if vz := s.virtualizor(ctx); vz != nil {
		r.Virtualizor = vz
	}
	r.Listening = s.listening()
	return r
}

func (s *Scanner) virt(vendor, product string) string {
	if c := s.read("run/systemd/container"); c != "" {
		return norm(c)
	}
	if env := s.read("proc/1/environ"); env != "" {
		for _, kv := range strings.Split(env, "\x00") {
			if v, ok := strings.CutPrefix(kv, "container="); ok && v != "" {
				return norm(v)
			}
		}
	}
	if _, err := os.Stat(s.path(".dockerenv")); err == nil {
		return "docker"
	}
	v := strings.ToLower(vendor + " " + product)
	switch {
	case strings.Contains(v, "qemu") || strings.Contains(v, "kvm") || strings.Contains(v, "standard pc") || strings.Contains(v, "proxmox"):
		return "kvm"
	case strings.Contains(v, "vmware"):
		return "vmware"
	case strings.Contains(v, "microsoft") && strings.Contains(v, "virtual"):
		return "hyperv"
	case strings.Contains(v, "xen"):
		return "xen"
	case strings.Contains(v, "virtualbox") || strings.Contains(v, "innotek"):
		return "other"
	case strings.Contains(s.read("proc/cpuinfo"), " hypervisor"):
		return "other"
	}
	return "none"
}

func norm(c string) string {
	switch c = strings.ToLower(strings.TrimSpace(c)); c {
	case "lxc", "lxc-libvirt":
		return "lxc"
	case "docker", "podman", "oci":
		return "docker"
	}
	return "other"
}

// proxmox reads guest configs from the cluster filesystem. Only the main
// section of each config counts; [snapshot] sections are skipped. pvesh adds
// status, sizes and tags; running guests on this node add live addresses.
func (s *Scanner) proxmox(ctx context.Context) *Proxmox {
	nodes, _ := filepath.Glob(s.path("etc/pve/nodes/*"))
	if len(nodes) == 0 {
		return nil
	}
	px := &Proxmox{Node: s.read("etc/hostname"), Guests: []Guest{}}
	if m := s.read("etc/pve/.members"); m != "" {
		var mem struct {
			Nodename string `json:"nodename"`
			Cluster  struct {
				Name string `json:"name"`
			} `json:"cluster"`
		}
		if json.Unmarshal([]byte(m), &mem) == nil {
			if mem.Nodename != "" {
				px.Node = mem.Nodename
			}
			px.Cluster = mem.Cluster.Name
		}
	}
	dhcp := map[int]bool{} // lxc guests whose address comes from DHCP
	for _, n := range nodes {
		node := filepath.Base(n)
		for _, kind := range []string{"qemu-server", "lxc"} {
			files, _ := filepath.Glob(filepath.Join(n, kind, "*.conf"))
			for _, f := range files {
				id, err := strconv.Atoi(strings.TrimSuffix(filepath.Base(f), ".conf"))
				if err != nil {
					continue
				}
				g := Guest{VMID: id, Node: node, Type: map[string]string{"qemu-server": "qemu", "lxc": "lxc"}[kind]}
				conf := mainSection(f)
				g.Name = conf["name"]
				g.Hostname = conf["hostname"]
				if g.Name == "" {
					g.Name = g.Hostname
				}
				if g.Name == "" {
					g.Name = strconv.Itoa(id)
				}
				for _, part := range strings.Split(conf["smbios1"], ",") {
					if v, ok := strings.CutPrefix(part, "uuid="); ok {
						g.UUID = strings.ToLower(v)
					}
				}
				g.Cores, _ = strconv.Atoi(conf["cores"])
				if g.Cores > 0 {
					if sockets, _ := strconv.Atoi(conf["sockets"]); sockets > 1 {
						g.Cores *= sockets
					}
				}
				g.MemoryMB, _ = strconv.Atoi(conf["memory"])
				g.Template = conf["template"] == "1"
				g.OSType = conf["ostype"]
				g.Tags = splitTags(conf["tags"])
				if g.Type == "qemu" {
					g.GuestAgent = agentEnabled(conf["agent"])
				}
				var isDHCP bool
				g.IPs, isDHCP = configIPs(g.Type, conf)
				if isDHCP && g.Type == "lxc" {
					dhcp[id] = true
				}
				px.Guests = append(px.Guests, g)
			}
		}
	}
	if rows := s.resources(ctx); rows != nil {
		for i := range px.Guests {
			g := &px.Guests[i]
			r, ok := rows[g.VMID]
			if !ok {
				continue
			}
			g.Status = r.Status
			if r.MaxDisk > 0 {
				g.DiskGB = int((r.MaxDisk + 1<<29) >> 30) // round to the nearest GiB
			}
			if g.MemoryMB == 0 && r.MaxMem > 0 {
				g.MemoryMB = int(r.MaxMem >> 20)
			}
			if g.Cores == 0 && r.MaxCPU > 0 {
				g.Cores = int(r.MaxCPU)
			}
			if len(g.Tags) == 0 {
				g.Tags = splitTags(r.Tags)
			}
			g.UptimeS = r.Uptime
		}
	}
	sort.Slice(px.Guests, func(i, j int) bool { return px.Guests[i].VMID < px.Guests[j].VMID })
	if len(px.Guests) > 500 {
		px.Guests = px.Guests[:500]
	}
	s.liveAddresses(ctx, px, dhcp)
	return px
}

type pveRow struct {
	VMID    int     `json:"vmid"`
	Status  string  `json:"status"`
	MaxDisk int64   `json:"maxdisk"`
	MaxMem  int64   `json:"maxmem"`
	MaxCPU  float64 `json:"maxcpu"`
	Uptime  int64   `json:"uptime"`
	Tags    string  `json:"tags"`
}

func (s *Scanner) resources(ctx context.Context) map[int]pveRow {
	run := s.Pvesh
	if run == nil {
		if s.fixture() {
			return nil
		}
		if _, err := exec.LookPath("pvesh"); err != nil {
			return nil
		}
		run = func(ctx context.Context) ([]byte, error) {
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			return exec.CommandContext(ctx, "pvesh", "get", "/cluster/resources", "--type", "vm", "--output-format", "json").Output()
		}
	}
	out, err := run(ctx)
	if err != nil {
		return nil
	}
	var rows []pveRow
	if json.Unmarshal(out, &rows) != nil {
		return nil
	}
	m := map[int]pveRow{}
	for _, r := range rows {
		m[r.VMID] = r
	}
	return m
}

// liveAddresses asks running guests on this node for their addresses: VMs
// through the QEMU guest agent, DHCP containers through lxc-info. Bounded so a
// hung guest agent cannot hold up the report.
func (s *Scanner) liveAddresses(ctx context.Context, px *Proxmox, dhcp map[int]bool) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i := range px.Guests {
		g := &px.Guests[i]
		if g.Node != px.Node || g.Status != "running" || g.Template {
			continue
		}
		if !(g.Type == "qemu" && g.GuestAgent) && !(g.Type == "lxc" && dhcp[g.VMID]) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			var live []string
			id := strconv.Itoa(g.VMID)
			if g.Type == "qemu" {
				if out, err := s.exec(ctx, 5*time.Second, "qm", "guest", "cmd", id, "network-get-interfaces"); err == nil {
					live = agentIPs(out)
				}
			} else if out, err := s.exec(ctx, 5*time.Second, "lxc-info", "-n", id, "-iH"); err == nil {
				for _, l := range strings.Fields(string(out)) {
					if usableIP(l) {
						live = append(live, l)
					}
				}
			}
			g.IPs = mergeIPs(live, g.IPs)
		}()
	}
	wg.Wait()
}

// configIPs reads static addresses: lxc netN ip=/ip6=, qemu ipconfigN (cloud-init).
func configIPs(kind string, conf map[string]string) (ips []string, dhcp bool) {
	prefix := "net"
	if kind == "qemu" {
		prefix = "ipconfig"
	}
	keys := make([]string, 0)
	for k := range conf {
		if n, ok := strings.CutPrefix(k, prefix); ok {
			if _, err := strconv.Atoi(n); err == nil {
				keys = append(keys, k)
			}
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, part := range strings.Split(conf[k], ",") {
			key, v, ok := strings.Cut(part, "=")
			if !ok || (key != "ip" && key != "ip6") {
				continue
			}
			switch v {
			case "dhcp", "auto", "manual":
				dhcp = true
				continue
			}
			v, _, _ = strings.Cut(v, "/")
			if usableIP(v) {
				ips = append(ips, v)
			}
		}
	}
	return mergeIPs(nil, ips), dhcp
}

// agentIPs parses `qm guest cmd <id> network-get-interfaces`.
func agentIPs(out []byte) []string {
	var ifs []struct {
		Name string `json:"name"`
		IPs  []struct {
			Addr string `json:"ip-address"`
		} `json:"ip-addresses"`
	}
	if json.Unmarshal(out, &ifs) != nil {
		return nil
	}
	var ips []string
	for _, i := range ifs {
		n := strings.ToLower(i.Name)
		if n == "lo" || strings.HasPrefix(n, "docker") || strings.HasPrefix(n, "br-") || strings.HasPrefix(n, "veth") ||
			strings.HasPrefix(n, "virbr") || strings.HasPrefix(n, "cni") || strings.HasPrefix(n, "flannel") || strings.Contains(n, "loopback") {
			continue
		}
		for _, a := range i.IPs {
			if usableIP(a.Addr) {
				ips = append(ips, a.Addr)
			}
		}
	}
	return ips
}

func usableIP(v string) bool {
	ip := net.ParseIP(strings.TrimSpace(v))
	return ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !ip.IsMulticast()
}

func mergeIPs(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range [][]string{a, b} {
		for _, v := range list {
			ip := net.ParseIP(strings.TrimSpace(v))
			if ip == nil {
				continue
			}
			s := ip.String()
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	if len(out) > 16 {
		out = out[:16]
	}
	return out
}

func agentEnabled(v string) bool {
	if v == "" {
		return false
	}
	for i, part := range strings.Split(v, ",") {
		k, val, ok := strings.Cut(part, "=")
		if !ok && i == 0 {
			return k == "1"
		}
		if k == "enabled" {
			return val == "1"
		}
	}
	return false
}

func splitTags(v string) []string {
	var out []string
	for _, t := range strings.FieldsFunc(v, func(r rune) bool { return r == ';' || r == ',' || r == ' ' }) {
		if t != "" && len(out) < 20 {
			out = append(out, t)
		}
	}
	return out
}

func mainSection(path string) map[string]string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			break
		}
		if k, v, ok := strings.Cut(line, ":"); ok && !strings.HasPrefix(line, "#") {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

// listening returns TCP ports bound to a non-loopback address.
func (s *Scanner) listening() []int {
	seen := map[int]bool{}
	for _, f := range []string{"proc/net/tcp", "proc/net/tcp6"} {
		for i, line := range strings.Split(s.read(f), "\n") {
			fs := strings.Fields(line)
			if i == 0 || len(fs) < 4 || fs[3] != "0A" {
				continue
			}
			addr, port, ok := strings.Cut(fs[1], ":")
			if !ok || strings.HasSuffix(addr, "7F") && len(addr) == 8 || addr == "00000000000000000000000001000000" {
				continue // 127.x.x.x, ::1
			}
			if p, err := strconv.ParseUint(port, 16, 16); err == nil {
				seen[int(p)] = true
			}
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}
