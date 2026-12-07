package pve

// Creating guests: what a node offers (storages, bridges, templates, ISOs,
// cloud images, pools, next free id), downloads (CT templates from the
// Proxmox catalog, ISOs/templates/cloud images by URL), container and VM
// creation with the full set of common options, clones, templates and
// destroy. After a container starts the agent can be installed in it right
// away; a VM from a cloud image gets it through cloud-init (vendor data).

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/denny-bold/fleet-console/agent/internal/topology"
)

// Node is one cluster node with its load.
type Node struct {
	Node   string  `json:"node"`
	Status string  `json:"status"`
	CPU    float64 `json:"cpu"`
	MaxCPU float64 `json:"maxcpu"`
	Mem    int64   `json:"mem"`
	MaxMem int64   `json:"maxmem"`
	Disk   int64   `json:"disk"`
	Max    int64   `json:"maxdisk"`
}

// NodeStorage is a storage with its content types.
type NodeStorage struct {
	Storage string `json:"storage"`
	Type    string `json:"type"`
	Content string `json:"content"`
	Avail   int64  `json:"avail"`
	Total   int64  `json:"total"`
	Active  int    `json:"active"`
	Shared  int    `json:"shared"`
}

// Volume is a file on a storage (template, ISO, cloud image).
type Volume struct {
	VolID string `json:"volid"`
	Size  int64  `json:"size"`
	Time  int64  `json:"ctime,omitempty"`
}

// Bridge is a network a guest can be plugged into.
type Bridge struct {
	Iface   string `json:"iface"`
	Type    string `json:"type"`
	Active  int    `json:"active"`
	CIDR    string `json:"cidr,omitempty"`
	Comment string `json:"comments,omitempty"`
	VLAN    int    `json:"bridge_vlan_aware,omitempty"`
}

// Appliance is a container template in the Proxmox catalog.
type Appliance struct {
	Template    string `json:"template"`
	Package     string `json:"package"`
	OS          string `json:"os"`
	Version     string `json:"version"`
	Section     string `json:"section"`
	Description string `json:"headline"`
}

// Resources is what the create wizard needs from one node.
type Resources struct {
	Node       string            `json:"node"`
	Nodes      []Node            `json:"nodes"`
	Storages   []NodeStorage     `json:"storages"`
	Bridges    []Bridge          `json:"bridges"`
	Templates  []Volume          `json:"templates"`
	ISOs       []Volume          `json:"isos"`
	Images     []Volume          `json:"images"` // cloud images (content "import")
	Appliances []Appliance       `json:"appliances"`
	Pools      []string          `json:"pools"`
	NextID     int               `json:"nextid"`
	Version    string            `json:"version"`
	Errors     map[string]string `json:"errors,omitempty"`
}

// localNode is this host's Proxmox node name: the short hostname, also on
// hosts whose hostname is a full name such as pve1.example.com.
func (p *PVE) localNode(ctx context.Context) string {
	out, err := p.run(ctx, "hostname")
	if err != nil {
		return ""
	}
	name, _, _ := strings.Cut(strings.TrimSpace(string(out)), ".")
	return name
}

// Resources lists what a node offers (the local node when node is "").
func (p *PVE) Resources(ctx context.Context, node string) (*Resources, error) {
	if !p.Available() {
		return nil, fmt.Errorf("%w: this isn't a Proxmox VE host", ErrNoPVE)
	}
	r := &Resources{Nodes: []Node{}, Storages: []NodeStorage{}, Bridges: []Bridge{}, Templates: []Volume{}, ISOs: []Volume{}, Images: []Volume{}, Appliances: []Appliance{}, Pools: []string{}, Errors: map[string]string{}}
	if err := p.get(ctx, "/nodes", &r.Nodes); err != nil {
		return nil, err
	}
	sort.Slice(r.Nodes, func(i, j int) bool { return r.Nodes[i].Node < r.Nodes[j].Node })
	if node == "" {
		node = p.localNode(ctx)
	}
	found := false
	for _, n := range r.Nodes {
		if n.Node == node {
			found = true
		}
	}
	if !found || !nodeRe.MatchString(node) {
		return nil, fmt.Errorf("%w: no node %q", ErrNotFound, node)
	}
	r.Node = node
	var ver struct {
		Version string `json:"version"`
	}
	if p.get(ctx, "/version", &ver) == nil {
		r.Version = ver.Version
	}
	var next json.Number
	if out, err := p.run(ctx, "pvesh", "get", "/cluster/nextid", "--output-format", "json"); err == nil {
		s := strings.Trim(strings.TrimSpace(string(out)), `"`)
		next = json.Number(s)
	}
	if n, err := next.Int64(); err == nil {
		r.NextID = int(n)
	}
	if err := p.get(ctx, "/nodes/"+node+"/storage", &r.Storages, "--enabled", "1"); err != nil {
		r.Errors["storages"] = err.Error()
	}
	if err := p.get(ctx, "/nodes/"+node+"/network", &r.Bridges, "--type", "any_bridge"); err != nil {
		r.Errors["bridges"] = err.Error()
	}
	sort.Slice(r.Bridges, func(i, j int) bool { return r.Bridges[i].Iface < r.Bridges[j].Iface })
	for _, st := range r.Storages {
		if st.Active == 0 || !storageRe.MatchString(st.Storage) {
			continue
		}
		for content, into := range map[string]*[]Volume{"vztmpl": &r.Templates, "iso": &r.ISOs, "import": &r.Images} {
			if !hasContent(st.Content, content) {
				continue
			}
			var vs []Volume
			if err := p.get(ctx, "/nodes/"+node+"/storage/"+st.Storage+"/content", &vs, "--content", content); err != nil {
				r.Errors[content+":"+st.Storage] = err.Error()
				continue
			}
			*into = append(*into, vs...)
		}
	}
	for _, l := range []*[]Volume{&r.Templates, &r.ISOs, &r.Images} {
		sort.Slice(*l, func(i, j int) bool { return (*l)[i].VolID < (*l)[j].VolID })
	}
	if err := p.get(ctx, "/nodes/"+node+"/aplinfo", &r.Appliances); err != nil {
		r.Errors["catalog"] = err.Error()
	}
	sort.Slice(r.Appliances, func(i, j int) bool { return r.Appliances[i].Template < r.Appliances[j].Template })
	var pools []struct {
		PoolID string `json:"poolid"`
	}
	if p.get(ctx, "/pools", &pools) == nil {
		for _, x := range pools {
			r.Pools = append(r.Pools, x.PoolID)
		}
	}
	if len(r.Errors) == 0 {
		r.Errors = nil
	}
	return r, nil
}

func hasContent(list, c string) bool {
	for _, x := range strings.Split(list, ",") {
		if strings.TrimSpace(x) == c {
			return true
		}
	}
	return false
}

var (
	templateRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,200}\.tar\.(gz|xz|zst)$`)
	fileRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,200}$`)
	urlRe      = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9._~/%+:=&?@-]*$`)
	sumRe      = regexp.MustCompile(`^[0-9a-fA-F]{32,128}$`)
	hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	tagRe      = regexp.MustCompile(`^[a-z0-9_][a-z0-9_.+-]{0,39}$`)
	poolRe     = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,40}$`)
	ifaceRe    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,20}$`)
	cidrRe     = regexp.MustCompile(`^(dhcp|manual|(\d{1,3}\.){3}\d{1,3}/\d{1,2})$`)
	cidr6Re    = regexp.MustCompile(`^(dhcp|auto|manual|[0-9a-fA-F:]+/\d{1,3})$`)
	ipRe       = regexp.MustCompile(`^[0-9a-fA-F:.]{2,45}$`)
	mpPathRe   = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,200}$`)
	devRe      = regexp.MustCompile(`^/dev/[A-Za-z0-9/_.-]{1,80}$`)
	pciRe      = regexp.MustCompile(`^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}(\.[0-7])?$|^[0-9a-fA-F]{2}:[0-9a-fA-F]{2}(\.[0-7])?$`)
	usbRe      = regexp.MustCompile(`^[0-9a-fA-F]{4}:[0-9a-fA-F]{4}$`)
	sshKeyRe   = regexp.MustCompile(`^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com) [A-Za-z0-9+/=]{20,1000}[A-Za-z0-9+/=]*( [^\n\r]{0,200})?$`)
	ostypeRe   = regexp.MustCompile(`^(l26|l24|win11|win10|win8|win7|w2k8|w2k|wxp|wvista|solaris|other)$`)
	cpuTypeRe  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,40}$`)
)

// DownloadTemplate fetches a container template from the Proxmox catalog.
func (p *PVE) DownloadTemplate(ctx context.Context, node, storage, template string, w io.Writer) error {
	if !nodeRe.MatchString(node) || !storageRe.MatchString(storage) || !templateRe.MatchString(template) {
		return fmt.Errorf("%w: node, storage or template", ErrInvalid)
	}
	upid, err := p.create(ctx, "/nodes/"+node+"/aplinfo", "--storage", storage, "--template", template)
	if err != nil {
		return err
	}
	return p.wait(ctx, node, upid, w)
}

// DownloadURL has the node fetch an ISO, a container template or a cloud image.
func (p *PVE) DownloadURL(ctx context.Context, node, storage, content, rawURL, filename, checksum, algo string, w io.Writer) error {
	if !nodeRe.MatchString(node) || !storageRe.MatchString(storage) {
		return fmt.Errorf("%w: node or storage", ErrInvalid)
	}
	u, err := url.Parse(rawURL)
	if err != nil || !urlRe.MatchString(rawURL) || u.User != nil {
		return fmt.Errorf("%w: the address is http(s)://host/path", ErrInvalid)
	}
	if !fileRe.MatchString(filename) {
		return fmt.Errorf("%w: file name", ErrInvalid)
	}
	ok := map[string][]string{"iso": {".iso", ".img"}, "vztmpl": {".tar.gz", ".tar.xz", ".tar.zst"}, "import": {".qcow2", ".img", ".raw", ".vmdk"}}[content]
	if ok == nil {
		return fmt.Errorf("%w: content is iso, vztmpl or import", ErrInvalid)
	}
	match := false
	for _, ext := range ok {
		match = match || strings.HasSuffix(strings.ToLower(filename), ext)
	}
	if !match {
		return fmt.Errorf("%w: a %s file ends in %s", ErrInvalid, content, strings.Join(ok, ", "))
	}
	args := []string{"--content", content, "--url", rawURL, "--filename", filename}
	if checksum != "" {
		if !sumRe.MatchString(checksum) || !map[string]bool{"md5": true, "sha1": true, "sha224": true, "sha256": true, "sha384": true, "sha512": true}[algo] {
			return fmt.Errorf("%w: checksum", ErrInvalid)
		}
		args = append(args, "--checksum", strings.ToLower(checksum), "--checksum-algorithm", algo)
	}
	upid, err := p.create(ctx, "/nodes/"+node+"/storage/"+storage+"/download-url", args...)
	if err != nil {
		return err
	}
	return p.wait(ctx, node, upid, w)
}

// NIC is a network card.
type NIC struct {
	Bridge   string `json:"bridge"`
	IP       string `json:"ip"` // dhcp | manual | 10.0.0.5/24
	GW       string `json:"gw"`
	IP6      string `json:"ip6"` // dhcp | auto | manual | addr/prefix
	GW6      string `json:"gw6"`
	VLAN     int    `json:"vlan"` // 0 = untagged
	Rate     int    `json:"rate"` // MB/s, 0 = no limit
	Firewall bool   `json:"firewall"`
	MTU      int    `json:"mtu"`
	Queues   int    `json:"queues"` // VMs: multiqueue
	MAC      string `json:"mac"`
}

// Mount is an extra volume (storage:size) or a bind mount (host path) in a container.
type Mount struct {
	Storage string `json:"storage"`
	SizeGB  int    `json:"size_gb"`
	Host    string `json:"host"` // bind mount: a path on the node
	Path    string `json:"path"` // where it appears in the container
	Backup  bool   `json:"backup"`
	RO      bool   `json:"ro"`
}

// Common holds what containers and VMs share.
type Common struct {
	Node        string   `json:"node"`
	VMID        int      `json:"vmid"`
	Name        string   `json:"name"`
	Cores       int      `json:"cores"`
	MemoryMB    int      `json:"memory_mb"`
	NICs        []NIC    `json:"nics"`
	Nameserver  string   `json:"nameserver"`
	Search      string   `json:"searchdomain"`
	SSHKeys     []string `json:"ssh_keys"`
	Password    string   `json:"password"`
	OnBoot      bool     `json:"onboot"`
	Order       int      `json:"order"` // start order, 0 = any
	UpDelay     int      `json:"up_delay"`
	Start       bool     `json:"start"`
	Pool        string   `json:"pool"`
	Tags        []string `json:"tags"`
	Description string   `json:"description"`
	Protection  bool     `json:"protection"`
}

// CTSpec creates a container.
type CTSpec struct {
	Common
	Template     string   `json:"template"` // volid storage:vztmpl/file
	Storage      string   `json:"storage"`
	DiskGB       int      `json:"disk_gb"`
	SwapMB       int      `json:"swap_mb"`
	CPULimit     float64  `json:"cpulimit"`
	CPUUnits     int      `json:"cpuunits"`
	Unprivileged bool     `json:"unprivileged"`
	Nesting      bool     `json:"nesting"`
	Keyctl       bool     `json:"keyctl"`
	FUSE         bool     `json:"fuse"`
	Mounts       []Mount  `json:"mounts"`
	Devices      []string `json:"devices"` // /dev/dri/renderD128 (passthrough)
	Timezone     string   `json:"timezone"`
}

// Disk is a VM disk.
type Disk struct {
	Storage  string `json:"storage"`
	SizeGB   int    `json:"size_gb"`
	Cache    string `json:"cache"` // none | writeback | writethrough | directsync | unsafe
	Discard  bool   `json:"discard"`
	IOThread bool   `json:"iothread"`
	SSD      bool   `json:"ssd"`
	Import   string `json:"import"` // volid of a cloud image (first disk only)
}

// VMSpec creates a virtual machine.
type VMSpec struct {
	Common
	OSType        string   `json:"ostype"`
	ISO           string   `json:"iso"`     // volid storage:iso/file
	Machine       string   `json:"machine"` // q35 | i440fx
	BIOS          string   `json:"bios"`    // seabios | ovmf
	EFIStorage    string   `json:"efi_storage"`
	TPM           bool     `json:"tpm"`
	CPUType       string   `json:"cpu_type"`
	Sockets       int      `json:"sockets"`
	NUMA          bool     `json:"numa"`
	BalloonMB     int      `json:"balloon_mb"` // 0 = off, else the minimum
	Disks         []Disk   `json:"disks"`
	CloudInit     bool     `json:"cloud_init"`
	CIUser        string   `json:"ci_user"`
	GuestAgent    bool     `json:"guest_agent"`
	PCI           []string `json:"pci"`
	PCIPrimaryGPU bool     `json:"pci_primary_gpu"`
	USB           []string `json:"usb"`
	Serial        bool     `json:"serial"` // serial console (cloud images)
}

// Install is the agent installer to run in the new guest (empty = don't).
type Install struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Token  string `json:"token"`
}

func bad(m string) error { return fmt.Errorf("%w: %s", ErrInvalid, m) }

func (c *Common) validate(kind string) error {
	if !nodeRe.MatchString(c.Node) {
		return bad("node")
	}
	if c.VMID < 100 || c.VMID > 999999999 {
		return bad("the guest id is 100 or more")
	}
	if kind == "lxc" && !hostnameRe.MatchString(c.Name) || kind == "qemu" && !hostnameRe.MatchString(c.Name) {
		return bad("the name is a host name: lowercase letters, digits, dashes and dots")
	}
	if c.Cores < 1 || c.Cores > 512 {
		return bad("cores")
	}
	if c.MemoryMB < 16 || c.MemoryMB > 4<<20 {
		return bad("memory")
	}
	if len(c.NICs) > 8 {
		return bad("at most 8 network cards")
	}
	for _, n := range c.NICs {
		if !ifaceRe.MatchString(n.Bridge) || (n.IP != "" && !cidrRe.MatchString(n.IP)) || (n.IP6 != "" && !cidr6Re.MatchString(n.IP6)) ||
			(n.GW != "" && !ipRe.MatchString(n.GW)) || (n.GW6 != "" && !ipRe.MatchString(n.GW6)) || n.VLAN < 0 || n.VLAN > 4094 || n.Rate < 0 || n.MTU < 0 || n.MTU > 65520 || n.Queues < 0 || n.Queues > 64 ||
			(n.MAC != "" && !regexp.MustCompile(`^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$`).MatchString(n.MAC)) {
			return bad("network card settings")
		}
	}
	for _, s := range strings.Fields(c.Nameserver) {
		if !ipRe.MatchString(s) {
			return bad("DNS servers are IP addresses")
		}
	}
	if c.Search != "" && !hostnameRe.MatchString(c.Search) {
		return bad("search domain")
	}
	for _, k := range c.SSHKeys {
		if len(k) > 9000 || !sshKeyRe.MatchString(strings.TrimSpace(k)) {
			return bad("an SSH key isn't a public key line")
		}
	}
	if c.Password != "" && (len(c.Password) < 8 || len(c.Password) > 128 || strings.ContainsAny(c.Password, "\x00\n\r")) {
		return bad("the password is 8 to 128 characters")
	}
	if c.Order < 0 || c.Order > 9999 || c.UpDelay < 0 || c.UpDelay > 3600 {
		return bad("start order")
	}
	if c.Pool != "" && !poolRe.MatchString(c.Pool) {
		return bad("pool")
	}
	for _, t := range c.Tags {
		if !tagRe.MatchString(t) {
			return bad("tags: lowercase letters, digits, - _ . +")
		}
	}
	if len(c.Description) > 8000 {
		return bad("description")
	}
	return nil
}

func (c *Common) args() []string {
	a := []string{"--vmid", strconv.Itoa(c.VMID), "--cores", strconv.Itoa(c.Cores), "--memory", strconv.Itoa(c.MemoryMB)}
	if c.Nameserver != "" {
		a = append(a, "--nameserver", c.Nameserver)
	}
	if c.Search != "" {
		a = append(a, "--searchdomain", c.Search)
	}
	if c.OnBoot {
		a = append(a, "--onboot", "1")
	}
	if c.Order > 0 || c.UpDelay > 0 {
		s := []string{}
		if c.Order > 0 {
			s = append(s, "order="+strconv.Itoa(c.Order))
		}
		if c.UpDelay > 0 {
			s = append(s, "up="+strconv.Itoa(c.UpDelay))
		}
		a = append(a, "--startup", strings.Join(s, ","))
	}
	if c.Pool != "" {
		a = append(a, "--pool", c.Pool)
	}
	if len(c.Tags) > 0 {
		a = append(a, "--tags", strings.Join(c.Tags, ";"))
	}
	if c.Description != "" {
		a = append(a, "--description", c.Description)
	}
	if c.Protection {
		a = append(a, "--protection", "1")
	}
	return a
}

func nicOpts(n NIC, model string, i int, lxc bool) string {
	o := []string{}
	if lxc {
		o = append(o, "name=eth"+strconv.Itoa(i), "bridge="+n.Bridge)
		if n.IP != "" && n.IP != "manual" {
			o = append(o, "ip="+n.IP)
		}
		if n.GW != "" {
			o = append(o, "gw="+n.GW)
		}
		if n.IP6 != "" && n.IP6 != "manual" {
			o = append(o, "ip6="+n.IP6)
		}
		if n.GW6 != "" {
			o = append(o, "gw6="+n.GW6)
		}
		if n.MAC != "" {
			o = append(o, "hwaddr="+n.MAC)
		}
	} else {
		m := model
		if n.MAC != "" {
			m += "=" + n.MAC
		}
		o = append(o, m, "bridge="+n.Bridge)
		if n.Queues > 0 {
			o = append(o, "queues="+strconv.Itoa(n.Queues))
		}
	}
	if n.VLAN > 0 {
		o = append(o, "tag="+strconv.Itoa(n.VLAN))
	}
	if n.Rate > 0 {
		o = append(o, "rate="+strconv.Itoa(n.Rate))
	}
	if n.Firewall {
		o = append(o, "firewall=1")
	}
	if n.MTU > 0 {
		o = append(o, "mtu="+strconv.Itoa(n.MTU))
	}
	return strings.Join(o, ",")
}

func (p *PVE) idFree(ctx context.Context, vmid int) error {
	list, err := p.Guests(ctx)
	if err != nil {
		return err
	}
	for _, g := range list {
		if g.VMID == vmid {
			return fmt.Errorf("%w: guest id %d is taken by %s", ErrInvalid, vmid, g.Name)
		}
	}
	return nil
}

func volOK(v, content string) bool {
	return volidRe.MatchString(v) && !strings.Contains(v, "..") && strings.Contains(v, ":"+content+"/")
}

// CreateCT creates a container (and starts it, and installs the agent in it, when asked).
func (p *PVE) CreateCT(ctx context.Context, s CTSpec, in *Install, w io.Writer) error {
	if err := s.validate("lxc"); err != nil {
		return err
	}
	if err := p.addressesFree(ctx, s.NICs); err != nil {
		return err
	}
	if !volOK(s.Template, "vztmpl") {
		return bad("pick a container template")
	}
	if !storageRe.MatchString(s.Storage) || s.DiskGB < 1 || s.DiskGB > 65536 {
		return bad("root disk storage and size")
	}
	if s.SwapMB < 0 || s.SwapMB > 1<<20 || s.CPULimit < 0 || s.CPULimit > 512 || s.CPUUnits < 0 || s.CPUUnits > 262144 {
		return bad("swap or CPU limits")
	}
	if s.Timezone != "" && !regexp.MustCompile(`^(host|[A-Za-z]+(/[A-Za-z0-9_+-]+){0,2})$`).MatchString(s.Timezone) {
		return bad("time zone")
	}
	if len(s.Mounts) > 10 || len(s.Devices) > 10 {
		return bad("at most 10 mounts and 10 devices")
	}
	if err := p.idFree(ctx, s.VMID); err != nil {
		return err
	}
	a := append([]string{"--hostname", s.Name, "--ostemplate", s.Template, "--rootfs", s.Storage + ":" + strconv.Itoa(s.DiskGB), "--swap", strconv.Itoa(s.SwapMB)}, s.Common.args()...)
	if s.Unprivileged {
		a = append(a, "--unprivileged", "1")
	} else {
		a = append(a, "--unprivileged", "0")
	}
	feat := []string{}
	if s.Nesting {
		feat = append(feat, "nesting=1")
	}
	if s.Keyctl && s.Unprivileged {
		feat = append(feat, "keyctl=1")
	}
	if s.FUSE {
		feat = append(feat, "fuse=1")
	}
	if len(feat) > 0 {
		a = append(a, "--features", strings.Join(feat, ","))
	}
	if s.CPULimit > 0 {
		a = append(a, "--cpulimit", strconv.FormatFloat(s.CPULimit, 'f', -1, 64))
	}
	if s.CPUUnits > 0 {
		a = append(a, "--cpuunits", strconv.Itoa(s.CPUUnits))
	}
	if s.Timezone != "" {
		a = append(a, "--timezone", s.Timezone)
	}
	for i, n := range s.NICs {
		a = append(a, "--net"+strconv.Itoa(i), nicOpts(n, "", i, true))
	}
	for i, m := range s.Mounts {
		if !mpPathRe.MatchString(m.Path) || strings.Contains(m.Path, "..") {
			return bad("mount points are absolute paths in the container")
		}
		var src string
		switch {
		case m.Host != "":
			if !mpPathRe.MatchString(m.Host) || strings.Contains(m.Host, "..") {
				return bad("bind mounts are absolute paths on the node")
			}
			src = m.Host
		case storageRe.MatchString(m.Storage) && m.SizeGB > 0 && m.SizeGB <= 65536:
			src = m.Storage + ":" + strconv.Itoa(m.SizeGB)
		default:
			return bad("a mount needs a storage and size, or a host path")
		}
		opt := src + ",mp=" + m.Path
		if m.Backup && m.Host == "" {
			opt += ",backup=1"
		}
		if m.RO {
			opt += ",ro=1"
		}
		a = append(a, "--mp"+strconv.Itoa(i), opt)
	}
	for i, d := range s.Devices {
		if !devRe.MatchString(d) || strings.Contains(d, "..") {
			return bad("devices are /dev paths")
		}
		a = append(a, "--dev"+strconv.Itoa(i), d)
	}
	if len(s.SSHKeys) > 0 {
		a = append(a, "--ssh-public-keys", strings.Join(s.SSHKeys, "\n"))
	}
	if s.Password != "" {
		a = append(a, "--password", s.Password)
	}
	fmt.Fprintf(w, "Creating container %d (%s) on %s\n", s.VMID, s.Name, s.Node)
	upid, err := p.create(ctx, "/nodes/"+s.Node+"/lxc", a...)
	if err != nil {
		return err
	}
	if err := p.wait(ctx, s.Node, upid, w); err != nil {
		return err
	}
	if !s.Start {
		return nil
	}
	if err := p.startGuest(ctx, s.Node, "lxc", s.VMID, w); err != nil {
		return err
	}
	if in != nil && in.Token != "" && p.GuestInstall != nil {
		fmt.Fprintln(w, "Installing the agent in the container")
		if err := p.GuestInstall(ctx, topology.InstallRequest{Kind: "lxc", VMID: s.VMID, URL: in.URL, SHA256: in.SHA256, Token: in.Token}, w); err != nil {
			fmt.Fprintf(w, "The container runs, but the agent didn't install: %v\n", err)
		}
	}
	return nil
}

func (p *PVE) startGuest(ctx context.Context, node, kind string, vmid int, w io.Writer) error {
	fmt.Fprintf(w, "Starting %d\n", vmid)
	upid, err := p.create(ctx, "/nodes/"+node+"/"+kind+"/"+strconv.Itoa(vmid)+"/status/start")
	if err != nil {
		return err
	}
	return p.wait(ctx, node, upid, w)
}

// snippetStorage finds a storage on the node that holds cloud-init snippets, and its folder.
func (p *PVE) snippetStorage(ctx context.Context, node string) (string, string) {
	var sts []NodeStorage
	if p.get(ctx, "/nodes/"+node+"/storage", &sts, "--enabled", "1", "--content", "snippets") != nil {
		return "", ""
	}
	for _, st := range sts {
		if st.Active == 0 || !storageRe.MatchString(st.Storage) {
			continue
		}
		var cfg struct {
			Path string `json:"path"`
		}
		if p.get(ctx, "/storage/"+st.Storage, &cfg) == nil && cfg.Path != "" {
			return st.Storage, cfg.Path
		}
	}
	return "", ""
}

// CreateVM creates a virtual machine from an ISO or a cloud image.
func (p *PVE) CreateVM(ctx context.Context, s VMSpec, in *Install, w io.Writer) error {
	if err := s.validate("qemu"); err != nil {
		return err
	}
	if err := p.addressesFree(ctx, s.NICs); err != nil {
		return err
	}
	if s.OSType == "" {
		s.OSType = "l26"
	}
	if !ostypeRe.MatchString(s.OSType) {
		return bad("OS type")
	}
	if s.Machine == "" {
		s.Machine = "q35"
	}
	if s.Machine != "q35" && s.Machine != "i440fx" {
		return bad("machine is q35 or i440fx")
	}
	if s.BIOS == "" {
		s.BIOS = "seabios"
	}
	if s.BIOS != "seabios" && s.BIOS != "ovmf" {
		return bad("BIOS is seabios or ovmf")
	}
	if s.CPUType == "" {
		s.CPUType = "host"
	}
	if !cpuTypeRe.MatchString(s.CPUType) {
		return bad("CPU type")
	}
	if s.Sockets == 0 {
		s.Sockets = 1
	}
	if s.Sockets < 1 || s.Sockets > 16 || s.BalloonMB < 0 || s.BalloonMB > s.MemoryMB {
		return bad("sockets or balloon")
	}
	if len(s.Disks) == 0 || len(s.Disks) > 8 {
		return bad("one to eight disks")
	}
	if s.ISO != "" && !volOK(s.ISO, "iso") {
		return bad("pick an ISO")
	}
	if s.CIUser != "" && !regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`).MatchString(s.CIUser) {
		return bad("cloud-init user")
	}
	if (s.BIOS == "ovmf" || s.TPM) && !storageRe.MatchString(s.EFIStorage) {
		return bad("UEFI and TPM need a storage for their small disks")
	}
	if len(s.PCI) > 4 || len(s.USB) > 4 {
		return bad("at most 4 PCI and 4 USB devices")
	}
	if err := p.idFree(ctx, s.VMID); err != nil {
		return err
	}
	machine := s.Machine
	if machine == "i440fx" {
		machine = "pc"
	}
	a := append([]string{"--name", s.Name, "--ostype", s.OSType, "--machine", machine, "--bios", s.BIOS, "--cpu", s.CPUType, "--sockets", strconv.Itoa(s.Sockets), "--scsihw", "virtio-scsi-single"}, s.Common.args()...)
	if s.NUMA {
		a = append(a, "--numa", "1")
	}
	if s.BalloonMB > 0 {
		a = append(a, "--balloon", strconv.Itoa(s.BalloonMB))
	} else {
		a = append(a, "--balloon", "0")
	}
	if s.BIOS == "ovmf" {
		a = append(a, "--efidisk0", s.EFIStorage+":1,efitype=4m,pre-enrolled-keys="+map[bool]string{true: "1", false: "0"}[strings.HasPrefix(s.OSType, "win")])
	}
	if s.TPM {
		a = append(a, "--tpmstate0", s.EFIStorage+":1,version=v2.0")
	}
	resize := ""
	for i, d := range s.Disks {
		if !storageRe.MatchString(d.Storage) || d.SizeGB < 1 || d.SizeGB > 65536 {
			return bad("disk storage and size")
		}
		if d.Cache == "" {
			d.Cache = "none"
		}
		if !map[string]bool{"none": true, "writeback": true, "writethrough": true, "directsync": true, "unsafe": true}[d.Cache] {
			return bad("disk cache")
		}
		opt := d.Storage + ":" + strconv.Itoa(d.SizeGB)
		if d.Import != "" {
			if i != 0 || !volOK(d.Import, "import") {
				return bad("only the first disk can come from a cloud image")
			}
			opt = d.Storage + ":0,import-from=" + d.Import
			resize = strconv.Itoa(d.SizeGB) + "G"
		}
		opt += ",cache=" + d.Cache
		if d.Discard {
			opt += ",discard=on"
		}
		if d.IOThread {
			opt += ",iothread=1"
		}
		if d.SSD {
			opt += ",ssd=1"
		}
		a = append(a, "--scsi"+strconv.Itoa(i), opt)
	}
	boot := []string{"scsi0"}
	if s.ISO != "" {
		a = append(a, "--ide2", s.ISO+",media=cdrom")
		boot = []string{"ide2", "scsi0"}
	}
	for i, n := range s.NICs {
		a = append(a, "--net"+strconv.Itoa(i), nicOpts(n, "virtio", i, false))
	}
	a = append(a, "--boot", "order="+strings.Join(boot, ";"))
	if s.GuestAgent {
		a = append(a, "--agent", "enabled=1")
	}
	if s.Serial {
		a = append(a, "--serial0", "socket", "--vga", "serial0")
	}
	for i, d := range s.PCI {
		if !pciRe.MatchString(d) {
			return bad("PCI addresses look like 0000:01:00 or 01:00.0")
		}
		opt := d + ",pcie=" + map[bool]string{true: "1", false: "0"}[s.Machine == "q35"]
		if i == 0 && s.PCIPrimaryGPU {
			opt += ",x-vga=1"
		}
		a = append(a, "--hostpci"+strconv.Itoa(i), opt)
	}
	for i, d := range s.USB {
		if !usbRe.MatchString(d) {
			return bad("USB devices are vendor:product like 046d:c52b")
		}
		a = append(a, "--usb"+strconv.Itoa(i), "host="+d)
	}
	snippet := ""
	if s.CloudInit {
		a = append(a, "--ide0", s.Disks[0].Storage+":cloudinit")
		if s.CIUser != "" {
			a = append(a, "--ciuser", s.CIUser)
		}
		if s.Password != "" {
			a = append(a, "--cipassword", s.Password)
		}
		if len(s.SSHKeys) > 0 {
			// Proxmox wants the keys URL-encoded with %20 for spaces.
			a = append(a, "--sshkeys", strings.ReplaceAll(url.QueryEscape(strings.Join(s.SSHKeys, "\n")), "+", "%20"))
		}
		for i, n := range s.NICs {
			ip := []string{}
			if n.IP != "" && n.IP != "manual" {
				ip = append(ip, "ip="+n.IP)
			}
			if n.GW != "" {
				ip = append(ip, "gw="+n.GW)
			}
			if n.IP6 != "" && n.IP6 != "manual" {
				ip = append(ip, "ip6="+n.IP6)
			}
			if n.GW6 != "" {
				ip = append(ip, "gw6="+n.GW6)
			}
			if len(ip) > 0 {
				a = append(a, "--ipconfig"+strconv.Itoa(i), strings.Join(ip, ","))
			}
		}
		// Vendor data: the QEMU guest agent, and the Fleet agent when asked.
		if st, dir := p.snippetStorage(ctx, s.Node); st != "" {
			name := "fleet-" + strconv.Itoa(s.VMID) + ".yaml"
			body := "#cloud-config\npackage_update: true\npackages:\n  - qemu-guest-agent\nruncmd:\n  - [systemctl, enable, --now, qemu-guest-agent]\n"
			if in != nil && in.Token != "" {
				req := topology.InstallRequest{Kind: "qemu", VMID: s.VMID, URL: in.URL, SHA256: in.SHA256, Token: in.Token}
				b, _ := json.Marshal(req.Script())
				body += "  - [sh, -c, " + string(b) + "]\n"
			}
			if err := os.MkdirAll(filepath.Join(p.root(), dir, "snippets"), 0o755); err == nil {
				path := filepath.Join(p.root(), dir, "snippets", name)
				if err := os.WriteFile(path, []byte(body), 0o600); err == nil {
					snippet = path
					a = append(a, "--cicustom", "vendor="+st+":snippets/"+name)
				}
			}
		} else if in != nil && in.Token != "" {
			fmt.Fprintln(w, "No storage on this node holds snippets, so the agent will be installed through the guest agent once the VM is up.")
		}
	}
	fmt.Fprintf(w, "Creating VM %d (%s) on %s\n", s.VMID, s.Name, s.Node)
	upid, err := p.create(ctx, "/nodes/"+s.Node+"/qemu", a...)
	if err != nil {
		if snippet != "" {
			os.Remove(snippet)
		}
		return err
	}
	if err := p.wait(ctx, s.Node, upid, w); err != nil {
		return err
	}
	if resize != "" {
		fmt.Fprintf(w, "Growing the imported disk to %s\n", resize)
		if _, err := p.run(ctx, "pvesh", "set", "/nodes/"+s.Node+"/qemu/"+strconv.Itoa(s.VMID)+"/resize", "--disk", "scsi0", "--size", resize); err != nil {
			return fmt.Errorf("resize: %w", clean(err))
		}
	}
	if s.Start {
		return p.startGuest(ctx, s.Node, "qemu", s.VMID, w)
	}
	return nil
}

// addressesFree refuses a fixed address another guest already has: in any
// guest's config in the cluster (net ip= or cloud-init ipconfig), or one
// that answers a ping. Two guests on one address break each other's traffic.
func (p *PVE) addressesFree(ctx context.Context, nics []NIC) error {
	for _, n := range nics {
		if n.IP == "" || n.IP == "dhcp" || n.IP == "manual" || !cidrRe.MatchString(n.IP) {
			continue
		}
		addr, _, _ := strings.Cut(n.IP, "/")
		re := regexp.MustCompile(`(^|[,\s])ip=` + regexp.QuoteMeta(addr) + `/`)
		files, _ := filepath.Glob(filepath.Join(p.root(), "etc/pve/nodes/*/*/*.conf"))
		for _, f := range files {
			kind := filepath.Base(filepath.Dir(f))
			if kind != "qemu-server" && kind != "lxc" {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			for _, l := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(l, "[") { // snapshot sections: older settings
					break
				}
				if (strings.HasPrefix(l, "net") || strings.HasPrefix(l, "ipconfig")) && re.MatchString(l) {
					return fmt.Errorf("%w: %s is already used by guest %s; pick a free address", ErrInvalid, addr, strings.TrimSuffix(filepath.Base(f), ".conf"))
				}
			}
		}
		if out, err := p.run(ctx, "ping", "-c", "1", "-W", "1", addr); err == nil && strings.Contains(string(out), " 1 received") {
			return fmt.Errorf("%w: %s already answers on the network; pick a free address", ErrInvalid, addr)
		}
	}
	return nil
}

func (p *PVE) root() string {
	if p.Root == "" {
		return "/"
	}
	return p.Root
}

// Clone copies a guest (full copy or linked clone of a template).
func (p *PVE) Clone(ctx context.Context, vmid, newid int, name string, full bool, target, storage, pool string, w io.Writer) error {
	g, err := p.find(ctx, vmid)
	if err != nil {
		return err
	}
	if newid < 100 || newid > 999999999 || !hostnameRe.MatchString(name) {
		return bad("new id or name")
	}
	if target != "" && !nodeRe.MatchString(target) || storage != "" && !storageRe.MatchString(storage) || pool != "" && !poolRe.MatchString(pool) {
		return bad("target, storage or pool")
	}
	if !full && g.Template != 1 {
		return bad("linked clones come from templates; make a full copy instead")
	}
	if err := p.idFree(ctx, newid); err != nil {
		return err
	}
	a := []string{"--newid", strconv.Itoa(newid)}
	if g.Type == "lxc" {
		a = append(a, "--hostname", name)
	} else {
		a = append(a, "--name", name)
	}
	if full {
		a = append(a, "--full", "1")
	}
	if target != "" {
		a = append(a, "--target", target)
	}
	if storage != "" && full {
		a = append(a, "--storage", storage)
	}
	if pool != "" {
		a = append(a, "--pool", pool)
	}
	upid, err := p.create(ctx, base(g)+"/clone", a...)
	if err != nil {
		return err
	}
	return p.wait(ctx, g.Node, upid, w)
}

// MakeTemplate turns a stopped guest into a template.
func (p *PVE) MakeTemplate(ctx context.Context, vmid int, w io.Writer) error {
	g, err := p.find(ctx, vmid)
	if err != nil {
		return err
	}
	if g.Template == 1 {
		return bad("it is a template already")
	}
	if !p.stopped(ctx, g) {
		return bad("stop it first")
	}
	upid, err := p.create(ctx, base(g)+"/template")
	if err != nil {
		return err
	}
	return p.wait(ctx, g.Node, upid, w)
}

// stopped asks the guest itself when the cluster list still says running: that list
// refreshes every few seconds, so a guest stopped a moment ago still shows running there.
func (p *PVE) stopped(ctx context.Context, g Guest) bool {
	if g.Status == "stopped" {
		return true
	}
	var st struct {
		Status string `json:"status"`
	}
	return p.get(ctx, base(g)+"/status/current", &st) == nil && st.Status == "stopped"
}

// Destroy deletes a stopped guest with its disks.
func (p *PVE) Destroy(ctx context.Context, vmid int, w io.Writer) error {
	g, err := p.find(ctx, vmid)
	if err != nil {
		return err
	}
	if !p.stopped(ctx, g) {
		return bad("stop it first")
	}
	upid, err := p.del(ctx, base(g), "--purge", "1", "--destroy-unreferenced-disks", "1")
	if err != nil {
		return err
	}
	if err := p.wait(ctx, g.Node, upid, w); err != nil {
		return err
	}
	if st, dir := p.snippetStorage(ctx, g.Node); st != "" {
		os.Remove(filepath.Join(p.root(), dir, "snippets", "fleet-"+strconv.Itoa(vmid)+".yaml"))
	}
	return nil
}
