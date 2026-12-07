package sysadmin

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Hardware is what the machine says about its own health: disk SMART data,
// ZFS pools and their last scrub, software RAID, temperatures and fans
// (lm-sensors, IPMI) and UPSes NUT can see. Every part is best effort: a
// missing tool is listed in Missing and the rest still reports.
type Hardware struct {
	Virtual string      `json:"virtual,omitempty"` // "kvm", "lxc", ... when not bare metal
	Disks   []SmartDisk `json:"disks"`
	Pools   []Pool      `json:"pools"`
	Raid    []MdArray   `json:"raid"`
	Temps   []Reading   `json:"temps"`
	Fans    []Reading   `json:"fans"`
	UPS     []UPS       `json:"ups"`
	Nics    []Nic       `json:"nics"`
	Missing []string    `json:"missing"`
}

// Nic is a physical-looking network interface: what Wake-on-LAN needs (MAC,
// broadcast) and what tells which servers share a network.
type Nic struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac"`
	IPv4      []string `json:"ipv4"` // CIDR
	Broadcast string   `json:"broadcast,omitempty"`
}

type SmartDisk struct {
	Device      string `json:"device"`
	Model       string `json:"model"`
	Serial      string `json:"serial"`
	Protocol    string `json:"protocol"` // ATA, NVMe, SCSI
	Passed      *bool  `json:"passed"`
	TempC       *int   `json:"temp_c"`
	PowerOnH    *int   `json:"power_on_hours"`
	Reallocated *int   `json:"reallocated"`   // ATA 5
	Pending     *int   `json:"pending"`       // ATA 197
	Uncorrect   *int   `json:"uncorrectable"` // ATA 198
	WearPct     *int   `json:"wear_pct"`      // NVMe percentage used
	MediaErrors *int   `json:"media_errors"`  // NVMe
	Error       string `json:"error,omitempty"`
}

type Pool struct {
	Name       string `json:"name"`
	Health     string `json:"health"` // ONLINE, DEGRADED, FAULTED, ...
	Size       int64  `json:"size"`
	Alloc      int64  `json:"alloc"`
	Frag       int    `json:"frag"`
	Cap        int    `json:"cap"`
	ScrubAt    int64  `json:"scrub_at,omitempty"` // unix seconds of the last finished scrub
	ScrubErrs  int    `json:"scrub_errors"`
	Scrubbing  bool   `json:"scrubbing"`
	DataErrors string `json:"data_errors,omitempty"` // "No known data errors" or otherwise
}

type MdArray struct {
	Name     string `json:"name"`
	Level    string `json:"level"`
	State    string `json:"state"` // "[UU]" style
	Degraded bool   `json:"degraded"`
	Syncing  string `json:"syncing,omitempty"` // "recovery = 12.5%"
}

type Reading struct {
	Source string   `json:"source"` // chip or "ipmi"
	Label  string   `json:"label"`
	Value  float64  `json:"value"`
	Max    *float64 `json:"max,omitempty"`
	Crit   *float64 `json:"crit,omitempty"`
	Status string   `json:"status,omitempty"` // IPMI: ok, cr, nr
}

// UPS is one NUT device as upsc reports it.
type UPS struct {
	Name    string            `json:"name"`
	Status  string            `json:"status"` // "OL", "OB", "OB LB", ...
	Charge  *float64          `json:"charge"`
	Runtime *int              `json:"runtime_s"`
	Load    *float64          `json:"load"`
	Model   string            `json:"model,omitempty"`
	Vars    map[string]string `json:"vars,omitempty"`
	Error   string            `json:"error,omitempty"`
}

// Health reads everything it can.
func (s *System) Health(ctx context.Context) (*Hardware, error) {
	h := &Hardware{Disks: []SmartDisk{}, Pools: []Pool{}, Raid: []MdArray{}, Temps: []Reading{}, Fans: []Reading{}, UPS: []UPS{}, Nics: []Nic{}, Missing: []string{}}
	if s.Interfaces != nil {
		h.Nics = s.Interfaces()
	} else {
		h.Nics = localNics()
	}
	if s.look("systemd-detect-virt") {
		if v, code, _ := s.code(ctx, "systemd-detect-virt"); code == 0 {
			if v = strings.TrimSpace(v); v != "none" {
				h.Virtual = v
			}
		}
	}
	// Disks and sensors belong to the host; a VM or container sees neither.
	if h.Virtual == "" {
		if s.look("smartctl") {
			h.Disks = s.smart(ctx)
		} else {
			h.Missing = append(h.Missing, "smartmontools")
		}
		if s.look("sensors") {
			h.Temps, h.Fans = s.sensors(ctx)
		} else {
			h.Missing = append(h.Missing, "lm-sensors")
		}
		if s.exists("/dev/ipmi0") && s.look("ipmitool") {
			t, f := s.ipmi(ctx)
			h.Temps = append(h.Temps, t...)
			h.Fans = append(h.Fans, f...)
		}
	}
	if s.look("zpool") {
		h.Pools = s.pools(ctx)
	}
	if b, err := s.read("/proc/mdstat"); err == nil {
		h.Raid = parseMdstat(string(b))
	}
	if s.look("upsc") {
		h.UPS, _ = s.UPSStatus(ctx, "")
	}
	return h, nil
}

// ---------------------------------------------------------------- SMART

func (s *System) smart(ctx context.Context) []SmartDisk {
	out, _, _ := s.code(ctx, "smartctl", "--scan", "-j")
	var scan struct {
		Devices []struct {
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"devices"`
	}
	_ = json.Unmarshal([]byte(out), &scan)
	disks := []SmartDisk{}
	for _, d := range scan.Devices {
		// smartctl's exit code is a bit mask of findings; the JSON is what counts.
		raw, _, _ := s.code(ctx, "smartctl", "-a", "-j", "-d", d.Type, d.Name)
		disks = append(disks, parseSmart(d.Name, raw))
	}
	return disks
}

func parseSmart(dev, raw string) SmartDisk {
	var j struct {
		Model  string `json:"model_name"`
		Serial string `json:"serial_number"`
		Device struct {
			Protocol string `json:"protocol"`
		} `json:"device"`
		Status *struct {
			Passed bool `json:"passed"`
		} `json:"smart_status"`
		Temp *struct {
			Current int `json:"current"`
		} `json:"temperature"`
		PowerOn *struct {
			Hours int `json:"hours"`
		} `json:"power_on_time"`
		Attrs *struct {
			Table []struct {
				ID  int `json:"id"`
				Raw struct {
					Value int `json:"value"`
				} `json:"raw"`
			} `json:"table"`
		} `json:"ata_smart_attributes"`
		NVMe *struct {
			PercentageUsed int `json:"percentage_used"`
			MediaErrors    int `json:"media_errors"`
		} `json:"nvme_smart_health_information_log"`
		Smartctl struct {
			Messages []struct {
				String string `json:"string"`
			} `json:"messages"`
		} `json:"smartctl"`
	}
	d := SmartDisk{Device: dev}
	if err := json.Unmarshal([]byte(raw), &j); err != nil {
		d.Error = "smartctl gave no readable answer"
		return d
	}
	d.Model, d.Serial, d.Protocol = j.Model, j.Serial, j.Device.Protocol
	if j.Status != nil {
		p := j.Status.Passed
		d.Passed = &p
	}
	if j.Temp != nil && j.Temp.Current > 0 {
		t := j.Temp.Current
		d.TempC = &t
	}
	if j.PowerOn != nil {
		h := j.PowerOn.Hours
		d.PowerOnH = &h
	}
	if j.Attrs != nil {
		for _, a := range j.Attrs.Table {
			v := a.Raw.Value
			switch a.ID {
			case 5:
				d.Reallocated = &v
			case 197:
				d.Pending = &v
			case 198:
				d.Uncorrect = &v
			}
		}
	}
	if j.NVMe != nil {
		w, m := j.NVMe.PercentageUsed, j.NVMe.MediaErrors
		d.WearPct, d.MediaErrors = &w, &m
	}
	if d.Passed == nil && len(j.Smartctl.Messages) > 0 {
		d.Error = j.Smartctl.Messages[0].String
	}
	return d
}

// ---------------------------------------------------------------- ZFS

var (
	scrubDone = regexp.MustCompile(`scrub repaired \S+ in .*? with (\d+) errors on (.+)$`)
	scrubRun  = regexp.MustCompile(`scrub in progress since`)
)

func (s *System) pools(ctx context.Context) []Pool {
	out, err := s.out(ctx, "zpool", "list", "-H", "-p", "-o", "name,health,size,alloc,frag,cap")
	pools := []Pool{}
	if err != nil {
		return pools
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Split(line, "\t")
		if len(f) < 6 {
			continue
		}
		p := Pool{Name: f[0], Health: f[1]}
		p.Size, _ = strconv.ParseInt(f[2], 10, 64)
		p.Alloc, _ = strconv.ParseInt(f[3], 10, 64)
		p.Frag, _ = strconv.Atoi(strings.TrimSuffix(f[4], "%"))
		p.Cap, _ = strconv.Atoi(strings.TrimSuffix(f[5], "%"))
		if st, err := s.out(ctx, "zpool", "status", p.Name); err == nil {
			parseZpoolStatus(st, &p)
		}
		pools = append(pools, p)
	}
	return pools
}

func parseZpoolStatus(st string, p *Pool) {
	for _, l := range strings.Split(st, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "scan:"):
			if scrubRun.MatchString(l) {
				p.Scrubbing = true
			}
			if m := scrubDone.FindStringSubmatch(l); m != nil {
				p.ScrubErrs, _ = strconv.Atoi(m[1])
				if t, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", strings.TrimSpace(m[2]), time.Local); err == nil {
					p.ScrubAt = t.Unix()
				}
			}
		case strings.HasPrefix(l, "errors:"):
			p.DataErrors = strings.TrimSpace(strings.TrimPrefix(l, "errors:"))
		}
	}
}

// ---------------------------------------------------------------- mdadm

var (
	mdHead  = regexp.MustCompile(`^(md\S+)\s*:\s*(\S+)\s+(?:\(\S+\)\s+)?(raid\d+|linear|multipath)?`)
	mdState = regexp.MustCompile(`\[(\d+)/(\d+)\]\s+\[([U_]+)\]`)
	mdSync  = regexp.MustCompile(`(recovery|resync|reshape|check)\s*=\s*([\d.]+%)`)
)

func parseMdstat(txt string) []MdArray {
	arrays := []MdArray{}
	lines := strings.Split(txt, "\n")
	for i, l := range lines {
		m := mdHead.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		a := MdArray{Name: m[1], Level: m[3]}
		if m[2] != "active" {
			a.State, a.Degraded = m[2], true
		}
		for j := i + 1; j < len(lines) && j <= i+3 && strings.TrimSpace(lines[j]) != ""; j++ {
			if s := mdState.FindStringSubmatch(lines[j]); s != nil {
				a.State = "[" + s[3] + "]"
				a.Degraded = a.Degraded || strings.Contains(s[3], "_")
			}
			if s := mdSync.FindStringSubmatch(lines[j]); s != nil {
				a.Syncing = s[1] + " " + s[2]
			}
		}
		arrays = append(arrays, a)
	}
	return arrays
}

// ---------------------------------------------------------------- sensors

func (s *System) sensors(ctx context.Context) (temps, fans []Reading) {
	temps, fans = []Reading{}, []Reading{}
	out, _, _ := s.code(ctx, "sensors", "-j")
	var chips map[string]map[string]any
	if json.Unmarshal([]byte(out), &chips) != nil {
		return
	}
	names := make([]string, 0, len(chips))
	for c := range chips {
		names = append(names, c)
	}
	sort.Strings(names)
	for _, chip := range names {
		labels := make([]string, 0)
		for l := range chips[chip] {
			labels = append(labels, l)
		}
		sort.Strings(labels)
		for _, label := range labels {
			sub, ok := chips[chip][label].(map[string]any)
			if !ok {
				continue
			}
			for k, v := range sub {
				f, isNum := v.(float64)
				if !isNum || !strings.HasSuffix(k, "_input") {
					continue
				}
				pre := strings.TrimSuffix(k, "_input")
				r := Reading{Source: chip, Label: label, Value: f}
				if m, ok := sub[pre+"_max"].(float64); ok && m > 0 {
					r.Max = &m
				}
				if c, ok := sub[pre+"_crit"].(float64); ok && c > 0 {
					r.Crit = &c
				}
				switch {
				case strings.HasPrefix(pre, "temp") && f > -40 && f < 150:
					temps = append(temps, r)
				case strings.HasPrefix(pre, "fan"):
					fans = append(fans, r)
				}
			}
		}
	}
	return
}

// "CPU Temp | 30h | ok | 3.1 | 45 degrees C" from ipmitool sdr type ...
func parseIPMI(out string) []Reading {
	rs := []Reading{}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Split(l, "|")
		if len(f) < 5 {
			continue
		}
		val := strings.Fields(strings.TrimSpace(f[4]))
		if len(val) == 0 {
			continue
		}
		v, err := strconv.ParseFloat(val[0], 64)
		if err != nil {
			continue
		}
		rs = append(rs, Reading{Source: "ipmi", Label: strings.TrimSpace(f[0]), Value: v, Status: strings.TrimSpace(f[2])})
	}
	return rs
}

func (s *System) ipmi(ctx context.Context) (temps, fans []Reading) {
	t, _, _ := s.code(ctx, "ipmitool", "sdr", "type", "Temperature")
	f, _, _ := s.code(ctx, "ipmitool", "sdr", "type", "Fan")
	return parseIPMI(t), parseIPMI(f)
}

// ---------------------------------------------------------------- NUT

var upsName = regexp.MustCompile(`^[A-Za-z0-9_.-]+(@[A-Za-z0-9_.:-]+)?$`)

// UPSStatus asks upsc about one UPS ("name" or "name@host"), or every local one when name is "".
func (s *System) UPSStatus(ctx context.Context, name string) ([]UPS, error) {
	if !s.look("upsc") {
		return nil, fmt.Errorf("%w: NUT (upsc) is not installed", ErrUnsupported)
	}
	names := []string{}
	if name != "" {
		if !upsName.MatchString(name) {
			return nil, fmt.Errorf("%w: a UPS is name or name@host", ErrInvalid)
		}
		names = append(names, name)
	} else {
		out, _, _ := s.code(ctx, "upsc", "-l")
		for _, n := range strings.Fields(out) {
			if upsName.MatchString(n) {
				names = append(names, n)
			}
		}
	}
	list := []UPS{}
	for _, n := range names {
		out, code, _ := s.code(ctx, "upsc", n)
		u := UPS{Name: n, Vars: map[string]string{}}
		if code != 0 {
			u.Error = "upsc could not read " + n
			list = append(list, u)
			continue
		}
		for _, l := range strings.Split(out, "\n") {
			k, v, ok := strings.Cut(l, ":")
			if !ok {
				continue
			}
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			switch k {
			case "ups.status":
				u.Status = v
			case "battery.charge":
				if f, err := strconv.ParseFloat(v, 64); err == nil {
					u.Charge = &f
				}
			case "battery.runtime":
				if f, err := strconv.ParseFloat(v, 64); err == nil {
					r := int(f)
					u.Runtime = &r
				}
			case "ups.load":
				if f, err := strconv.ParseFloat(v, 64); err == nil {
					u.Load = &f
				}
			case "device.model", "ups.model":
				if u.Model == "" {
					u.Model = v
				}
			case "input.voltage", "output.voltage", "battery.voltage", "ups.mfr", "battery.charge.low", "battery.runtime.low":
				u.Vars[k] = v
			}
		}
		list = append(list, u)
	}
	return list, nil
}

// SchedulePowerOff powers the machine off in minutes (0: about 15 seconds), like ScheduleReboot.
func (s *System) SchedulePowerOff(ctx context.Context, minutes int) (time.Time, error) {
	if minutes < 0 || minutes > 1440 {
		return time.Time{}, fmt.Errorf("%w: power off in 0 to 1440 minutes", ErrInvalid)
	}
	secs := max(15, minutes*60)
	at := s.now().Add(time.Duration(secs) * time.Second)
	if s.look("systemd-run") {
		_, _, _ = s.code(ctx, "systemctl", "stop", "fleet-poweroff.timer")
		if _, err := s.out(ctx, "systemd-run", "--unit=fleet-poweroff", "--on-active="+strconv.Itoa(secs), "--timer-property=AccuracySec=1s", "/bin/systemctl", "poweroff"); err != nil {
			return time.Time{}, err
		}
		return at, nil
	}
	if _, err := s.out(ctx, "shutdown", "-h", "+"+strconv.Itoa(max(1, minutes)), "Power off from Fleet Console (UPS)"); err != nil {
		return time.Time{}, err
	}
	return at, nil
}

var virtualNic = regexp.MustCompile(`^(lo|veth|docker|br-|virbr|tap|fwbr|fwpr|fwln|kube|cali|flannel|cni|tailscale|wg|zt|tun|vnet|dummy)`)

func localNics() []Nic {
	out := []Nic{}
	ifs, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, i := range ifs {
		if len(i.HardwareAddr) != 6 || virtualNic.MatchString(i.Name) {
			continue
		}
		n := Nic{Name: i.Name, MAC: i.HardwareAddr.String(), IPv4: []string{}}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil {
				continue
			}
			n.IPv4 = append(n.IPv4, ipn.String())
			if n.Broadcast == "" {
				ip, mask := ipn.IP.To4(), ipn.Mask
				if len(mask) == 16 {
					mask = mask[12:]
				}
				b := make(net.IP, 4)
				for k := range 4 {
					b[k] = ip[k] | ^mask[k]
				}
				n.Broadcast = b.String()
			}
		}
		out = append(out, n)
	}
	return out
}

var macRe = regexp.MustCompile(`^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$`)

// MagicPacket is 6 x 0xFF then the MAC 16 times.
func MagicPacket(mac string) ([]byte, error) {
	if !macRe.MatchString(mac) {
		return nil, fmt.Errorf("%w: a MAC address looks like aa:bb:cc:dd:ee:ff", ErrInvalid)
	}
	hw, err := net.ParseMAC(strings.ReplaceAll(mac, "-", ":"))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	p := make([]byte, 0, 102)
	for range 6 {
		p = append(p, 0xFF)
	}
	for range 16 {
		p = append(p, hw...)
	}
	return p, nil
}

// Wake sends a Wake-on-LAN magic packet for mac to the broadcast address (ports 9 and 7).
func (s *System) Wake(ctx context.Context, mac, broadcast string) error {
	p, err := MagicPacket(mac)
	if err != nil {
		return err
	}
	ip := net.ParseIP(broadcast)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("%w: the broadcast address is an IPv4 address, like 192.168.1.255", ErrInvalid)
	}
	send := s.SendUDP
	if send == nil {
		send = func(addr string, b []byte) error {
			c, err := net.Dial("udp4", addr)
			if err != nil {
				return err
			}
			defer c.Close()
			_, err = c.Write(b)
			return err
		}
	}
	var last error
	sent := 0
	for _, port := range []string{"9", "7"} {
		if err := send(net.JoinHostPort(ip.String(), port), p); err != nil {
			last = err
		} else {
			sent++
		}
	}
	if sent == 0 {
		return last
	}
	return nil
}

var (
	bmcHost = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]{1,253}$`)
	bmcUser = regexp.MustCompile(`^[^\s'"\\]{1,64}$`)
)

// IPMIPower runs "ipmitool chassis power <action>" against a BMC over the network.
// The password goes in IPMI_PASSWORD (-E), never on the command line.
func (s *System) IPMIPower(ctx context.Context, host, user, password, action string) (string, error) {
	switch action {
	case "on", "off", "cycle", "reset", "soft", "status":
	default:
		return "", fmt.Errorf("%w: action is on, off, cycle, reset, soft or status", ErrInvalid)
	}
	if !bmcHost.MatchString(host) || strings.HasPrefix(host, "-") || !bmcUser.MatchString(user) || strings.HasPrefix(user, "-") {
		return "", fmt.Errorf("%w: check the BMC address and user", ErrInvalid)
	}
	if !s.look("ipmitool") {
		return "", fmt.Errorf("%w: ipmitool is not installed on this server", ErrUnsupported)
	}
	var b strings.Builder
	r, err := s.run(ctx, Cmd{Name: "ipmitool", Args: []string{"-I", "lanplus", "-H", host, "-U", user, "-E", "-N", "3", "-R", "2", "chassis", "power", action},
		Env: []string{"IPMI_PASSWORD=" + password}, Stdout: &b})
	if err != nil {
		return "", err
	}
	if r.Code != 0 {
		msg := strings.TrimSpace(r.Stderr)
		if msg == "" {
			msg = "ipmitool failed"
		}
		return "", fmt.Errorf("%s", lastLine(msg))
	}
	return strings.TrimSpace(b.String()), nil
}
