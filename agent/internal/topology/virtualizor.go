package topology

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Virtualizor is what a Virtualizor node knows about its VPSes. The master
// lists every VPS in the cluster through its admin API (using its own key
// from universal.php, or the one in agent.yaml); any node adds the libvirt
// UUID, state and size of the KVM domains it runs itself, so VPSes that have
// an agent match their machine by DMI UUID.
type Virtualizor struct {
	Role   string `json:"role"`             // master | slave
	Source string `json:"source"`           // api | local
	Kernel string `json:"kernel,omitempty"` // kvm, openvz, xen, lxc, proxk, ...
	Master string `json:"master,omitempty"` // a slave's master IP
	Error  string `json:"error,omitempty"`  // why the API could not be used (never contains the key)
	Guests []VPS  `json:"guests"`
}

type VPS struct {
	VPSID    int      `json:"vpsid,omitempty"`
	Name     string   `json:"name"` // vps_name: also the libvirt domain name (v1001)
	Hostname string   `json:"hostname,omitempty"`
	UUID     string   `json:"uuid,omitempty"` // libvirt / DMI UUID, when the VPS runs on this node
	Virt     string   `json:"virt,omitempty"`
	Status   string   `json:"status,omitempty"` // running | stopped | suspended
	Cores    int      `json:"cores,omitempty"`
	MemoryMB int      `json:"memory_mb,omitempty"`
	DiskGB   int      `json:"disk_gb,omitempty"`
	IPs      []string `json:"ips,omitempty"`
	OS       string   `json:"os,omitempty"`
	Server   string   `json:"server,omitempty"` // node name in Virtualizor
	User     string   `json:"user,omitempty"`   // owner's email
	Local    bool     `json:"local,omitempty"`  // runs on this node
}

var vzGlobal = regexp.MustCompile(`\$globals\[\s*['"](key|pass|slave|masterip|kernel)['"]\s*\]\s*=\s*['"]?([^'";]*)['"]?\s*;`)

func (s *Scanner) virtualizor(ctx context.Context) *Virtualizor {
	conf := s.read("usr/local/virtualizor/universal.php")
	if conf == "" {
		return nil
	}
	g := map[string]string{}
	for _, m := range vzGlobal.FindAllStringSubmatch(conf, -1) {
		g[m[1]] = strings.TrimSpace(m[2])
	}
	vz := &Virtualizor{Role: "master", Kernel: g["kernel"], Guests: []VPS{}}
	if g["slave"] != "" && g["slave"] != "0" {
		vz.Role, vz.Master = "slave", g["masterip"]
	}
	local := s.localDomains(ctx)

	key, pass := s.VzKey, s.VzPass
	if key == "" && vz.Role == "master" {
		key, pass = g["key"], g["pass"]
	}
	if key != "" && pass != "" && (vz.Role == "master" || s.VzKey != "") {
		list, err := s.vzList(ctx, key, pass)
		if err == nil {
			vz.Source, vz.Guests = "api", list
		} else {
			vz.Error = err.Error()
		}
	}
	if vz.Source == "" {
		vz.Source = "local"
		for _, d := range local {
			vz.Guests = append(vz.Guests, d)
		}
	} else {
		for i := range vz.Guests {
			if d, ok := local[vz.Guests[i].Name]; ok {
				v := &vz.Guests[i]
				v.UUID, v.Local = d.UUID, true
				if v.Status == "" || v.Status == "running" || v.Status == "stopped" {
					v.Status = d.Status
				}
			}
		}
	}
	sort.Slice(vz.Guests, func(i, j int) bool {
		if vz.Guests[i].VPSID != vz.Guests[j].VPSID {
			return vz.Guests[i].VPSID < vz.Guests[j].VPSID
		}
		return vz.Guests[i].Name < vz.Guests[j].Name
	})
	if len(vz.Guests) > 2000 {
		vz.Guests = vz.Guests[:2000]
	}
	return vz
}

// vzList pages through act=vs on the admin API.
func (s *Scanner) vzList(ctx context.Context, key, pass string) ([]VPS, error) {
	base := strings.TrimRight(s.VzURL, "/")
	if base == "" {
		base = "https://127.0.0.1:4085"
	}
	get := s.VzHTTP
	if get == nil {
		if s.fixture() {
			return nil, errors.New("no API in tests")
		}
		get = vzHTTP
	}
	const per = 500
	seen := map[int]bool{}
	var out []VPS
	for page := 1; page <= 40; page++ {
		q := url.Values{"act": {"vs"}, "api": {"json"}, "adminapikey": {key}, "adminapipass": {pass},
			"page": {strconv.Itoa(page)}, "reslen": {strconv.Itoa(per)}}
		body, err := get(ctx, base+"/index.php?"+q.Encode())
		if err != nil {
			return nil, err
		}
		var resp struct {
			VS    json.RawMessage `json:"vs"`
			Error any             `json:"error"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, errors.New("the Virtualizor API did not answer with JSON (wrong key or URL?)")
		}
		if msg := vzError(resp.Error); msg != "" && len(resp.VS) == 0 {
			return nil, fmt.Errorf("Virtualizor API: %s", msg)
		}
		rows := map[string]map[string]any{}
		_ = json.Unmarshal(resp.VS, &rows) // an empty page is [] in PHP, not {}
		added := 0
		for _, r := range rows {
			v := parseVPS(r)
			if v.Name == "" || seen[v.VPSID] {
				continue
			}
			seen[v.VPSID] = true
			out = append(out, v)
			added++
		}
		if added < per {
			break
		}
	}
	return out, nil
}

func vzError(e any) string {
	switch v := e.(type) {
	case string:
		return v
	case []any:
		if len(v) > 0 {
			return fmt.Sprint(v[0])
		}
	case map[string]any:
		for _, m := range v {
			return fmt.Sprint(m)
		}
	}
	return ""
}

func parseVPS(r map[string]any) VPS {
	v := VPS{
		VPSID:    anyInt(r["vpsid"]),
		Name:     anyStr(r["vps_name"]),
		Hostname: anyStr(r["hostname"]),
		Virt:     anyStr(r["virt"]),
		Cores:    anyInt(r["cores"]),
		MemoryMB: anyInt(r["ram"]),
		DiskGB:   anyInt(r["space"]),
		OS:       anyStr(r["os_name"]),
		Server:   anyStr(r["server_name"]),
		User:     anyStr(r["email"]),
	}
	switch ips := r["ips"].(type) {
	case map[string]any:
		for _, ip := range ips {
			v.IPs = append(v.IPs, anyStr(ip))
		}
	case []any:
		for _, ip := range ips {
			v.IPs = append(v.IPs, anyStr(ip))
		}
	}
	sort.Strings(v.IPs)
	v.IPs = mergeIPs(nil, v.IPs)
	if st, ok := r["status"]; ok {
		switch anyInt(st) {
		case 1:
			v.Status = "running"
		case 2:
			v.Status = "suspended"
		default:
			v.Status = "stopped"
		}
	}
	if anyInt(r["suspended"]) == 1 {
		v.Status = "suspended"
	}
	return v
}

func anyStr(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}

func anyInt(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(t), 64)
		return int(f)
	case bool:
		if t {
			return 1
		}
	}
	return 0
}

// vzHTTP calls the admin API. Its certificate is self-signed, so verification
// is skipped only for this machine's own address.
func vzHTTP(ctx context.Context, raw string) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("bad Virtualizor API URL")
	}
	host := u.Hostname()
	local := host == "localhost"
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		local = true
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: local}} //nolint:gosec // loopback only
	c := &http.Client{Transport: tr, Timeout: 20 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, errors.New("bad Virtualizor API URL")
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach the Virtualizor API on %s", u.Host) // no query: it holds the key
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Virtualizor API answered HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 32<<20))
}

// localDomains lists the KVM domains libvirt runs on this node.
func (s *Scanner) localDomains(ctx context.Context) map[string]VPS {
	out := map[string]VPS{}
	names, err := s.exec(ctx, 10*time.Second, "virsh", "list", "--all", "--name")
	if err != nil {
		return out
	}
	for _, name := range strings.Fields(string(names)) {
		if len(out) >= 2000 {
			break
		}
		info, err := s.exec(ctx, 5*time.Second, "virsh", "dominfo", name)
		if err != nil {
			continue
		}
		v := VPS{Name: name, Virt: "kvm", Local: true}
		for _, line := range strings.Split(string(info), "\n") {
			k, val, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			val = strings.TrimSpace(val)
			switch strings.TrimSpace(k) {
			case "UUID":
				v.UUID = strings.ToLower(val)
			case "State":
				switch val {
				case "running", "idle", "in shutdown":
					v.Status = "running"
				case "paused", "pmsuspended":
					v.Status = "paused"
				default:
					v.Status = "stopped"
				}
			case "CPU(s)":
				v.Cores, _ = strconv.Atoi(val)
			case "Max memory":
				if f := strings.Fields(val); len(f) > 0 {
					kib, _ := strconv.Atoi(f[0])
					v.MemoryMB = kib / 1024
				}
			}
		}
		out[name] = v
	}
	return out
}
