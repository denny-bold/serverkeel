// Package netdev reads network devices on the server's own network for the
// console: anything that answers SNMP (v1, v2c, v3), and the APIs of UniFi
// Network, MikroTik RouterOS (REST, v7), OPNsense and pfSense (with the
// pfSense REST API package). It also sweeps a subnet for SNMP devices, runs
// a few actions (reboot, check for and install updates, restart a UniFi
// device) and fetches config backups.
//
// Credentials arrive with each command and are never written to disk or
// echoed back. HTTPS devices usually have self-signed certificates, so the
// first successful read reports the certificate's SHA-256 fingerprint and
// the console sends it back as a pin from then on; a changed certificate
// then fails loudly instead of being trusted silently.
package netdev

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// Target is one device and how to reach it.
type Target struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"` // snmp | unifi | mikrotik | opnsense | pfsense
	Host   string `json:"host"`
	Port   int    `json:"port,omitempty"`
	Scheme string `json:"scheme,omitempty"` // https (default) or http, for the API kinds
	Pin    string `json:"pin,omitempty"`    // hex SHA-256 of the leaf certificate
	Verify bool   `json:"verify,omitempty"` // also require a certificate a CA vouches for

	// SNMP
	Version   string `json:"version,omitempty"` // 1 | 2c | 3
	Community string `json:"community,omitempty"`
	User      string `json:"user,omitempty"`
	Auth      string `json:"auth,omitempty"` // MD5 SHA SHA224 SHA256 SHA384 SHA512
	AuthPass  string `json:"auth_pass,omitempty"`
	Priv      string `json:"priv,omitempty"` // DES AES AES192 AES256 AES192C AES256C
	PrivPass  string `json:"priv_pass,omitempty"`

	// APIs
	APIKey    string `json:"api_key,omitempty"`
	APISecret string `json:"api_secret,omitempty"`
	Username  string `json:"username,omitempty"`
	Password  string `json:"password,omitempty"`
}

// Result is what one read found. Fields a device doesn't report stay empty.
type Result struct {
	ID          string `json:"id"`
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
	MS          int64  `json:"ms"`
	Fingerprint string `json:"fingerprint,omitempty"`

	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	Vendor      string   `json:"vendor,omitempty"`
	Model       string   `json:"model,omitempty"`
	Version     string   `json:"version,omitempty"`
	Serial      string   `json:"serial,omitempty"`
	ObjectID    string   `json:"object_id,omitempty"`
	Location    string   `json:"location,omitempty"`
	Contact     string   `json:"contact,omitempty"`
	UptimeS     *int64   `json:"uptime_s,omitempty"`
	CPUPct      *float64 `json:"cpu_pct,omitempty"`
	MemPct      *float64 `json:"mem_pct,omitempty"`
	TempC       *float64 `json:"temp_c,omitempty"`
	Clients     *int     `json:"clients,omitempty"`
	RxBps       *float64 `json:"rx_bps,omitempty"` // only when the device itself reports a rate
	TxBps       *float64 `json:"tx_bps,omitempty"`

	Interfaces []Interface `json:"interfaces,omitempty"`
	Gateways   []Gateway   `json:"gateways,omitempty"`
	Devices    []Device    `json:"devices,omitempty"`
	Neighbors  []Neighbor  `json:"neighbors,omitempty"`
	Update     *Update     `json:"update,omitempty"`
	Notes      []string    `json:"notes,omitempty"` // parts that couldn't be read, in words
}

// Interface is a port, VLAN, bridge or tunnel with its counters.
type Interface struct {
	Name      string   `json:"name"`
	Alias     string   `json:"alias,omitempty"`
	Type      string   `json:"type,omitempty"` // ether wifi vlan bridge lag loopback tunnel other
	Up        bool     `json:"up"`
	AdminUp   bool     `json:"admin_up"`
	SpeedMbps int64    `json:"speed_mbps,omitempty"`
	MAC       string   `json:"mac,omitempty"`
	InBytes   *uint64  `json:"in_bytes,omitempty"`
	OutBytes  *uint64  `json:"out_bytes,omitempty"`
	InErrors  *uint64  `json:"in_errors,omitempty"`
	OutErrors *uint64  `json:"out_errors,omitempty"`
	Addrs     []string `json:"addrs,omitempty"`
}

// Gateway is an upstream the device monitors (WAN links, default routes).
type Gateway struct {
	Name      string   `json:"name"`
	Address   string   `json:"address,omitempty"`
	Up        bool     `json:"up"`
	Status    string   `json:"status,omitempty"`
	LatencyMS *float64 `json:"latency_ms,omitempty"`
	LossPct   *float64 `json:"loss_pct,omitempty"`
}

// Device is a device managed by a controller (UniFi access points, switches, gateways).
type Device struct {
	ID      string   `json:"id"`
	Site    string   `json:"site,omitempty"`
	Name    string   `json:"name"`
	Model   string   `json:"model,omitempty"`
	MAC     string   `json:"mac,omitempty"`
	IP      string   `json:"ip,omitempty"`
	State   string   `json:"state,omitempty"`
	Up      bool     `json:"up"`
	Version string   `json:"version,omitempty"`
	Update  bool     `json:"update,omitempty"`
	UptimeS *int64   `json:"uptime_s,omitempty"`
	CPUPct  *float64 `json:"cpu_pct,omitempty"`
	MemPct  *float64 `json:"mem_pct,omitempty"`
	RxBps   *float64 `json:"rx_bps,omitempty"`
	TxBps   *float64 `json:"tx_bps,omitempty"`
}

// Neighbor is a device seen on a port (LLDP, MikroTik neighbor discovery).
type Neighbor struct {
	Local      string `json:"local"`
	RemoteName string `json:"remote_name,omitempty"`
	RemotePort string `json:"remote_port,omitempty"`
	RemoteMAC  string `json:"remote_mac,omitempty"`
	RemoteIP   string `json:"remote_ip,omitempty"`
	Platform   string `json:"platform,omitempty"`
}

// Update is the device's own view of its firmware.
type Update struct {
	Available bool   `json:"available"`
	Current   string `json:"current,omitempty"`
	Latest    string `json:"latest,omitempty"`
	Text      string `json:"text,omitempty"`
}

// Kinds this package can read.
var Kinds = map[string]bool{"snmp": true, "unifi": true, "mikrotik": true, "opnsense": true, "pfsense": true}

// Actions per kind. "restart_device" takes a device ID (UniFi).
var Actions = map[string][]string{
	"unifi":    {"restart_device"},
	"mikrotik": {"reboot", "check_update", "install_update"},
	"opnsense": {"reboot", "check_update", "install_update"},
	"pfsense":  {"reboot"},
}

// Backups lists the kinds whose config can be fetched.
var Backups = map[string]bool{"mikrotik": true, "opnsense": true}

func (t *Target) check() error {
	if !Kinds[t.Kind] {
		return fmt.Errorf("unknown device kind %q", t.Kind)
	}
	h := strings.TrimSpace(t.Host)
	if h == "" || len(h) > 253 || strings.ContainsAny(h, "/\\?#@ \t\r\n") {
		return errors.New("the address must be a host name or an IP address")
	}
	if t.Port < 0 || t.Port > 65535 {
		return errors.New("the port must be between 1 and 65535")
	}
	if t.Scheme != "" && t.Scheme != "https" && t.Scheme != "http" {
		return errors.New("the scheme must be https or http")
	}
	t.Host = strings.Trim(h, "[]")
	return nil
}

func (t *Target) port(def int) int {
	if t.Port > 0 {
		return t.Port
	}
	return def
}

func (t *Target) addr(def int) string { return net.JoinHostPort(t.Host, strconv.Itoa(t.port(def))) }

// Poll reads one device.
func Poll(ctx context.Context, t Target) Result {
	start := time.Now()
	r := Result{ID: t.ID}
	if err := t.check(); err != nil {
		r.Error = err.Error()
		return r
	}
	var err error
	switch t.Kind {
	case "snmp":
		err = pollSNMP(ctx, t, &r)
	case "unifi":
		err = pollUniFi(ctx, t, &r)
	case "mikrotik":
		err = pollMikroTik(ctx, t, &r)
	case "opnsense":
		err = pollOPNsense(ctx, t, &r)
	case "pfsense":
		err = pollPfSense(ctx, t, &r)
	}
	r.MS = time.Since(start).Milliseconds()
	if err != nil {
		r.Error = trim(err.Error(), 400)
		return r
	}
	r.OK = true
	return r
}

// Act runs an action on a device and says what happened.
func Act(ctx context.Context, t Target, action, device string) (string, error) {
	if err := t.check(); err != nil {
		return "", err
	}
	ok := false
	for _, a := range Actions[t.Kind] {
		ok = ok || a == action
	}
	if !ok {
		return "", fmt.Errorf("%s can't do %q", t.Kind, action)
	}
	switch t.Kind {
	case "unifi":
		return actUniFi(ctx, t, action, device)
	case "mikrotik":
		return actMikroTik(ctx, t, action)
	case "opnsense":
		return actOPNsense(ctx, t, action)
	case "pfsense":
		return actPfSense(ctx, t, action)
	}
	return "", errors.New("no actions for this kind")
}

// Backup fetches the device's configuration as text.
func Backup(ctx context.Context, t Target) (string, string, error) {
	if err := t.check(); err != nil {
		return "", "", err
	}
	switch t.Kind {
	case "mikrotik":
		return backupMikroTik(ctx, t)
	case "opnsense":
		return backupOPNsense(ctx, t)
	}
	return "", "", fmt.Errorf("config backups aren't available for %s", t.Kind)
}

func trim(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func f64(v float64) *float64 { return &v }
func i64(v int64) *int64     { return &v }
func u64(v uint64) *uint64   { return &v }

// num reads a number from JSON that may be a number or a string ("12.5", "3 %", "1.2 ms").
func num(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case string:
		s := strings.TrimSpace(x)
		end := 0
		for end < len(s) && (s[end] == '-' || s[end] == '.' || (s[end] >= '0' && s[end] <= '9')) {
			end++
		}
		if end == 0 {
			return 0, false
		}
		f, err := strconv.ParseFloat(s[:end], 64)
		return f, err == nil
	case bool:
		return 0, false
	}
	return 0, false
}

func pnum(v any) *float64 {
	if f, ok := num(v); ok {
		return &f
	}
	return nil
}

func unum(v any) *uint64 {
	if f, ok := num(v); ok && f >= 0 {
		return u64(uint64(f))
	}
	return nil
}

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}

func truthy(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return x == "true" || x == "yes" || x == "1"
	case float64:
		return x != 0
	}
	return false
}

// duration parses "1w2d3h4m5s" (RouterOS) and "3 days, 01:02:03" / "1 Day 02 Hours 03 Minutes 04 Seconds".
func duration(s string) (int64, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return 0, false
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n, true
	}
	unit := map[string]int64{"w": 604800, "week": 604800, "weeks": 604800, "d": 86400, "day": 86400, "days": 86400,
		"h": 3600, "hour": 3600, "hours": 3600, "m": 60, "min": 60, "mins": 60, "minute": 60, "minutes": 60,
		"s": 1, "sec": 1, "secs": 1, "second": 1, "seconds": 1}
	var total int64
	found := false
	// clock part "01:02:03"
	if i := strings.LastIndex(s, " "); strings.Count(s, ":") == 2 {
		clock := s
		if i >= 0 {
			clock = s[i+1:]
			s = s[:i]
		} else {
			s = ""
		}
		p := strings.Split(clock, ":")
		h, e1 := strconv.ParseInt(p[0], 10, 64)
		m, e2 := strconv.ParseInt(p[1], 10, 64)
		sec, e3 := strconv.ParseInt(p[2], 10, 64)
		if e1 == nil && e2 == nil && e3 == nil {
			total += h*3600 + m*60 + sec
			found = true
		}
	}
	s = strings.NewReplacer(",", " ").Replace(s)
	i := 0
	for i < len(s) {
		for i < len(s) && s[i] == ' ' {
			i++
		}
		j := i
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		if j == i {
			break
		}
		n, _ := strconv.ParseInt(s[i:j], 10, 64)
		for j < len(s) && s[j] == ' ' {
			j++
		}
		k := j
		for k < len(s) && s[k] >= 'a' && s[k] <= 'z' {
			k++
		}
		// RouterOS packs units: "2d20h12m20s"
		if u, ok := unit[s[j:k]]; ok {
			total += n * u
			found = true
		} else if k > j {
			// "2d20h": take the first letter as the unit and continue right after it
			if u, ok := unit[s[j:j+1]]; ok {
				total += n * u
				found = true
				k = j + 1
			}
		}
		i = k
	}
	return total, found
}
