package netdev

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

// OPNsense's API with a key and secret (System › Access › Users › API keys),
// HTTP Basic. Reading needs the Dashboard, Diagnostics, Gateways and
// Firmware privileges; reboot and updates need System: Firmware.

func opnsenseAPI(t Target) (*api, error) {
	if t.APIKey == "" || t.APISecret == "" {
		return nil, errors.New("OPNsense needs an API key and secret")
	}
	return newAPI(t, 443, "/api", func(r *http.Request) { r.SetBasicAuth(t.APIKey, t.APISecret) }), nil
}

var opnLabel = regexp.MustCompile(`^\[([^\]]+)\]`)

func pollOPNsense(ctx context.Context, t Target, r *Result) error {
	a, err := opnsenseAPI(t)
	if err != nil {
		return err
	}
	defer func() { r.Fingerprint = a.fingerprint() }()
	r.Vendor, r.Model = "Deciso", "OPNsense"

	var fw map[string]any
	if err := a.getJSON(ctx, "/core/firmware/status", &fw); err != nil {
		return err
	}
	prod, _ := fw["product"].(map[string]any)
	cur := str(prod["product_version"])
	if cur == "" {
		cur = str(fw["product_version"])
	}
	latest := str(prod["product_latest"])
	if latest == "" {
		latest = str(fw["product_new_version"])
	}
	st := str(fw["status"])
	r.Version = cur
	r.Update = &Update{Current: cur, Latest: latest, Text: trim(str(fw["status_msg"]), 300),
		Available: st == "update" || st == "upgrade" || (latest != "" && cur != "" && latest != cur)}

	var sys map[string]any
	if a.getJSON(ctx, "/diagnostics/system/systemInformation", &sys) == nil {
		r.Name = str(sys["name"])
		if v, ok := sys["versions"].([]any); ok && len(v) > 0 {
			parts := make([]string, 0, len(v))
			for _, x := range v {
				parts = append(parts, str(x))
			}
			r.Description = trim(strings.Join(parts, ", "), 300)
		}
	}
	var res map[string]any
	if a.getJSON(ctx, "/diagnostics/system/systemResources", &res) == nil {
		if m, ok := res["memory"].(map[string]any); ok {
			tot, ok1 := num(m["total"])
			used, ok2 := num(m["used"])
			if ok1 && ok2 && tot > 0 {
				r.MemPct = f64(100 * used / tot)
			}
		}
	}
	var tm map[string]any
	if a.getJSON(ctx, "/diagnostics/system/systemTime", &tm) == nil {
		if s, ok := duration(str(tm["uptime"])); ok {
			r.UptimeS = i64(s)
		}
	}
	var temps []map[string]any
	if a.getJSON(ctx, "/diagnostics/system/systemTemperature", &temps) == nil {
		for _, x := range temps {
			if v, ok := num(x["temperature"]); ok && (r.TempC == nil || v > *r.TempC) {
				r.TempC = f64(v)
			}
		}
	}

	// Interfaces: flags and addresses from the config, counters from the statistics.
	var conf map[string]map[string]any
	if err := a.getJSON(ctx, "/diagnostics/interface/getInterfaceConfig", &conf); err != nil {
		r.Notes = append(r.Notes, "interfaces: "+trim(err.Error(), 150))
	}
	var stats struct {
		Statistics map[string]map[string]any `json:"statistics"`
	}
	_ = a.getJSON(ctx, "/diagnostics/interface/getInterfaceStatistics", &stats)
	type counters struct {
		in, out, ie, oe *uint64
		label           string
	}
	byDev := map[string]*counters{}
	for key, s := range stats.Statistics {
		dev := str(s["name"])
		if dev == "" {
			continue
		}
		c := byDev[dev]
		if c == nil {
			c = &counters{}
			byDev[dev] = c
		}
		take := func(dst **uint64, v any) {
			if u := unum(v); u != nil && (*dst == nil || *u > **dst) {
				*dst = u
			}
		}
		take(&c.in, s["received-bytes"])
		take(&c.out, s["sent-bytes"])
		take(&c.ie, s["received-errors"])
		take(&c.oe, s["send-errors"])
		if m := opnLabel.FindStringSubmatch(key); m != nil && c.label == "" {
			c.label = m[1]
		}
	}
	devs := make([]string, 0, len(conf))
	for d := range conf {
		devs = append(devs, d)
	}
	sort.Strings(devs)
	for _, d := range devs {
		c := conf[d]
		flags := map[string]bool{}
		if fl, ok := c["flags"].([]any); ok {
			for _, f := range fl {
				flags[strings.ToLower(str(f))] = true
			}
		}
		in := Interface{Name: d, AdminUp: flags["up"], MAC: str(c["macaddr"]), Type: opnType(d)}
		status := strings.ToLower(str(c["status"]))
		in.Up = flags["up"] && (status == "" || status == "active" || status == "associated" || status == "running")
		if v4, ok := c["ipv4"].([]any); ok {
			for _, x := range v4 {
				if m, ok := x.(map[string]any); ok && str(m["ipaddr"]) != "" {
					in.Addrs = append(in.Addrs, str(m["ipaddr"])+"/"+str(m["subnetbits"]))
				}
			}
		}
		if s := byDev[d]; s != nil {
			in.InBytes, in.OutBytes, in.InErrors, in.OutErrors, in.Alias = s.in, s.out, s.ie, s.oe, s.label
		}
		if m := str(c["media"]); m != "" {
			in.SpeedMbps = mediaSpeed(m)
		}
		r.Interfaces = append(r.Interfaces, in)
		if len(r.Interfaces) >= maxInterfaces {
			break
		}
	}

	var gw struct {
		Items []map[string]any `json:"items"`
	}
	if a.getJSON(ctx, "/routes/gateway/status", &gw) == nil {
		for _, g := range gw.Items {
			s := strings.ToLower(str(g["status"]))
			text := str(g["status_translated"])
			if text == "" {
				text = s
			}
			r.Gateways = append(r.Gateways, Gateway{Name: str(g["name"]), Address: str(g["address"]), Status: text,
				Up: s != "down" && s != "force_down", LatencyMS: pnum(g["delay"]), LossPct: pnum(g["loss"])})
		}
	}
	return nil
}

func opnType(dev string) string {
	switch {
	case strings.HasPrefix(dev, "lo"):
		return "loopback"
	case strings.Contains(dev, "_vlan") || strings.HasPrefix(dev, "vlan") || strings.Contains(dev, "."):
		return "vlan"
	case strings.HasPrefix(dev, "bridge"):
		return "bridge"
	case strings.HasPrefix(dev, "lagg"):
		return "lag"
	case strings.HasPrefix(dev, "wg") || strings.HasPrefix(dev, "ovpn") || strings.HasPrefix(dev, "gif") || strings.HasPrefix(dev, "gre") ||
		strings.HasPrefix(dev, "tun") || strings.HasPrefix(dev, "ipsec") || strings.HasPrefix(dev, "enc") || strings.HasPrefix(dev, "pppoe"):
		return "tunnel"
	case strings.HasPrefix(dev, "pflog") || strings.HasPrefix(dev, "pfsync"):
		return "other"
	case strings.HasPrefix(dev, "ath") || strings.HasPrefix(dev, "wlan"):
		return "wifi"
	}
	return "ether"
}

// mediaSpeed reads "Ethernet autoselect (1000baseT <full-duplex>)".
func mediaSpeed(m string) int64 {
	for _, p := range []struct {
		k string
		v int64
	}{{"100000base", 100000}, {"40Gbase", 40000}, {"25Gbase", 25000}, {"10Gbase", 10000}, {"5000base", 5000}, {"2500base", 2500}, {"1000base", 1000}, {"100base", 100}, {"10base", 10}} {
		if strings.Contains(m, p.k) {
			return p.v
		}
	}
	return 0
}

func actOPNsense(ctx context.Context, t Target, action string) (string, error) {
	a, err := opnsenseAPI(t)
	if err != nil {
		return "", err
	}
	switch action {
	case "reboot":
		if err := a.postJSON(ctx, "/core/system/reboot", nil, nil); err != nil && !gone(err) {
			return "", err
		}
		return "OPNsense is rebooting.", nil
	case "check_update":
		if err := a.postJSON(ctx, "/core/firmware/check", nil, nil); err != nil {
			return "", err
		}
		return "OPNsense is checking for updates; the result shows at the next read.", nil
	case "install_update":
		var res map[string]any
		if err := a.postJSON(ctx, "/core/firmware/update", nil, &res); err != nil {
			return "", err
		}
		if st := str(res["status"]); st != "" && st != "ok" {
			return "", fmt.Errorf("OPNsense said: %s", trim(st, 200))
		}
		return "OPNsense is installing updates and may reboot.", nil
	}
	return "", fmt.Errorf("unknown action %q", action)
}

func backupOPNsense(ctx context.Context, t Target) (string, string, error) {
	a, err := opnsenseAPI(t)
	if err != nil {
		return "", "", err
	}
	b, err := a.do(ctx, http.MethodGet, "/core/backup/download/this", nil)
	if err != nil {
		var he *HTTPError
		if errors.As(err, &he) && (he.Status == 404 || he.Status == 403) {
			return "", a.fingerprint(), errors.New("couldn't download the configuration: it needs OPNsense 23.7 or newer and the Diagnostics: Configuration History privilege")
		}
		return "", a.fingerprint(), err
	}
	s := string(b)
	if !strings.Contains(s, "<opnsense") {
		return "", a.fingerprint(), errors.New("the download wasn't an OPNsense configuration")
	}
	return s, a.fingerprint(), nil
}
