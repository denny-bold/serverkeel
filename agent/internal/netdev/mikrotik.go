package netdev

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// MikroTik RouterOS v7 REST API (www-ssl service, or www from 7.9), HTTP
// Basic with a RouterOS user. A read-only group with the api, rest-api and
// read policies is enough to watch; reboot needs reboot, updates need write.

func mikrotikAPI(t Target) (*api, error) {
	if t.Username == "" {
		return nil, errors.New("MikroTik needs a RouterOS user name")
	}
	return newAPI(t, 443, "/rest", func(r *http.Request) { r.SetBasicAuth(t.Username, t.Password) }), nil
}

func pollMikroTik(ctx context.Context, t Target, r *Result) error {
	a, err := mikrotikAPI(t)
	if err != nil {
		return err
	}
	defer func() { r.Fingerprint = a.fingerprint() }()
	var res map[string]any
	if err := a.getJSON(ctx, "/system/resource", &res); err != nil {
		var he *HTTPError
		if errors.As(err, &he) && he.Status == 404 {
			return errors.New("no REST API here: it needs RouterOS 7.1 or newer with the www-ssl service on")
		}
		return err
	}
	r.Vendor = "MikroTik"
	r.Model = str(res["board-name"])
	r.Version = strings.TrimSpace(strings.Split(str(res["version"]), " ")[0])
	r.Description = strings.TrimSpace("RouterOS " + str(res["version"]) + " " + str(res["architecture-name"]))
	if s, ok := duration(str(res["uptime"])); ok {
		r.UptimeS = i64(s)
	}
	r.CPUPct = pnum(res["cpu-load"])
	if tot, ok := num(res["total-memory"]); ok && tot > 0 {
		if free, ok := num(res["free-memory"]); ok {
			r.MemPct = f64(100 * (tot - free) / tot)
		}
	}
	var id map[string]any
	if a.getJSON(ctx, "/system/identity", &id) == nil {
		r.Name = str(id["name"])
	}
	var rb map[string]any
	if a.getJSON(ctx, "/system/routerboard", &rb) == nil && truthy(rb["routerboard"]) {
		r.Serial = str(rb["serial-number"])
		if m := str(rb["model"]); m != "" {
			r.Model = m
		}
	}
	var health []map[string]any
	if a.getJSON(ctx, "/system/health", &health) == nil {
		for _, h := range health {
			if strings.Contains(str(h["name"]), "temperature") {
				if v, ok := num(h["value"]); ok && (r.TempC == nil || v > *r.TempC) {
					r.TempC = f64(v)
				}
			}
		}
	}

	var ifs []map[string]any
	if err := a.getJSON(ctx, "/interface", &ifs); err != nil {
		r.Notes = append(r.Notes, "interfaces: "+trim(err.Error(), 150))
	}
	addrs := map[string][]string{}
	var ips []map[string]any
	if a.getJSON(ctx, "/ip/address", &ips) == nil {
		for _, ip := range ips {
			if !truthy(ip["disabled"]) {
				addrs[str(ip["interface"])] = append(addrs[str(ip["interface"])], str(ip["address"]))
			}
		}
	}
	types := map[string]string{"ether": "ether", "wlan": "wifi", "wifi": "wifi", "wifiwave2": "wifi", "vlan": "vlan", "bridge": "bridge", "bond": "lag",
		"loopback": "loopback", "pppoe-out": "tunnel", "wg": "tunnel", "gre-tunnel": "tunnel", "eoip": "tunnel", "ipip-tunnel": "tunnel", "l2tp-out": "tunnel", "ovpn-client": "tunnel", "sstp-out": "tunnel"}
	for i, f := range ifs {
		if i >= maxInterfaces {
			break
		}
		typ := types[str(f["type"])]
		if typ == "" {
			typ = "other"
		}
		r.Interfaces = append(r.Interfaces, Interface{
			Name: str(f["name"]), Alias: str(f["comment"]), Type: typ, Up: truthy(f["running"]), AdminUp: !truthy(f["disabled"]),
			MAC: strings.ToLower(str(f["mac-address"])), InBytes: unum(f["rx-byte"]), OutBytes: unum(f["tx-byte"]),
			InErrors: unum(f["rx-error"]), OutErrors: unum(f["tx-error"]), Addrs: addrs[str(f["name"])],
		})
	}

	// Default routes: up when RouterOS considers them active.
	var routes []map[string]any
	if a.getJSON(ctx, "/ip/route?dst-address=0.0.0.0/0", &routes) == nil {
		for _, rt := range routes {
			if truthy(rt["disabled"]) {
				continue
			}
			gw := str(rt["gateway"])
			name := gw
			if c := str(rt["comment"]); c != "" {
				name = c
			}
			up := truthy(rt["active"])
			st := "active"
			if !up {
				st = "inactive"
			}
			r.Gateways = append(r.Gateways, Gateway{Name: trim(name, 80), Address: gw, Up: up, Status: st})
		}
	}

	var nb []map[string]any
	if a.getJSON(ctx, "/ip/neighbor", &nb) == nil {
		for i, n := range nb {
			if i >= maxNeighbors {
				break
			}
			r.Neighbors = append(r.Neighbors, Neighbor{Local: str(n["interface"]), RemoteName: str(n["identity"]), RemotePort: str(n["interface-name"]),
				RemoteMAC: strings.ToLower(str(n["mac-address"])), RemoteIP: str(n["address"]), Platform: strings.TrimSpace(str(n["platform"]) + " " + str(n["board"]))})
		}
	}

	var leases []map[string]any
	if a.getJSON(ctx, "/ip/dhcp-server/lease?status=bound&.proplist=address", &leases) == nil {
		n := len(leases)
		r.Clients = &n
	}

	var up map[string]any
	if a.getJSON(ctx, "/system/package/update", &up) == nil {
		cur, latest := str(up["installed-version"]), str(up["latest-version"])
		if cur == "" {
			cur = r.Version
		}
		r.Update = &Update{Current: cur, Latest: latest, Text: str(up["status"]), Available: latest != "" && cur != "" && latest != cur}
	}
	return nil
}

func actMikroTik(ctx context.Context, t Target, action string) (string, error) {
	a, err := mikrotikAPI(t)
	if err != nil {
		return "", err
	}
	switch action {
	case "reboot":
		if err := a.postJSON(ctx, "/system/reboot", nil, nil); err != nil && !gone(err) {
			return "", err
		}
		return "The router is rebooting.", nil
	case "check_update":
		var res []map[string]any
		if err := a.postJSON(ctx, "/system/package/update/check-for-updates", map[string]any{"once": ""}, &res); err != nil {
			var one map[string]any
			if err2 := a.getJSON(ctx, "/system/package/update", &one); err2 != nil {
				return "", err
			}
			return describeMikroTikUpdate(one), nil
		}
		var one map[string]any
		if a.getJSON(ctx, "/system/package/update", &one) == nil {
			return describeMikroTikUpdate(one), nil
		}
		return "Checked for updates.", nil
	case "install_update":
		if err := a.postJSON(ctx, "/system/package/update/install", nil, nil); err != nil && !gone(err) {
			return "", err
		}
		return "RouterOS is downloading the update and will reboot to install it.", nil
	}
	return "", fmt.Errorf("unknown action %q", action)
}

func describeMikroTikUpdate(u map[string]any) string {
	cur, latest, st := str(u["installed-version"]), str(u["latest-version"]), str(u["status"])
	switch {
	case latest != "" && latest != cur:
		return fmt.Sprintf("RouterOS %s is available (running %s).", latest, cur)
	case latest != "":
		return fmt.Sprintf("RouterOS %s is the latest on the %s channel.", cur, str(u["channel"]))
	case st != "":
		return st
	}
	return "Checked for updates."
}

func backupMikroTik(ctx context.Context, t Target) (string, string, error) {
	a, err := mikrotikAPI(t)
	if err != nil {
		return "", "", err
	}
	var res map[string]any
	if err := a.postJSON(ctx, "/execute", map[string]any{"script": "/export terse", "as-string": ""}, &res); err != nil {
		return "", a.fingerprint(), fmt.Errorf("couldn't export the configuration (needs RouterOS 7.x and a user with the write policy): %w", err)
	}
	out := str(res["ret"])
	if strings.TrimSpace(out) == "" {
		return "", a.fingerprint(), errors.New("the router returned an empty export")
	}
	return out, a.fingerprint(), nil
}
