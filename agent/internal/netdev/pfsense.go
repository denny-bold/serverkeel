package netdev

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// pfSense has no built-in API; this reads the pfSense REST API package (v2,
// github.com/pfrest/pfSense-pkg-RESTAPI) with an API key (System › REST API
// › Keys). Without the package, add the firewall as an SNMP device instead.

func pfsenseAPI(t Target) (*api, error) {
	if t.APIKey == "" {
		return nil, errors.New("pfSense needs a REST API key")
	}
	return newAPI(t, 443, "/api/v2", func(r *http.Request) { r.Header.Set("X-API-Key", t.APIKey) }), nil
}

type pfResp struct {
	Code    int    `json:"code"`
	Status  string `json:"status"`
	Message string `json:"message"`
	Data    any    `json:"data"`
}

func (a *api) pf(ctx context.Context, path string) (any, error) {
	var r pfResp
	if err := a.getJSON(ctx, path, &r); err != nil {
		var he *HTTPError
		if errors.As(err, &he) && he.Status == 404 && path == "/status/system" {
			return nil, errors.New("no REST API here: install the pfSense REST API package (v2), or add the firewall as an SNMP device")
		}
		return nil, err
	}
	return r.Data, nil
}

func pollPfSense(ctx context.Context, t Target, r *Result) error {
	a, err := pfsenseAPI(t)
	if err != nil {
		return err
	}
	defer func() { r.Fingerprint = a.fingerprint() }()
	r.Vendor, r.Model = "Netgate", "pfSense"
	d, err := a.pf(ctx, "/status/system")
	if err != nil {
		return err
	}
	sys, _ := d.(map[string]any)
	if p := str(sys["platform"]); p != "" {
		r.Model = "pfSense " + p
	}
	r.Serial = str(sys["serial"])
	r.CPUPct, r.MemPct, r.TempC = pnum(sys["cpu_usage"]), pnum(sys["mem_usage"]), pnum(sys["temp_c"])
	if s, ok := duration(str(sys["uptime"])); ok {
		r.UptimeS = i64(s)
	}
	r.Description = trim(str(sys["cpu_model"]), 200)
	if v, err := a.pf(ctx, "/system/version"); err == nil {
		if m, ok := v.(map[string]any); ok {
			r.Version = str(m["version"])
			if p := str(m["patch"]); p != "" && p != "0" {
				r.Version += "-p" + p
			}
		}
	}
	if v, err := a.pf(ctx, "/system/hostname"); err == nil {
		if m, ok := v.(map[string]any); ok {
			r.Name = strings.Trim(str(m["hostname"])+"."+str(m["domain"]), ".")
		}
	}
	if v, err := a.pf(ctx, "/status/interfaces"); err == nil {
		list, _ := v.([]any)
		for _, x := range list {
			m, ok := x.(map[string]any)
			if !ok {
				continue
			}
			st := strings.ToLower(str(m["status"]))
			name := str(m["hwif"])
			if name == "" {
				name = str(m["name"])
			}
			in := Interface{Name: name, Alias: str(m["descr"]), Type: opnType(name), Up: st == "up" || st == "associated", AdminUp: st != "down",
				MAC: str(m["macaddr"]), InBytes: unum(m["inbytes"]), OutBytes: unum(m["outbytes"]), InErrors: unum(m["inerrs"]), OutErrors: unum(m["outerrs"]),
				SpeedMbps: mediaSpeed(str(m["media"]))}
			if ip := str(m["ipaddr"]); ip != "" {
				in.Addrs = append(in.Addrs, ip+"/"+str(m["subnet"]))
			}
			r.Interfaces = append(r.Interfaces, in)
		}
	} else {
		r.Notes = append(r.Notes, "interfaces: "+trim(err.Error(), 150))
	}
	if v, err := a.pf(ctx, "/status/gateways"); err == nil {
		list, _ := v.([]any)
		for _, x := range list {
			m, ok := x.(map[string]any)
			if !ok {
				continue
			}
			s := strings.ToLower(str(m["status"]))
			addr := str(m["monitorip"])
			if addr == "" {
				addr = str(m["srcip"])
			}
			text := s
			if sub := str(m["substatus"]); sub != "" && sub != "none" {
				text += ", " + sub
			}
			r.Gateways = append(r.Gateways, Gateway{Name: str(m["name"]), Address: addr, Status: text,
				Up: s != "down" && s != "offline", LatencyMS: pnum(m["delay"]), LossPct: pnum(m["loss"])})
		}
	}
	return nil
}

func actPfSense(ctx context.Context, t Target, action string) (string, error) {
	a, err := pfsenseAPI(t)
	if err != nil {
		return "", err
	}
	if action == "reboot" {
		if err := a.postJSON(ctx, "/diagnostics/reboot", nil, nil); err != nil && !gone(err) {
			return "", err
		}
		return "pfSense is rebooting.", nil
	}
	return "", fmt.Errorf("unknown action %q", action)
}
