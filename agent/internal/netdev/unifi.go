package netdev

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

// UniFi Network's official integration API (Network 9+), with a key made
// under Settings › Control Plane › Integrations on the console. UniFi OS
// consoles serve it under /proxy/network/integration/v1; a self-hosted
// Network application under /integration/v1.

const unifiMaxSites, unifiMaxDevices = 20, 300

func unifiAPI(ctx context.Context, t Target) (*api, error) {
	if t.APIKey == "" {
		return nil, errors.New("UniFi needs an API key")
	}
	head := func(r *http.Request) { r.Header.Set("X-API-KEY", t.APIKey) }
	var last error
	for _, prefix := range []string{"/proxy/network/integration/v1", "/integration/v1"} {
		a := newAPI(t, 443, prefix, head)
		var info map[string]any
		err := a.getJSON(ctx, "/info", &info)
		if err == nil {
			return a, nil
		}
		last = err
		var he *HTTPError
		if !errors.As(err, &he) || he.Status != 404 {
			return a, err
		}
	}
	return nil, fmt.Errorf("no UniFi Network integration API here (%v); it needs UniFi Network 9 or newer", last)
}

type page struct {
	Offset     int              `json:"offset"`
	Limit      int              `json:"limit"`
	Count      int              `json:"count"`
	TotalCount int              `json:"totalCount"`
	Data       []map[string]any `json:"data"`
}

func (a *api) pages(ctx context.Context, path string, max int) ([]map[string]any, int, error) {
	var out []map[string]any
	total := 0
	for off := 0; off < max; {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		var p page
		if err := a.getJSON(ctx, fmt.Sprintf("%s%soffset=%d&limit=200", path, sep, off), &p); err != nil {
			return out, total, err
		}
		out = append(out, p.Data...)
		total = p.TotalCount
		if len(p.Data) == 0 || len(out) >= p.TotalCount {
			break
		}
		off += len(p.Data)
	}
	return out, total, nil
}

func pollUniFi(ctx context.Context, t Target, r *Result) error {
	a, err := unifiAPI(ctx, t)
	if a != nil {
		defer func() { r.Fingerprint = a.fingerprint() }()
	}
	if err != nil {
		return err
	}
	var info map[string]any
	_ = a.getJSON(ctx, "/info", &info)
	r.Vendor, r.Model = "Ubiquiti", "UniFi Network"
	r.Version = str(info["applicationVersion"])
	sites, _, err := a.pages(ctx, "/sites", unifiMaxSites)
	if err != nil {
		return err
	}
	if len(sites) == 0 {
		return errors.New("the key sees no sites")
	}
	names := []string{}
	clients := 0
	for _, s := range sites {
		id := str(s["id"])
		names = append(names, str(s["name"]))
		devs, _, err := a.pages(ctx, "/sites/"+url.PathEscape(id)+"/devices", unifiMaxDevices)
		if err != nil {
			r.Notes = append(r.Notes, "site "+str(s["name"])+": "+trim(err.Error(), 150))
			continue
		}
		list := make([]Device, len(devs))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 8)
		for i, d := range devs {
			list[i] = Device{ID: str(d["id"]), Site: id, Name: str(d["name"]), Model: str(d["model"]), MAC: str(d["macAddress"]),
				IP: str(d["ipAddress"]), State: str(d["state"]), Version: str(d["firmwareVersion"]), Update: truthy(d["firmwareUpdatable"])}
			list[i].Up = list[i].State == "ONLINE"
			if !list[i].Up {
				continue
			}
			wg.Add(1)
			sem <- struct{}{}
			go func(dv *Device) {
				defer wg.Done()
				defer func() { <-sem }()
				var st map[string]any
				if a.getJSON(ctx, "/sites/"+url.PathEscape(id)+"/devices/"+url.PathEscape(dv.ID)+"/statistics/latest", &st) != nil {
					return
				}
				if v, ok := num(st["uptimeSec"]); ok {
					dv.UptimeS = i64(int64(v))
				}
				dv.CPUPct, dv.MemPct = pnum(st["cpuUtilizationPct"]), pnum(st["memoryUtilizationPct"])
				if up, ok := st["uplink"].(map[string]any); ok {
					dv.RxBps, dv.TxBps = pnum(up["rxRateBps"]), pnum(up["txRateBps"])
				}
			}(&list[i])
		}
		wg.Wait()
		r.Devices = append(r.Devices, list...)
		if _, n, err := a.pages(ctx, "/sites/"+url.PathEscape(id)+"/clients", 1); err == nil {
			clients += n
		}
	}
	r.Clients = &clients
	r.Name = strings.Join(names, ", ")
	// The gateway's uplink is the site's internet traffic.
	for _, d := range r.Devices {
		m := strings.ToUpper(d.Model)
		if d.RxBps != nil && (strings.HasPrefix(m, "UDM") || strings.HasPrefix(m, "UCG") || strings.HasPrefix(m, "UXG") || strings.HasPrefix(m, "USG") || strings.HasPrefix(m, "UDR") || strings.HasPrefix(m, "UX")) {
			r.RxBps, r.TxBps, r.UptimeS, r.CPUPct, r.MemPct = d.RxBps, d.TxBps, d.UptimeS, d.CPUPct, d.MemPct
			break
		}
	}
	return nil
}

func actUniFi(ctx context.Context, t Target, action, device string) (string, error) {
	site, id, ok := strings.Cut(device, "/")
	if !ok || site == "" || id == "" {
		return "", errors.New("say which UniFi device (site/device)")
	}
	a, err := unifiAPI(ctx, t)
	if err != nil {
		return "", err
	}
	if action == "restart_device" {
		if err := a.postJSON(ctx, "/sites/"+url.PathEscape(site)+"/devices/"+url.PathEscape(id)+"/actions", map[string]string{"action": "RESTART"}, nil); err != nil {
			return "", err
		}
		return "The device is restarting; it's back in a minute or two.", nil
	}
	return "", fmt.Errorf("unknown action %q", action)
}
