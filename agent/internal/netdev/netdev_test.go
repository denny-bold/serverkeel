package netdev

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"
)

func target(t *testing.T, srv *httptest.Server, kind string) Target {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	host, port, _ := net.SplitHostPort(u.Host)
	p, _ := strconv.Atoi(port)
	return Target{ID: "1", Kind: kind, Host: host, Port: p, Scheme: u.Scheme}
}

func fp(srv *httptest.Server) string {
	sum := sha256.Sum256(srv.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func TestDuration(t *testing.T) {
	for in, want := range map[string]int64{
		"2d20h12m20s": 245540, "1w": 604800, "5h3m": 18180, "45s": 45,
		"3 days, 01:02:03": 3*86400 + 3723, "01:02:03": 3723,
		"1 Day 02 Hours 03 Minutes 04 Seconds": 93784, "86400": 86400,
	} {
		got, ok := duration(in)
		if !ok || got != want {
			t.Errorf("duration(%q) = %d, %v; want %d", in, got, ok, want)
		}
	}
	if _, ok := duration("soon"); ok {
		t.Error("duration(soon) should fail")
	}
}

func TestNum(t *testing.T) {
	for in, want := range map[any]float64{"1.2 ms": 1.2, "0.0 %": 0, "12": 12, 3.5: 3.5, "-4": -4} {
		if got, ok := num(in); !ok || got != want {
			t.Errorf("num(%v) = %v %v", in, got, ok)
		}
	}
	if _, ok := num("n/a"); ok {
		t.Error("num(n/a) should fail")
	}
}

func TestTargetCheck(t *testing.T) {
	bad := []Target{{Kind: "nope", Host: "a"}, {Kind: "snmp", Host: ""}, {Kind: "snmp", Host: "a/b"}, {Kind: "snmp", Host: "x@y"},
		{Kind: "snmp", Host: "a", Port: 70000}, {Kind: "mikrotik", Host: "a", Scheme: "ftp"}}
	for _, b := range bad {
		if err := b.check(); err == nil {
			t.Errorf("%+v should be refused", b)
		}
	}
	ok := Target{Kind: "snmp", Host: " [fe80::1] "}
	if err := ok.check(); err != nil || ok.Host != "fe80::1" {
		t.Fatalf("got %v %q", err, ok.Host)
	}
}

func TestMikroTikPollPinAndActions(t *testing.T) {
	var rebooted, checked bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "mon" || p != "pw" {
			w.WriteHeader(401)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /rest/system/resource":
			writeJSON(w, map[string]any{"board-name": "RB4011iGS+", "version": "7.14.2 (stable)", "uptime": "2d20h12m20s", "cpu-load": "7",
				"total-memory": "1000", "free-memory": "250", "architecture-name": "arm"})
		case "GET /rest/system/identity":
			writeJSON(w, map[string]any{"name": "core-rtr"})
		case "GET /rest/system/routerboard":
			writeJSON(w, map[string]any{"routerboard": "true", "model": "RB4011iGS+5HacQ2HnD", "serial-number": "HCQ123"})
		case "GET /rest/system/health":
			writeJSON(w, []map[string]any{{"name": "cpu-temperature", "value": "47"}, {"name": "voltage", "value": "24"}})
		case "GET /rest/interface":
			writeJSON(w, []map[string]any{
				{"name": "ether1", "type": "ether", "running": "true", "disabled": "false", "rx-byte": "1000", "tx-byte": "2000", "mac-address": "AA:BB:CC:00:00:01", "comment": "WAN"},
				{"name": "ether2", "type": "ether", "running": "false", "disabled": "true"},
			})
		case "GET /rest/ip/address":
			writeJSON(w, []map[string]any{{"address": "203.0.113.2/30", "interface": "ether1", "disabled": "false"}})
		case "GET /rest/ip/route":
			if r.URL.Query().Get("dst-address") != "0.0.0.0/0" {
				t.Errorf("route query %q", r.URL.RawQuery)
			}
			writeJSON(w, []map[string]any{{"gateway": "203.0.113.1", "active": "true", "disabled": "false"}})
		case "GET /rest/ip/neighbor":
			writeJSON(w, []map[string]any{{"interface": "ether1", "identity": "isp-sw", "mac-address": "AA:00:00:00:00:09", "platform": "MikroTik"}})
		case "GET /rest/ip/dhcp-server/lease":
			writeJSON(w, []map[string]any{{"address": "10.0.0.5"}, {"address": "10.0.0.6"}})
		case "GET /rest/system/package/update":
			writeJSON(w, map[string]any{"installed-version": "7.14.2", "latest-version": "7.15", "channel": "stable", "status": "New version is available"})
		case "POST /rest/system/reboot":
			rebooted = true
			writeJSON(w, []any{})
		case "POST /rest/system/package/update/check-for-updates":
			checked = true
			writeJSON(w, []any{})
		case "POST /rest/execute":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["script"] != "/export terse" {
				t.Errorf("script %q", body["script"])
			}
			writeJSON(w, map[string]string{"ret": "/interface ethernet set [ find default-name=ether1 ] comment=WAN\n"})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	tg := target(t, srv, "mikrotik")
	tg.Username, tg.Password = "mon", "pw"

	r := Poll(context.Background(), tg)
	if !r.OK {
		t.Fatalf("poll failed: %s", r.Error)
	}
	if r.Name != "core-rtr" || r.Model != "RB4011iGS+5HacQ2HnD" || r.Serial != "HCQ123" || r.Version != "7.14.2" || *r.UptimeS != 245540 {
		t.Fatalf("system: %+v", r)
	}
	if *r.CPUPct != 7 || *r.MemPct != 75 || *r.TempC != 47 || *r.Clients != 2 {
		t.Fatalf("numbers: cpu %v mem %v temp %v clients %v", *r.CPUPct, *r.MemPct, *r.TempC, *r.Clients)
	}
	if len(r.Interfaces) != 2 || !r.Interfaces[0].Up || r.Interfaces[0].Alias != "WAN" || *r.Interfaces[0].InBytes != 1000 || r.Interfaces[0].Addrs[0] != "203.0.113.2/30" ||
		r.Interfaces[1].Up || r.Interfaces[1].AdminUp || r.Interfaces[0].MAC != "aa:bb:cc:00:00:01" {
		t.Fatalf("interfaces: %+v", r.Interfaces)
	}
	if len(r.Gateways) != 1 || !r.Gateways[0].Up || len(r.Neighbors) != 1 || r.Neighbors[0].RemoteName != "isp-sw" {
		t.Fatalf("gateways %+v neighbors %+v", r.Gateways, r.Neighbors)
	}
	if r.Update == nil || !r.Update.Available || r.Update.Latest != "7.15" {
		t.Fatalf("update %+v", r.Update)
	}
	if r.Fingerprint != fp(srv) {
		t.Fatalf("fingerprint %q", r.Fingerprint)
	}

	// Pinned: the same certificate passes, another one fails loudly.
	tg.Pin = r.Fingerprint
	if r := Poll(context.Background(), tg); !r.OK {
		t.Fatalf("pinned poll failed: %s", r.Error)
	}
	tg.Pin = strings.Repeat("ab", 32)
	if r := Poll(context.Background(), tg); r.OK || !strings.Contains(r.Error, "certificate changed") {
		t.Fatalf("want pin mismatch, got %+v", r.Error)
	}
	tg.Pin = ""

	// A CA check on a self-signed certificate fails.
	tg.Verify = true
	if r := Poll(context.Background(), tg); r.OK || !strings.Contains(r.Error, "certificate") {
		t.Fatalf("want certificate error, got %q", r.Error)
	}
	tg.Verify = false

	if msg, err := Act(context.Background(), tg, "reboot", ""); err != nil || !rebooted || !strings.Contains(msg, "rebooting") {
		t.Fatalf("reboot: %q %v", msg, err)
	}
	if msg, err := Act(context.Background(), tg, "check_update", ""); err != nil || !checked || !strings.Contains(msg, "7.15") {
		t.Fatalf("check: %q %v", msg, err)
	}
	if _, err := Act(context.Background(), tg, "restart_device", ""); err == nil {
		t.Fatal("MikroTik has no restart_device")
	}
	text, f, err := Backup(context.Background(), tg)
	if err != nil || !strings.Contains(text, "comment=WAN") || f != fp(srv) {
		t.Fatalf("backup: %q %q %v", text, f, err)
	}

	tg.Password = "wrong"
	if r := Poll(context.Background(), tg); r.OK || !strings.Contains(r.Error, "refused the credentials") {
		t.Fatalf("want 401 words, got %q", r.Error)
	}
}

func TestOPNsense(t *testing.T) {
	var rebooted bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "key" || p != "secret" {
			w.WriteHeader(401)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /api/core/firmware/status":
			writeJSON(w, map[string]any{"status": "update", "status_msg": "There are 3 updates available.", "product": map[string]any{"product_version": "24.7.1", "product_latest": "24.7.2"}})
		case "GET /api/diagnostics/system/systemInformation":
			writeJSON(w, map[string]any{"name": "fw.example.lan", "versions": []string{"OPNsense 24.7.1-amd64", "FreeBSD 14.1-RELEASE-p3"}})
		case "GET /api/diagnostics/system/systemResources":
			writeJSON(w, map[string]any{"memory": map[string]any{"total": "8000", "used": 2000}})
		case "GET /api/diagnostics/system/systemTime":
			writeJSON(w, map[string]any{"uptime": "3 days, 01:02:03"})
		case "GET /api/diagnostics/system/systemTemperature":
			writeJSON(w, []map[string]any{{"device": "dev.cpu.0.temperature", "temperature": "51.0"}})
		case "GET /api/diagnostics/interface/getInterfaceConfig":
			writeJSON(w, map[string]any{
				"igb0":      map[string]any{"flags": []string{"up", "broadcast", "running"}, "status": "active", "macaddr": "00:0d:b9:00:00:01", "media": "Ethernet autoselect (1000baseT <full-duplex>)", "ipv4": []map[string]any{{"ipaddr": "198.51.100.2", "subnetbits": 24}}},
				"igb1":      map[string]any{"flags": []string{"up"}, "status": "no carrier"},
				"igb1_vlan": map[string]any{"flags": []string{"broadcast"}},
			})
		case "GET /api/diagnostics/interface/getInterfaceStatistics":
			writeJSON(w, map[string]any{"statistics": map[string]any{
				"[WAN] (igb0) / 198.51.100.2": map[string]any{"name": "igb0", "received-bytes": 5000, "sent-bytes": 7000, "received-errors": 0, "send-errors": 1},
				"[WAN] (igb0) / fe80::1":      map[string]any{"name": "igb0", "received-bytes": 5000, "sent-bytes": 7000},
			}})
		case "GET /api/routes/gateway/status":
			writeJSON(w, map[string]any{"items": []map[string]any{
				{"name": "WAN_DHCP", "address": "198.51.100.1", "status": "none", "status_translated": "Online", "delay": "1.4 ms", "loss": "0.0 %"},
				{"name": "WAN2", "address": "192.0.2.1", "status": "down", "status_translated": "Offline", "loss": "100.0 %"},
			}})
		case "POST /api/core/system/reboot":
			rebooted = true
			writeJSON(w, map[string]any{"status": "ok"})
		case "GET /api/core/backup/download/this":
			_, _ = w.Write([]byte(`<?xml version="1.0"?><opnsense><system><hostname>fw</hostname></system></opnsense>`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	tg := target(t, srv, "opnsense")
	tg.APIKey, tg.APISecret = "key", "secret"
	r := Poll(context.Background(), tg)
	if !r.OK {
		t.Fatalf("poll: %s", r.Error)
	}
	if r.Name != "fw.example.lan" || r.Version != "24.7.1" || !r.Update.Available || r.Update.Latest != "24.7.2" || *r.MemPct != 25 || *r.UptimeS != 3*86400+3723 || *r.TempC != 51 {
		t.Fatalf("system %+v update %+v", r, r.Update)
	}
	if len(r.Interfaces) != 3 {
		t.Fatalf("interfaces %+v", r.Interfaces)
	}
	wan := r.Interfaces[0]
	if wan.Name != "igb0" || !wan.Up || wan.Alias != "WAN" || *wan.InBytes != 5000 || *wan.OutErrors != 1 || wan.SpeedMbps != 1000 || wan.Addrs[0] != "198.51.100.2/24" {
		t.Fatalf("wan %+v", wan)
	}
	if r.Interfaces[1].Up || !r.Interfaces[1].AdminUp || r.Interfaces[2].Type != "vlan" || r.Interfaces[2].AdminUp {
		t.Fatalf("others %+v", r.Interfaces[1:])
	}
	if len(r.Gateways) != 2 || !r.Gateways[0].Up || *r.Gateways[0].LatencyMS != 1.4 || r.Gateways[1].Up || *r.Gateways[1].LossPct != 100 {
		t.Fatalf("gateways %+v", r.Gateways)
	}
	if _, err := Act(context.Background(), tg, "reboot", ""); err != nil || !rebooted {
		t.Fatalf("reboot %v", err)
	}
	if text, _, err := Backup(context.Background(), tg); err != nil || !strings.Contains(text, "<hostname>fw</hostname>") {
		t.Fatalf("backup %q %v", text, err)
	}
}

func TestPfSense(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "pfkey" {
			w.WriteHeader(401)
			return
		}
		ok := func(d any) { writeJSON(w, map[string]any{"code": 200, "status": "ok", "data": d}) }
		switch r.URL.Path {
		case "/api/v2/status/system":
			ok(map[string]any{"platform": "Netgate 4200", "serial": "NG42", "cpu_usage": 4.5, "mem_usage": 18.2, "temp_c": 44, "uptime": "1 Day 02 Hours 03 Minutes 04 Seconds"})
		case "/api/v2/system/version":
			ok(map[string]any{"version": "2.7.2-RELEASE", "patch": "0"})
		case "/api/v2/system/hostname":
			ok(map[string]any{"hostname": "pf", "domain": "home.arpa"})
		case "/api/v2/status/interfaces":
			ok([]map[string]any{{"name": "wan", "descr": "WAN", "hwif": "igc0", "status": "up", "inbytes": 900, "outbytes": 100, "ipaddr": "192.0.2.5", "subnet": "24", "media": "2500Base-T <full-duplex>"},
				{"name": "opt1", "descr": "LAB", "hwif": "igc2", "status": "no carrier"}})
		case "/api/v2/status/gateways":
			ok([]map[string]any{{"name": "WAN_DHCP", "monitorip": "192.0.2.1", "status": "online", "delay": "0.9ms", "loss": "0.0%"}})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	tg := target(t, srv, "pfsense")
	tg.APIKey = "pfkey"
	r := Poll(context.Background(), tg)
	if !r.OK {
		t.Fatalf("poll %s", r.Error)
	}
	if r.Name != "pf.home.arpa" || r.Model != "pfSense Netgate 4200" || r.Version != "2.7.2-RELEASE" || *r.CPUPct != 4.5 || *r.UptimeS != 93784 {
		t.Fatalf("system %+v", r)
	}
	if len(r.Interfaces) != 2 || !r.Interfaces[0].Up || r.Interfaces[0].Name != "igc0" || r.Interfaces[1].Up || !r.Interfaces[1].AdminUp {
		t.Fatalf("interfaces %+v", r.Interfaces)
	}
	if len(r.Gateways) != 1 || !r.Gateways[0].Up || *r.Gateways[0].LatencyMS != 0.9 {
		t.Fatalf("gateways %+v", r.Gateways)
	}
	if _, _, err := Backup(context.Background(), tg); err == nil {
		t.Fatal("pfSense backups aren't offered")
	}
}

func TestUniFiFallsBackToSelfHostedPathAndRestarts(t *testing.T) {
	var restarted string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "ukey" {
			w.WriteHeader(401)
			return
		}
		p := r.URL.Path
		if strings.HasPrefix(p, "/proxy/network/") {
			w.WriteHeader(404)
			return
		}
		switch {
		case p == "/integration/v1/info":
			writeJSON(w, map[string]any{"applicationVersion": "9.0.114"})
		case p == "/integration/v1/sites":
			writeJSON(w, map[string]any{"offset": 0, "limit": 200, "count": 1, "totalCount": 1, "data": []map[string]any{{"id": "s1", "name": "Default"}}})
		case p == "/integration/v1/sites/s1/devices":
			writeJSON(w, map[string]any{"totalCount": 3, "data": []map[string]any{
				{"id": "d1", "name": "Gateway", "model": "UCG-Ultra", "macAddress": "aa:00:00:00:00:01", "ipAddress": "203.0.113.9", "state": "ONLINE", "firmwareVersion": "4.1.13", "firmwareUpdatable": false},
				{"id": "d2", "name": "Office AP", "model": "U7-Pro", "state": "ONLINE", "firmwareVersion": "8.0.1", "firmwareUpdatable": true},
				{"id": "d3", "name": "Garage AP", "model": "U6-Lite", "state": "OFFLINE"},
			}})
		case p == "/integration/v1/sites/s1/devices/d1/statistics/latest":
			writeJSON(w, map[string]any{"uptimeSec": 5000, "cpuUtilizationPct": 12.5, "memoryUtilizationPct": 40, "uplink": map[string]any{"rxRateBps": 8000, "txRateBps": 2000}})
		case p == "/integration/v1/sites/s1/devices/d2/statistics/latest":
			writeJSON(w, map[string]any{"uptimeSec": 100})
		case p == "/integration/v1/sites/s1/devices/d3/statistics/latest":
			t.Error("offline devices aren't asked for statistics")
		case p == "/integration/v1/sites/s1/clients":
			writeJSON(w, map[string]any{"totalCount": 42, "data": []map[string]any{{"id": "c1"}}})
		case p == "/integration/v1/sites/s1/devices/d2/actions" && r.Method == http.MethodPost:
			var b map[string]string
			_ = json.NewDecoder(r.Body).Decode(&b)
			restarted = b["action"]
			writeJSON(w, map[string]any{})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	tg := target(t, srv, "unifi")
	tg.APIKey = "ukey"
	r := Poll(context.Background(), tg)
	if !r.OK {
		t.Fatalf("poll %s", r.Error)
	}
	if r.Version != "9.0.114" || r.Name != "Default" || *r.Clients != 42 || len(r.Devices) != 3 {
		t.Fatalf("result %+v", r)
	}
	if !r.Devices[0].Up || *r.Devices[0].CPUPct != 12.5 || !r.Devices[1].Update || r.Devices[2].Up || r.Devices[2].State != "OFFLINE" {
		t.Fatalf("devices %+v", r.Devices)
	}
	if r.RxBps == nil || *r.RxBps != 8000 || *r.UptimeS != 5000 {
		t.Fatalf("gateway numbers rx %v up %v", r.RxBps, r.UptimeS)
	}
	if _, err := Act(context.Background(), tg, "restart_device", "s1/d2"); err != nil || restarted != "RESTART" {
		t.Fatalf("restart %v %q", err, restarted)
	}
	if _, err := Act(context.Background(), tg, "restart_device", "d2"); err == nil {
		t.Fatal("device without site should be refused")
	}
}

func pdu(oid string, t gosnmp.Asn1BER, v any) gosnmp.SnmpPDU {
	return gosnmp.SnmpPDU{Name: oid, Type: t, Value: v}
}

func TestBuildInterfacesPrefersIfXTable(t *testing.T) {
	ifc := map[int][]gosnmp.SnmpPDU{
		2:  {pdu(".1.3.6.1.2.1.2.2.1.2.1", gosnmp.OctetString, []byte("GigabitEthernet0/1")), pdu(".1.3.6.1.2.1.2.2.1.2.2", gosnmp.OctetString, []byte("Vlan10"))},
		3:  {pdu(".1.3.6.1.2.1.2.2.1.3.1", gosnmp.Integer, 6), pdu(".1.3.6.1.2.1.2.2.1.3.2", gosnmp.Integer, 136)},
		5:  {pdu(".1.3.6.1.2.1.2.2.1.5.1", gosnmp.Gauge32, uint(4294967295)), pdu(".1.3.6.1.2.1.2.2.1.5.2", gosnmp.Gauge32, uint(1000000000))},
		6:  {pdu(".1.3.6.1.2.1.2.2.1.6.1", gosnmp.OctetString, []byte{0, 0x11, 0x22, 0x33, 0x44, 0x55})},
		7:  {pdu(".1.3.6.1.2.1.2.2.1.7.1", gosnmp.Integer, 1), pdu(".1.3.6.1.2.1.2.2.1.7.2", gosnmp.Integer, 2)},
		8:  {pdu(".1.3.6.1.2.1.2.2.1.8.1", gosnmp.Integer, 1), pdu(".1.3.6.1.2.1.2.2.1.8.2", gosnmp.Integer, 2)},
		10: {pdu(".1.3.6.1.2.1.2.2.1.10.1", gosnmp.Counter32, uint(5)), pdu(".1.3.6.1.2.1.2.2.1.10.2", gosnmp.Counter32, uint(7))},
		14: {pdu(".1.3.6.1.2.1.2.2.1.14.1", gosnmp.Counter32, uint(3))},
	}
	ifx := map[int][]gosnmp.SnmpPDU{
		1:  {pdu(".1.3.6.1.2.1.31.1.1.1.1.1", gosnmp.OctetString, []byte("Gi0/1"))},
		6:  {pdu(".1.3.6.1.2.1.31.1.1.1.6.1", gosnmp.Counter64, uint64(1)<<40)},
		15: {pdu(".1.3.6.1.2.1.31.1.1.1.15.1", gosnmp.Gauge32, uint(10000))},
		18: {pdu(".1.3.6.1.2.1.31.1.1.1.18.1", gosnmp.OctetString, []byte("uplink to core"))},
	}
	got := buildInterfaces(ifc, ifx)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	a, b := got[0], got[1]
	if a.Name != "Gi0/1" || a.Alias != "uplink to core" || a.Type != "ether" || a.SpeedMbps != 10000 || !a.Up || !a.AdminUp ||
		a.MAC != "00:11:22:33:44:55" || *a.InBytes != uint64(1)<<40 || *a.InErrors != 3 || a.OutBytes != nil {
		t.Fatalf("a %+v", a)
	}
	if b.Name != "Vlan10" || b.Type != "vlan" || b.SpeedMbps != 1000 || b.Up || b.AdminUp || *b.InBytes != 7 {
		t.Fatalf("b %+v", b)
	}
}

func TestMemCPUEntityLLDP(t *testing.T) {
	ucd := []gosnmp.SnmpPDU{pdu(".1.3.6.1.4.1.2021.4.5.0", gosnmp.Integer, 1000), pdu(".1.3.6.1.4.1.2021.4.6.0", gosnmp.Integer, 300),
		pdu(".1.3.6.1.4.1.2021.4.14.0", gosnmp.Integer, 100), pdu(".1.3.6.1.4.1.2021.4.15.0", gosnmp.Integer, 100)}
	if m := memFrom(ucd, nil); m == nil || *m != 50 {
		t.Fatalf("ucd mem %v", m)
	}
	hr := []gosnmp.SnmpPDU{pdu(".1.3.6.1.2.1.25.2.3.1.2.1", gosnmp.ObjectIdentifier, ".1.3.6.1.2.1.25.2.1.4"), pdu(".1.3.6.1.2.1.25.2.3.1.2.65536", gosnmp.ObjectIdentifier, ".1.3.6.1.2.1.25.2.1.2"),
		pdu(".1.3.6.1.2.1.25.2.3.1.5.65536", gosnmp.Integer, 400), pdu(".1.3.6.1.2.1.25.2.3.1.6.65536", gosnmp.Integer, 100)}
	if m := memFrom(nil, hr); m == nil || *m != 25 {
		t.Fatalf("hr mem %v", m)
	}
	cpu := cpuFrom([]gosnmp.SnmpPDU{pdu(".1.3.6.1.2.1.25.3.3.1.2.1", gosnmp.Integer, 10), pdu(".1.3.6.1.2.1.25.3.3.1.2.2", gosnmp.Integer, 30)}, nil)
	if cpu == nil || *cpu != 20 {
		t.Fatalf("cpu %v", cpu)
	}
	model, serial, sw := entityFrom(map[int][]gosnmp.SnmpPDU{
		13: {pdu(".1.3.6.1.2.1.47.1.1.1.1.13.1001", gosnmp.OctetString, []byte("")), pdu(".1.3.6.1.2.1.47.1.1.1.1.13.1", gosnmp.OctetString, []byte("WS-C2960X-48"))},
		11: {pdu(".1.3.6.1.2.1.47.1.1.1.1.11.1", gosnmp.OctetString, []byte("FOC1234"))},
		10: {pdu(".1.3.6.1.2.1.47.1.1.1.1.10.1", gosnmp.OctetString, []byte("15.2(7)E8"))},
	})
	if model != "WS-C2960X-48" || serial != "FOC1234" || sw != "15.2(7)E8" {
		t.Fatalf("entity %q %q %q", model, serial, sw)
	}
	n := lldpFrom(map[int][]gosnmp.SnmpPDU{
		9: {pdu(".1.0.8802.1.1.2.1.4.1.1.9.0.5.1", gosnmp.OctetString, []byte("ap-lobby"))},
		7: {pdu(".1.0.8802.1.1.2.1.4.1.1.7.0.5.1", gosnmp.OctetString, []byte{0xaa, 0xbb, 0xcc, 0, 0, 1})},
		5: {pdu(".1.0.8802.1.1.2.1.4.1.1.5.0.5.1", gosnmp.OctetString, []byte{0xaa, 0xbb, 0xcc, 0, 0, 0})},
	}, map[int][]gosnmp.SnmpPDU{4: {pdu(".1.0.8802.1.1.2.1.3.7.1.4.5", gosnmp.OctetString, []byte("Gi0/5"))}})
	if len(n) != 1 || n[0].Local != "Gi0/5" || n[0].RemoteName != "ap-lobby" || n[0].RemotePort != "aa:bb:cc:00:00:01" || n[0].RemoteMAC != "aa:bb:cc:00:00:00" {
		t.Fatalf("lldp %+v", n)
	}
}

func TestScanRefusesLargeOrBadSubnets(t *testing.T) {
	ctx := context.Background()
	for _, c := range []string{"10.0.0.0/16", "fe80::/120", "nonsense"} {
		if _, _, err := Scan(ctx, c, []string{"public"}, 161); err == nil {
			t.Errorf("%s should be refused", c)
		}
	}
	if _, _, err := Scan(ctx, "10.0.0.0/30", nil, 161); err == nil {
		t.Error("no community should be refused")
	}
	if suggest("RouterOS RB750Gr3", "") != "mikrotik" || suggest("FreeBSD OPNsense 24.7", "") != "opnsense" || suggest("Linux", "1.3.6.1.4.1.8072.3.2.10") != "" {
		t.Error("suggest")
	}
}

func TestUnknownActionAndKind(t *testing.T) {
	if _, err := Act(context.Background(), Target{Kind: "snmp", Host: "10.0.0.1"}, "reboot", ""); err == nil {
		t.Fatal("snmp has no actions")
	}
	if r := Poll(context.Background(), Target{Kind: "toaster", Host: "x"}); r.OK || r.Error == "" {
		t.Fatal("unknown kind should fail")
	}
}
