package winadmin

import (
	"strings"
	"testing"
)

func TestXPath(t *testing.T) {
	x, err := EventQuery{Log: "System", Levels: []int{1, 2}, Hours: 24, Provider: "Service Control Manager", EventID: 7036}.XPath()
	if err != nil || x != "*[System[(Level=1 or Level=2) and TimeCreated[timediff(@SystemTime) <= 86400000] and Provider[@Name='Service Control Manager'] and (EventID=7036)]]" {
		t.Fatalf("%q %v", x, err)
	}
	if x, _ := (EventQuery{Log: "Microsoft-Windows-TaskScheduler/Operational"}).XPath(); x != "*" {
		t.Fatalf("%q", x)
	}
	if x, _ := (EventQuery{Log: "Security", Levels: []int{4}}).XPath(); !strings.Contains(x, "Level=4 or Level=0") {
		t.Fatalf("%q", x)
	}
	for _, q := range []EventQuery{{Log: "System' or 1=1"}, {Log: "System", Provider: "x']] or *[System[("}, {Log: "System", Levels: []int{9}}, {Log: "System", EventID: 70000}} {
		if _, err := q.XPath(); err == nil {
			t.Errorf("%+v accepted", q)
		}
	}
}

func TestParseEvents(t *testing.T) {
	raw := `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager' Guid='{555908d1}'/><EventID Qualifiers='16384'>7036</EventID><Level>4</Level><TimeCreated SystemTime='2026-12-01T14:03:11.4471234Z'/><EventRecordID>9912</EventRecordID><Channel>System</Channel><Computer>WIN-01</Computer><Security/></System><EventData><Data Name='param1'>Windows Update</Data><Data Name='param2'>running</Data></EventData><RenderingInfo Culture='en-US'><Message>The Windows Update service entered the running state.</Message><Level>Information</Level></RenderingInfo></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='disk'/><EventID>7</EventID><Level>2</Level><TimeCreated SystemTime='2026-12-01T13:00:00.0000000Z'/><EventRecordID>9900</EventRecordID><Computer>WIN-01</Computer><Security UserID='S-1-5-18'/></System><EventData><Data>\Device\Harddisk1\DR1</Data></EventData></Event>`
	ev, err := ParseEvents([]byte(raw))
	if err != nil || len(ev) != 2 {
		t.Fatal(ev, err)
	}
	if ev[0].ID != 7036 || ev[0].Level != "information" || ev[0].Provider != "Service Control Manager" || ev[0].Time != "2026-12-01T14:03:11Z" || !strings.HasPrefix(ev[0].Message, "The Windows Update service") || ev[0].Record != 9912 {
		t.Errorf("%+v", ev[0])
	}
	if ev[1].Level != "error" || ev[1].Message != `\Device\Harddisk1\DR1` || ev[1].User != "S-1-5-18" {
		t.Errorf("%+v", ev[1])
	}
	if ev, err := ParseEvents(nil); err != nil || len(ev) != 0 {
		t.Errorf("empty: %v %v", ev, err)
	}
}

func TestIIS(t *testing.T) {
	b := ParseBindings("http/*:80:,https/10.0.0.5:443:www.example.com,https/[::1]:8443:,net.tcp/808:*")
	if len(b) != 4 || b[0].Port != 80 || b[0].IP != "*" || b[1].Host != "www.example.com" || b[1].IP != "10.0.0.5" || b[2].IP != "[::1]" || b[2].Port != 8443 {
		t.Fatalf("%+v", b)
	}
	sites := []byte(`<?xml version="1.0" encoding="UTF-8"?><appcmd><SITE SITE.NAME="Default Web Site" SITE.ID="1" bindings="http/*:80:" state="Started" /><SITE SITE.NAME="shop" SITE.ID="2" bindings="https/*:443:shop.example.com" state="Stopped" /></appcmd>`)
	pools := []byte(`<appcmd><APPPOOL APPPOOL.NAME="DefaultAppPool" PipelineMode="Integrated" RuntimeVersion="v4.0" state="Started" /><APPPOOL APPPOOL.NAME="shop" PipelineMode="Integrated" RuntimeVersion="" state="Started" /></appcmd>`)
	apps := []byte(`<appcmd><APP APP.NAME="Default Web Site/" APPPOOL.NAME="DefaultAppPool" SITE.NAME="Default Web Site" path="/" /><APP APP.NAME="shop/" APPPOOL.NAME="shop" SITE.NAME="shop" path="/" /><APP APP.NAME="shop/api" APPPOOL.NAME="shop" SITE.NAME="shop" path="/api" /></appcmd>`)
	vdirs := []byte(`<appcmd><VDIR VDIR.NAME="Default Web Site/" APP.NAME="Default Web Site/" path="/" physicalPath="%SystemDrive%\inetpub\wwwroot" /><VDIR VDIR.NAME="shop/" APP.NAME="shop/" path="/" physicalPath="D:\sites\shop" /></appcmd>`)
	s, p, err := ParseIIS(sites, pools, apps, vdirs)
	if err != nil || len(s) != 2 || len(p) != 2 {
		t.Fatal(s, p, err)
	}
	if s[1].State != "stopped" || s[1].Path != `D:\sites\shop` || s[1].Pool != "shop" || s[1].Bindings[0].Host != "shop.example.com" {
		t.Errorf("%+v", s[1])
	}
	if p[1].Apps != 2 || p[1].Runtime != "No managed code" || p[0].Runtime != "v4.0" {
		t.Errorf("%+v", p)
	}
	if a, err := IISArgs("pool", "shop", "recycle"); err != nil || strings.Join(a, " ") != "recycle apppool /apppool.name:shop" {
		t.Errorf("%v %v", a, err)
	}
	for _, c := range [][3]string{{"site", "shop", "recycle"}, {"pool", `a" & calc`, "start"}, {"server", "x", "stop"}} {
		if _, err := IISArgs(c[0], c[1], c[2]); err == nil {
			t.Errorf("%v accepted", c)
		}
	}
}

func TestUpdateIDs(t *testing.T) {
	if UpdateIDs([]string{"5a1c7d6e-0b2f-4b8e-9f7a-1d2c3b4a5e6f"}) != nil || UpdateIDs(nil) != nil {
		t.Error("valid ids refused")
	}
	if UpdateIDs([]string{"KB5034441; shutdown"}) == nil {
		t.Error("bad id accepted")
	}
}
