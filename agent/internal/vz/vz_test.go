package vz

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type call struct {
	method string
	query  url.Values
	form   url.Values
}

func fixture(t *testing.T, universal string, answer func(c call) string) (*VZ, *[]call) {
	t.Helper()
	root := t.TempDir()
	if universal != "" {
		p := filepath.Join(root, "usr/local/virtualizor")
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "universal.php"), []byte(universal), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var calls []call
	v := &VZ{Root: root, HTTP: func(_ context.Context, method, raw string, form url.Values) ([]byte, error) {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if u.Host != "127.0.0.1:4085" {
			t.Fatalf("host %s", u.Host)
		}
		c := call{method, u.Query(), form}
		calls = append(calls, c)
		return []byte(answer(c)), nil
	}}
	return v, &calls
}

const master = `<?php
$globals['key'] = 'K3Y';
$globals['pass'] = 'P4SS';
$globals['kernel'] = 'kvm';
`

func TestInfoAndSlave(t *testing.T) {
	v, calls := fixture(t, master, func(c call) string { return `{"servs":{"0":{"serid":"0"}}}` })
	in := v.Info(context.Background())
	if !in.API || in.Role != "master" || in.Kernel != "kvm" {
		t.Fatalf("%+v", in)
	}
	q := (*calls)[0].query
	if q.Get("adminapikey") != "K3Y" || q.Get("adminapipass") != "P4SS" || q.Get("api") != "json" || q.Get("act") != "servers" {
		t.Fatalf("query %v", q)
	}

	s, _ := fixture(t, "<?php\n$globals['slave'] = 1;\n$globals['key'] = 'x';\n$globals['pass'] = 'y';\n", func(call) string { return "{}" })
	in = s.Info(context.Background())
	if in.API || in.Role != "slave" || !strings.Contains(in.Error, "slave") {
		t.Fatalf("%+v", in)
	}
}

func TestListRedactsAndFilters(t *testing.T) {
	v, calls := fixture(t, master, func(c call) string {
		return `{"title":"Users","users":{"5":{"uid":"5","email":"a@b.c","password":"hash","salt":"s","apikey":"k"}},"timenow":1}`
	})
	r, err := v.List(context.Background(), "users", 1, 50, map[string]string{"email": "a@b.c", "bogus": "x"})
	if err != nil {
		t.Fatal(err)
	}
	u := r.(map[string]any)["users"].(map[string]any)["5"].(map[string]any)
	if u["email"] != "a@b.c" || u["password"] != nil || u["salt"] != nil || u["apikey"] != nil {
		t.Fatalf("%v", u)
	}
	if _, ok := r.(map[string]any)["timenow"]; ok {
		t.Fatal("page chrome kept")
	}
	q := (*calls)[0].query
	if q.Get("email") != "a@b.c" || q.Get("bogus") != "" || q.Get("reslen") != "50" {
		t.Fatalf("%v", q)
	}
	if _, err := v.List(context.Background(), "config", 0, 0, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal("unknown list allowed")
	}
	if _, err := v.List(context.Background(), "users", 0, 0, map[string]string{"email": "a'; drop"}); !errors.Is(err, ErrInvalid) {
		t.Fatal("bad filter allowed")
	}
}

func TestActions(t *testing.T) {
	v, calls := fixture(t, master, func(c call) string { return `{"done":true,"done_msg":"ok"}` })
	ctx := context.Background()
	for _, a := range []string{"start", "stop", "restart", "poweroff"} {
		if _, err := v.Action(ctx, "12", a, ""); err != nil {
			t.Fatal(a, err)
		}
	}
	if q := (*calls)[0].query; q.Get("act") != "vs" || q.Get("action") != "start" || q.Get("vpsid") != "12" {
		t.Fatalf("%v", q)
	}
	if _, err := v.Action(ctx, "12", "suspend", "unpaid"); err != nil {
		t.Fatal(err)
	}
	c := (*calls)[4]
	if c.query.Get("suspend") != "12" || c.form.Get("suspend_reason") != "unpaid" || c.method != "POST" {
		t.Fatalf("%+v", c)
	}
	if _, err := v.Action(ctx, "12", "delete", ""); err != nil || (*calls)[5].query.Get("delete") != "12" {
		t.Fatal(err)
	}
	for _, bad := range [][2]string{{"0", "start"}, {"1;2", "start"}, {"12", "format"}} {
		if _, err := v.Action(ctx, bad[0], bad[1], ""); !errors.Is(err, ErrInvalid) {
			t.Fatal(bad, err)
		}
	}
	if _, err := v.Action(ctx, "12", "suspend", "a\nb"); !errors.Is(err, ErrInvalid) {
		t.Fatal("multi-line reason")
	}
	n, _ := fixture(t, master, func(call) string { return `{"done":false}` })
	if _, err := n.Action(ctx, "12", "stop", ""); !errors.Is(err, ErrAPI) {
		t.Fatal(err)
	}
	e, _ := fixture(t, master, func(call) string { return `{"error":{"vps":"VPS not found"}}` })
	if _, err := e.Action(ctx, "12", "stop", ""); err == nil || !strings.Contains(err.Error(), "VPS not found") {
		t.Fatal(err)
	}
}

func TestCreate(t *testing.T) {
	v, calls := fixture(t, master, func(c call) string {
		return `{"done":{"msg":"VPS created"},"vs_info":{"vpsid":"101","vps_name":"v1101","hostname":"web1.example.com","ips":["10.0.0.9"]}}`
	})
	p := map[string]any{
		"virt": "kvm", "slave_server": float64(0), "uid": float64(5), "plid": float64(2), "osid": float64(347), "hostname": "web1.example.com",
		"ips": []any{"10.0.0.9"}, "space": []any{map[string]any{"size": float64(20), "st_uuid": "ngavdbegidnbme2d"}}, "ram": float64(2048), "cores": float64(2),
		"bandwidth": float64(0), "vnc": true,
	}
	c, err := v.Create(context.Background(), p, "s3cretpass", "", "vncpass1")
	if err != nil {
		t.Fatal(err)
	}
	if c.VPSID != "101" || c.Name != "v1101" || len(c.IPs) != 1 || c.Message != "VPS created" {
		t.Fatalf("%+v", c)
	}
	f := (*calls)[0].form
	if (*calls)[0].query.Get("act") != "addvs" || f.Get("addvps") != "1" || f.Get("rootpass") != "s3cretpass" || f.Get("vncpass") != "vncpass1" ||
		f.Get("space[0][size]") != "20" || f.Get("space[0][st_uuid]") != "ngavdbegidnbme2d" || f["ips[]"][0] != "10.0.0.9" || f.Get("vnc") != "1" || f.Get("slave_server") != "0" {
		t.Fatalf("%v", f)
	}

	bad := []map[string]any{
		{"virt": "kvm", "uid": float64(5), "osid": float64(1), "hostname": "a.b", "adminapikey": "x"},  // off-list field
		{"virt": "kvm", "uid": float64(5), "osid": float64(1), "hostname": "bad host"},                 // hostname
		{"virt": "kvm", "uid": float64(5), "osid": float64(1), "hostname": "a.b", "ram": float64(-1)},  // negative
		{"virt": "kvm", "uid": float64(5), "osid": float64(1), "hostname": "a.b", "ips": []any{"1;2"}}, // ip
		{"virt": "kvm", "osid": float64(1), "hostname": "a.b"},                                         // no user
		{"uid": float64(5), "osid": float64(1), "hostname": "a.b"},                                     // no virt
	}
	for i, b := range bad {
		if _, err := v.Create(context.Background(), b, "s3cretpass", "", ""); !errors.Is(err, ErrInvalid) {
			t.Fatal(i, err)
		}
	}
	if _, err := v.Create(context.Background(), map[string]any{"virt": "kvm", "uid": float64(5), "osid": float64(1), "hostname": "a.b"}, "short", "", ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("short root password allowed")
	}
}

func TestManageRebuildVNCBackups(t *testing.T) {
	ctx := context.Background()
	v, calls := fixture(t, master, func(c call) string {
		switch c.query.Get("act") {
		case "vnc":
			return `{"info":{"ip":"10.0.0.1","port":5901,"password":"vncpw","extra":"x"}}`
		case "vpsrestore":
			if c.form.Get("restore") == "1" {
				return `{"restore_done":true}`
			}
			return `{"directories":["/backup"],"backup_list":{"20261127":[{"abs_path":"/backup/20261127/101.img","size":1}]},"vps_backup_dir":"/backup"}`
		}
		return `{"done":true}`
	})
	if _, err := v.Manage(ctx, "101", map[string]any{"ram": float64(4096), "cores": float64(4), "space": float64(40)}, ""); err != nil {
		t.Fatal(err)
	}
	c := (*calls)[0]
	if c.query.Get("act") != "managevps" || c.query.Get("vpsid") != "101" || c.form.Get("ram") != "4096" || c.form.Get("editvps") != "1" || c.form.Get("rootpass") != "" {
		t.Fatalf("%+v", c)
	}
	if _, err := v.Manage(ctx, "101", map[string]any{"virt": "kvm"}, ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("create-only field allowed in manage")
	}
	if _, err := v.Rebuild(ctx, "101", "347", "n3wpassword", "", true); err != nil {
		t.Fatal(err)
	}
	c = (*calls)[1]
	if c.query.Get("act") != "rebuild" || c.form.Get("osid") != "347" || c.form.Get("newpass") != "n3wpassword" || c.form.Get("conf") != "n3wpassword" || c.form.Get("eu_send_rebuild_email") != "1" {
		t.Fatalf("%+v", c)
	}
	if _, err := v.Rebuild(ctx, "101", "x", "n3wpassword", "", false); !errors.Is(err, ErrInvalid) {
		t.Fatal("bad osid")
	}
	info, err := v.VNC(ctx, "101")
	if err != nil || info["password"] != "vncpw" || info["extra"] != nil {
		t.Fatal(info, err)
	}
	b, err := v.Backups(ctx, "101")
	if err != nil || b["vps_backup_dir"] != "/backup" {
		t.Fatal(b, err)
	}
	if _, err := v.Restore(ctx, "101", "/backup", "20261127", "101.img"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][3]string{{"/backup/../etc", "20261127", ""}, {"backup", "20261127", ""}, {"/backup", "2026", ""}, {"/backup", "20261127", "../x"}} {
		if _, err := v.Restore(ctx, "101", bad[0], bad[1], bad[2]); !errors.Is(err, ErrInvalid) {
			t.Fatal(bad)
		}
	}
	if _, err := v.Backup(ctx, "101"); err != nil {
		t.Fatal(err)
	}
}

func TestAddUser(t *testing.T) {
	v, calls := fixture(t, master, func(call) string { return `{"done":"42"}` })
	uid, err := v.AddUser(context.Background(), "c@client.com", "passw0rd!", "Ana", "B")
	if err != nil || uid != "42" {
		t.Fatal(uid, err)
	}
	f := (*calls)[0].form
	if f.Get("priority") != "0" || f.Get("newemail") != "c@client.com" || f.Get("adduser") != "1" {
		t.Fatalf("%v", f)
	}
	if _, err := v.AddUser(context.Background(), "nope", "passw0rd!", "", ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("bad email")
	}
}

func TestNoKey(t *testing.T) {
	v, _ := fixture(t, "", func(call) string { return "{}" })
	if v.Available() {
		t.Fatal("available without Virtualizor")
	}
	if _, err := v.Action(context.Background(), "1", "start", ""); !errors.Is(err, ErrNoVz) {
		t.Fatal(err)
	}
	o, calls := fixture(t, "", func(call) string { return `{"done":1}` })
	o.Key, o.Pass, o.URL = "k", "p", "https://127.0.0.1:4085/"
	if !o.Available() {
		t.Fatal("agent.yaml key not honoured")
	}
	if _, err := o.Action(context.Background(), "1", "start", ""); err != nil || (*calls)[0].query.Get("adminapikey") != "k" {
		t.Fatal(err)
	}
}

func TestResources(t *testing.T) {
	v, calls := fixture(t, master, func(c call) string {
		switch c.query.Get("act") {
		case "storage":
			return `{"error":["Permission denied"]}`
		case "servers":
			return `{"servs":{"0":{"serid":"0","server_name":"localhost"}}}`
		}
		return `{"plans":{}}`
	})
	r, err := v.Resources(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r["servers"] == nil || r["errors"].(map[string]string)["storage"] == "" || len(*calls) != 7 {
		t.Fatalf("%v", r)
	}
	f, _ := fixture(t, master, func(c call) string { return `{"error":"bad key"}` })
	if _, err := f.Resources(context.Background()); err == nil {
		t.Fatal("servers failure ignored")
	}
}
