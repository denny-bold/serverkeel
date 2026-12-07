package caddy

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseSites(t *testing.T) {
	raw, err := os.ReadFile("testdata/adapted.json")
	if err != nil {
		t.Fatal(err)
	}
	sites, err := ParseSites(raw)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Site{}
	for _, s := range sites {
		by[s.Host] = s
	}
	want := []string{"example.com", "www.example.com", "app.test", "*.wild.test", "plain.test", ":8088"}
	if len(sites) != len(want) {
		t.Fatalf("got %d sites: %+v", len(sites), sites)
	}
	for _, h := range want {
		if _, ok := by[h]; !ok {
			t.Fatalf("missing %s in %+v", h, sites)
		}
	}
	ex := by["example.com"]
	if ex.Group != "example.com, www.example.com" || ex.Port != 443 || ex.TLS != "auto" ||
		strings.Join(ex.Upstreams, ",") != "127.0.0.1:8080,127.0.0.1:8081" || strings.Join(ex.Handlers, ",") != "reverse_proxy" {
		t.Fatalf("example.com = %+v", ex)
	}
	app := by["app.test"]
	if app.TLS != "internal" || app.Root != "/srv/app" || strings.Join(app.Handlers, ",") != "reverse_proxy,file_server" {
		t.Fatalf("app.test = %+v", app)
	}
	if w := by["*.wild.test"]; w.TLS != "internal" || w.RedirectTo != "https://example.com" || w.Checkable() {
		t.Fatalf("wild = %+v", w)
	}
	if p := by["plain.test"]; p.TLS != "off" || p.Port != 80 || strings.Join(p.Handlers, ",") != "respond" {
		t.Fatalf("plain = %+v", p)
	}
	if b := by[":8088"]; b.TLS != "off" || b.Root != "/var/www" || !b.Checkable() {
		t.Fatalf("bare port = %+v", b)
	}
}

func TestParseRunArgs(t *testing.T) {
	cases := []struct {
		args       []string
		config, ad string
		ok         bool
	}{
		{[]string{"/usr/bin/caddy", "run", "--environ", "--config", "/etc/caddy/Caddyfile"}, "/etc/caddy/Caddyfile", "", true},
		{[]string{"caddy", "run", "--config=/x/site.json", "--adapter=json"}, "/x/site.json", "json", true},
		{[]string{"caddy", "run", "-c", "Caddyfile", "-a", "caddyfile"}, "Caddyfile", "caddyfile", true},
		{[]string{"caddy", "reverse-proxy", "--from", ":80"}, "", "", false},
		{[]string{"frankenphp", "run", "--config", "/etc/frankenphp/Caddyfile"}, "/etc/frankenphp/Caddyfile", "", true},
	}
	for _, c := range cases {
		cfg, ad, ok := parseRunArgs(c.args)
		if cfg != c.config || ad != c.ad || ok != c.ok {
			t.Errorf("%v => %q %q %v", c.args, cfg, ad, ok)
		}
	}
	if guessAdapter("/etc/caddy/Caddyfile", "") != "caddyfile" || guessAdapter("/x/c.json", "") != "json" {
		t.Error("guessAdapter")
	}
}

func TestFromContainerMapsBindMount(t *testing.T) {
	var c dockerInspect
	c.Name = "/edge"
	c.Config.Image = "caddy:2-alpine"
	c.Config.Cmd = []string{"caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"}
	c.State.Running = true
	c.Mounts = append(c.Mounts, struct {
		Type, Source, Destination string
		RW                        bool
	}{"bind", "/srv/edge/Caddyfile", "/etc/caddy/Caddyfile", true})
	s := fromContainer(c)
	if s == nil || s.ID != "docker:edge" || s.HostPath != "/srv/edge/Caddyfile" || !s.Editable() || s.Software != "caddy" {
		t.Fatalf("file mount: %+v", s)
	}

	c.Mounts[0].Source, c.Mounts[0].Destination = "/srv/edge/conf", "/etc/caddy"
	if s := fromContainer(c); s.HostPath != "/srv/edge/conf/Caddyfile" {
		t.Fatalf("dir mount: %+v", s)
	}
	c.Mounts[0].RW = false
	if s := fromContainer(c); s.Editable() || !strings.Contains(s.NotEditableReason, "read-only") {
		t.Fatalf("ro mount: %+v", s)
	}
	c.Mounts = nil
	if s := fromContainer(c); s.Editable() || s.HostPath != "" {
		t.Fatalf("baked into image: %+v", s)
	}

	var f dockerInspect
	f.Name, f.Config.Image, f.State.Running = "/panel", "fleet-panel:local", true
	f.Config.Cmd = []string{"frankenphp", "run", "--config", "/etc/caddy/Caddyfile"}
	if s := fromContainer(f); s == nil || s.Software != "frankenphp" {
		t.Fatalf("frankenphp: %+v", s)
	}
	var n dockerInspect
	n.Name, n.Config.Image, n.State.Running = "/db", "postgres:16", true
	n.Config.Cmd = []string{"postgres"}
	if fromContainer(n) != nil {
		t.Fatal("postgres is not a web server")
	}
}

// ---------------------------------------------------------------- live caddy

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// liveCaddy starts a real caddy (if installed) and returns the discovered server.
func liveCaddy(t *testing.T) (*Server, string, int, int) {
	bin, err := exec.LookPath("caddy")
	if err != nil {
		t.Skip("caddy not installed")
	}
	dir := t.TempDir()
	admin, httpPort, httpsPort := freePort(t), freePort(t), freePort(t)
	cfg := filepath.Join(dir, "Caddyfile")
	write := func(body string) {
		if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(fmt.Sprintf(`{
	admin 127.0.0.1:%d
	http_port %d
	https_port %d
	storage file_system %s
	skip_install_trust
	auto_https disable_redirects
}
http://one.test:%d {
	respond "one" 200
}
`, admin, httpPort, httpsPort, filepath.Join(dir, "data"), httpPort))
	cmd := exec.Command(bin, "run", "--config", cfg, "--adapter", "caddyfile")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "HOME="+dir, "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", httpPort)); err == nil {
			c.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	d := &Discoverer{Docker: "/nonexistent"}
	var srv *Server
	for _, s := range d.Discover(context.Background()) {
		if s.ConfigPath == cfg {
			srv = s
		}
	}
	if srv == nil {
		t.Fatal("running caddy not discovered")
	}
	return srv, cfg, httpPort, httpsPort
}

func TestLiveDiscoverValidateApplyCheck(t *testing.T) {
	srv, cfg, httpPort, httpsPort := liveCaddy(t)
	ctx := context.Background()
	if srv.Kind != "host" || srv.ID != "host:"+cfg || !srv.Editable() || srv.Adapter != "caddyfile" || !strings.HasPrefix(srv.Version, "v2") {
		t.Fatalf("discovered %+v", srv)
	}

	raw, err := srv.Adapt(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sites, _ := ParseSites(raw)
	if len(sites) != 1 || sites[0].Host != "one.test" || sites[0].Port != uint32(httpPort) || sites[0].TLS != "off" {
		t.Fatalf("sites %+v", sites)
	}
	if r := Check(ctx, srv, sites[0], 5*time.Second); !r.OK || r.Status != 200 {
		t.Fatalf("check %+v", r)
	}

	orig, _ := os.ReadFile(cfg)
	// Invalid config: rejected, live file untouched, no staged file left behind.
	bad := append(append([]byte{}, orig...), []byte("\ntwo.test {\n\tnot_a_directive\n}\n")...)
	if out, err := srv.Validate(ctx, bad); err != ErrInvalid || !strings.Contains(out, "not_a_directive") || strings.Contains(out, ".fleet-validate") {
		t.Fatalf("validate bad: %v %q", err, out)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(cfg), ".fleet-validate-*")); len(left) > 0 {
		t.Fatalf("staged files left: %v", left)
	}

	// Stale editor: the file changed since it was read.
	if _, _, err := srv.Apply(ctx, orig, "0000"); err != ErrChangedOnServer {
		t.Fatalf("stale apply: %v", err)
	}

	// Good change: TLS site with Caddy's internal CA, applied and reloaded.
	good := append(append([]byte{}, orig...), []byte(fmt.Sprintf("\nsecure.test:%d {\n\ttls internal\n\trespond \"secure\" 201\n}\n", httpsPort))...)
	backup, _, err := srv.Apply(ctx, good, Sum(orig))
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if b, _ := os.ReadFile(backup); string(b) != string(orig) {
		t.Fatal("backup does not hold the previous config")
	}
	raw, _ = srv.Adapt(ctx)
	sites, _ = ParseSites(raw)
	var sec Site
	for _, s := range sites {
		if s.Host == "secure.test" {
			sec = s
		}
	}
	if sec.TLS != "internal" {
		t.Fatalf("new site %+v in %+v", sec, sites)
	}
	var r CheckResult
	for i := 0; i < 30; i++ { // the internal certificate is issued on reload
		if r = Check(ctx, srv, sec, 5*time.Second); r.OK {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !r.OK || r.Status != 201 || r.CertNotAfter.IsZero() || r.CertTrusted || !strings.Contains(r.CertIssuer, "Caddy") {
		t.Fatalf("tls check %+v", r)
	}

	// Valid config that fails on reload (port already taken): rolled back.
	busy, _ := net.Listen("tcp", "127.0.0.1:0")
	defer busy.Close()
	clash := append(append([]byte{}, good...), []byte(fmt.Sprintf("\nhttp://three.test:%d {\n\trespond \"x\"\n}\n", busy.Addr().(*net.TCPAddr).Port))...)
	_, out, err := srv.Apply(ctx, clash, Sum(good))
	if err != ErrReloadFailed || !strings.Contains(out, "address already in use") {
		t.Fatalf("clash apply: %v %q", err, out)
	}
	if now, _ := os.ReadFile(cfg); string(now) != string(good) {
		t.Fatal("file not rolled back after failed reload")
	}
	if r := Check(ctx, srv, sites[0], 5*time.Second); !r.OK {
		t.Fatalf("server not serving after rollback: %+v", r)
	}

	// Down upstream shows as not OK.
	if r := Check(ctx, srv, Site{Host: "x.test", Port: uint32(freePort(t)), TLS: "off"}, 2*time.Second); r.OK || r.Error != "connection_refused" {
		t.Fatalf("refused %+v", r)
	}
}

func TestBackupsArePruned(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "Caddyfile")
	for i := 0; i < KeepBackups+3; i++ {
		_ = os.WriteFile(fmt.Sprintf("%s.fleet-202601%02dT000000Z.bak", p, i+1), nil, 0o600)
	}
	pruneBackups(p)
	left, _ := filepath.Glob(p + ".fleet-*.bak")
	if len(left) != KeepBackups || !strings.HasSuffix(left[0], "20260104T000000Z.bak") {
		t.Fatalf("left %v", left)
	}
}

// Docker path, against a real caddy container. Opt in: FLEET_TEST_DOCKER=1.
func TestLiveDockerContainer(t *testing.T) {
	if os.Getenv("FLEET_TEST_DOCKER") != "1" {
		t.Skip("set FLEET_TEST_DOCKER=1 (needs docker and the caddy:2-alpine image)")
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "Caddyfile")
	_ = os.WriteFile(cfg, []byte("{\n\tskip_install_trust\n}\nhttp://box.test {\n\trespond \"box\" 200\n}\n"), 0o644)
	name := fmt.Sprintf("fleet-caddy-test-%d", time.Now().UnixNano())
	if out, err := exec.Command("docker", "run", "-d", "--name", name, "-v", dir+":/etc/caddy", "caddy:2-alpine").CombinedOutput(); err != nil {
		t.Fatalf("docker run: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	time.Sleep(1500 * time.Millisecond)

	ctx := context.Background()
	var srv *Server
	for _, s := range (&Discoverer{ProcRoot: "/nonexistent"}).Discover(ctx) {
		if s.ID == "docker:"+name {
			srv = s
		}
	}
	if srv == nil || srv.HostPath != cfg || !srv.Editable() || len(srv.Addrs) == 0 {
		t.Fatalf("container not discovered right: %+v", srv)
	}
	raw, err := srv.Adapt(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sites, _ := ParseSites(raw)
	if len(sites) != 1 || sites[0].Host != "box.test" {
		t.Fatalf("sites %+v", sites)
	}
	if r := Check(ctx, srv, sites[0], 5*time.Second); !r.OK || r.Status != 200 {
		t.Fatalf("check %+v", r)
	}
	if _, err := srv.Validate(ctx, []byte("bad.test {\n\tnope\n}\n")); err != ErrInvalid {
		t.Fatalf("validate bad: %v", err)
	}
	orig, _ := os.ReadFile(cfg)
	next := []byte(strings.Replace(string(orig), `"box" 200`, `"box2" 202`, 1))
	if _, out, err := srv.Apply(ctx, next, Sum(orig)); err != nil {
		t.Fatalf("apply: %v %s", err, out)
	}
	if r := Check(ctx, srv, sites[0], 5*time.Second); r.Status != 202 {
		t.Fatalf("after apply %+v", r)
	}
}

func TestLocalCertsMakesEverySiteInternal(t *testing.T) {
	raw := []byte(`{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[{"match":[{"host":["a.test"]}],"handle":[{"handler":"static_response"}]}]}}},
		"tls":{"automation":{"policies":[{"issuers":[{"module":"internal"}]}]}}}}`)
	sites, err := ParseSites(raw)
	if err != nil || len(sites) != 1 || sites[0].TLS != "internal" {
		t.Fatalf("%+v %v", sites, err)
	}
}
