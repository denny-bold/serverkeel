package platform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denny-bold/fleet-console/agent/internal/stack"
)

type fake struct {
	calls []string
	hook  func(c stack.Cmd, out io.Writer) error
}

func (f *fake) Run(_ context.Context, c stack.Cmd, out io.Writer) error {
	f.calls = append(f.calls, c.Name+" "+strings.Join(c.Args, " "))
	if f.hook != nil {
		return f.hook(c, out)
	}
	return nil
}

type front struct {
	web     string
	proxied map[string]int
	removed []string
}

func (f *front) Web() string { return f.web }
func (f *front) ProxyDomain(_ context.Context, name, domain string, port int, _ string, _ io.Writer) error {
	if f.proxied == nil {
		f.proxied = map[string]int{}
	}
	f.proxied[name+" "+domain] = port
	return nil
}
func (f *front) RemoveDomain(_ context.Context, name string, _ io.Writer) error {
	f.removed = append(f.removed, name)
	return nil
}

func host(t *testing.T, osr string, memKB string, ipv6 bool) string {
	r := t.TempDir()
	_ = os.MkdirAll(filepath.Join(r, "etc"), 0o755)
	_ = os.MkdirAll(filepath.Join(r, "proc/net"), 0o755)
	_ = os.WriteFile(filepath.Join(r, "etc/os-release"), []byte(osr), 0o644)
	_ = os.WriteFile(filepath.Join(r, "proc/meminfo"), []byte("MemTotal:       "+memKB+" kB\n"), 0o644)
	if ipv6 {
		_ = os.WriteFile(filepath.Join(r, "proc/net/if_inet6"), nil, 0o644)
	}
	return r
}

const noble = "ID=ubuntu\nVERSION_ID=\"24.04\"\n"

func TestPreflight(t *testing.T) {
	r := host(t, noble, "2000000", false)
	f := &fake{hook: func(c stack.Cmd, out io.Writer) error {
		a := strings.Join(c.Args, " ")
		switch {
		case c.Name == "docker":
			return errors.New("no docker")
		case c.Name == "ss" && strings.Contains(a, ":25"):
			_, _ = io.WriteString(out, `LISTEN 0 100 0.0.0.0:25 0.0.0.0:* users:(("master",pid=9,fd=13))`+"\n")
		}
		return nil
	}}
	m := &Manager{Dir: filepath.Join(r, "opt"), Root: r, Run: f}
	_, p, err := m.Check(context.Background(), "mailcow", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(fatal(p), "\n")
	for _, want := range []string{"Docker with the compose plugin", "Install the web stack first", "mail.example.com", "Port 25 is used by master", "needs 6 GB of memory"} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in\n%s", want, all)
		}
	}
	m.Front = &front{web: "nginx"}
	_, p, _ = m.Check(context.Background(), "bigbluebutton", "bbb.example.com")
	all = strings.Join(fatal(p), "\n")
	for _, want := range []string{"needs IPv6", "Fleet web stack", "needs 4 GB of memory"} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in\n%s", want, all)
		}
	}
	if _, _, err := m.Check(context.Background(), "wordpress", "x.example.com"); !errors.Is(err, ErrUnknown) {
		t.Error(err)
	}
	if _, err := m.Install(context.Background(), InstallArgs{ID: "mailcow", Domain: "mail.example.com", Email: "a@example.com", Password: "abcdefghijklmnop1234"}, io.Discard); !errors.Is(err, ErrPreflight) {
		t.Errorf("install despite problems: %v", err)
	}
}

func TestMailcowInstall(t *testing.T) {
	r := host(t, noble, "8000000", true)
	dir := filepath.Join(r, "opt")
	var adminSQL string
	f := &fake{}
	f.hook = func(c stack.Cmd, out io.Writer) error {
		a := strings.Join(c.Args, " ")
		switch {
		case c.Name == "git" && strings.HasPrefix(a, "clone"):
			dst := c.Args[len(c.Args)-1]
			_ = os.MkdirAll(dst, 0o755)
			return os.WriteFile(filepath.Join(dst, "docker-compose.yml"), []byte("services: {}\n"), 0o644)
		case c.Name == "bash" && strings.Contains(a, "generate_config.sh"):
			env := strings.Join(c.Env, " ")
			if !strings.Contains(env, "MAILCOW_HOSTNAME=mail.example.com") || !strings.Contains(env, "SKIP_BRANCH=y") || !strings.Contains(env, "MAILCOW_TZ=Europe/Belgrade") {
				t.Errorf("generator env %s", env)
			}
			return os.WriteFile(filepath.Join(c.Dir, "mailcow.conf"), []byte("MAILCOW_HOSTNAME=mail.example.com\nDBNAME=mailcow\nDBUSER=mailcow\nDBPASS=dbpass123\nHTTP_PORT=80\nHTTP_BIND=\nHTTPS_PORT=443\nHTTPS_BIND=\nHTTP_REDIRECT=y\n"), 0o600)
		case c.Name == "docker" && strings.Contains(a, "exec -T mysql-mailcow") && c.Stdin != nil:
			adminSQL = string(c.Stdin)
		}
		return nil
	}
	fr := &front{web: "caddy"}
	m := &Manager{Dir: dir, Root: r, Run: f, Front: fr, probe: roomy("caddy")}
	res, err := m.Install(context.Background(), InstallArgs{ID: "mailcow", Domain: "Mail.Example.com", Email: "admin@example.com", Password: "abcdefghijklmnop1234", Timezone: "Europe/Belgrade"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if res.URL != "https://mail.example.com" || res.Logins["Admin password"] != "abcdefghijklmnop1234" {
		t.Errorf("%+v", res)
	}
	conf := readEnv(filepath.Join(dir, "mailcow/mailcow-dockerized/mailcow.conf"))
	if conf["HTTP_BIND"] != "127.0.0.1" || conf["HTTPS_BIND"] != "127.0.0.1" || conf["HTTP_REDIRECT"] != "n" || conf["HTTP_PORT"] == "80" {
		t.Errorf("conf %v", conf)
	}
	calls := strings.Join(f.calls, "\n")
	for _, want := range []string{"checkout --quiet -B master " + MailcowRef, "docker compose pull --quiet", "docker compose up -d"} {
		if !strings.Contains(calls, want) {
			t.Errorf("no %q in\n%s", want, calls)
		}
	}
	if !strings.Contains(adminSQL, "INSERT INTO admin (username, password, superadmin, active) VALUES ('admin', '{SSHA256}") {
		t.Errorf("admin sql %q", adminSQL)
	}
	if fr.proxied["platform-mailcow mail.example.com"] == 0 {
		t.Errorf("not proxied: %v", fr.proxied)
	}
	if st := m.Installed(); len(st) != 1 || st[0].Domain != "mail.example.com" {
		t.Errorf("%+v", st)
	}
	// Removing without keeping data deletes volumes and the folder.
	f.calls = nil
	if _, err := m.Remove(context.Background(), "mailcow", false, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "docker compose down --remove-orphans --volumes") || len(fr.removed) != 1 {
		t.Errorf("remove: %v %v", f.calls, fr.removed)
	}
	if _, err := os.Stat(filepath.Join(dir, "mailcow")); err == nil {
		t.Error("folder left")
	}
}

func TestSSHA256(t *testing.T) {
	h := ssha256("secret-password")
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "{SSHA256}"))
	if err != nil || len(raw) != 40 {
		t.Fatal(h, err)
	}
	sum := sha256.Sum256(append([]byte("secret-password"), raw[32:]...))
	if !bytes.Equal(sum[:], raw[:32]) {
		t.Fatal("hash does not verify")
	}
}

func TestSupabaseInstall(t *testing.T) {
	r := host(t, noble, "8000000", true)
	dir := filepath.Join(r, "opt")
	f := &fake{}
	f.hook = func(c stack.Cmd, out io.Writer) error {
		a := strings.Join(c.Args, " ")
		switch {
		case c.Name == "git" && strings.HasPrefix(a, "clone"):
			dst := c.Args[len(c.Args)-1]
			_ = os.MkdirAll(filepath.Join(dst, "docker"), 0o755)
			_ = os.WriteFile(filepath.Join(dst, "docker/docker-compose.yml"), []byte("services: {}\n"), 0o644)
			return os.WriteFile(filepath.Join(dst, "docker/.env.example"), []byte("POSTGRES_PASSWORD=x\nSITE_URL=http://localhost:3000\nDASHBOARD_USERNAME=supabase\nDASHBOARD_PASSWORD=this_password_is_insecure\n"), 0o644)
		case c.Name == "cp" && c.Args[0] == "-a":
			return os.Rename(c.Args[1], c.Args[2])
		case c.Name == "cp":
			b, _ := os.ReadFile(filepath.Join(c.Dir, c.Args[0]))
			return os.WriteFile(filepath.Join(c.Dir, c.Args[1]), b, 0o600)
		case c.Name == "sh" && strings.Contains(a, "generate-keys.sh"):
			return setEnv(filepath.Join(c.Dir, ".env"), map[string]string{"POSTGRES_PASSWORD": "pgsecret", "JWT_SECRET": "jwt", "ANON_KEY": "anon", "SERVICE_ROLE_KEY": "svc"})
		}
		return nil
	}
	fr := &front{web: "nginx"}
	m := &Manager{Dir: dir, Root: r, Run: f, Front: fr, probe: roomy("nginx")}
	res, err := m.Install(context.Background(), InstallArgs{ID: "supabase", Domain: "db.example.com", Email: "admin@example.com", Password: "abcdefghijklmnop1234"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	env := readEnv(filepath.Join(dir, "supabase/supabase/.env"))
	if env["SITE_URL"] != "https://db.example.com" || env["API_EXTERNAL_URL"] != "https://db.example.com/auth/v1" || env["DASHBOARD_PASSWORD"] != "abcdefghijklmnop1234" {
		t.Errorf("env %v", env)
	}
	ov, _ := os.ReadFile(filepath.Join(dir, "supabase/supabase/docker-compose.override.yml"))
	if !strings.Contains(string(ov), "ports: !override") || !strings.Contains(string(ov), "127.0.0.1:${POSTGRES_PORT}:5432") {
		t.Errorf("override:\n%s", ov)
	}
	if res.Logins["Service role key"] != "svc" || res.Logins["Studio password"] != "abcdefghijklmnop1234" {
		t.Errorf("%v", res.Logins)
	}
	if _, ok := res.Logins["Secret key"]; ok {
		t.Error("empty login kept")
	}
}

type rt func(*http.Request) (*http.Response, error)

func (f rt) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBBBRefusesAScriptThatDoesNotMatch(t *testing.T) {
	r := host(t, noble, "16000000", true)
	f := &fake{}
	m := &Manager{Dir: filepath.Join(r, "opt"), Root: r, Run: f, probe: func(context.Context) Host {
		h := roomy("")(nil)
		h.OS, h.IPv6 = "ubuntu 24.04", true
		return h
	}, HTTP: &http.Client{Transport: rt(func(q *http.Request) (*http.Response, error) {
		if !strings.Contains(q.URL.Path, BBBCommit) {
			t.Errorf("not pinned: %s", q.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("#!/bin/bash\necho tampered\n")), Header: http.Header{}}, nil
	})}}
	_, err := m.Install(context.Background(), InstallArgs{ID: "bigbluebutton", Domain: "bbb.example.com", Email: "admin@example.com", Password: "abcdefghijklmnop1234"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "pinned checksum") {
		t.Fatalf("%v", err)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "bash ") {
			t.Fatal("ran the script")
		}
	}
}

func roomy(web string) func(context.Context) Host {
	return func(context.Context) Host {
		return Host{OS: "ubuntu 24.04", CPUs: 8, RAMGB: 16, DiskGB: 200, IPv6: true, Docker: true, Web: web, Arch: "amd64"}
	}
}
