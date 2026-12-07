package deploy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/denny-bold/fleet-console/agent/internal/stack"
)

type fakeHost struct {
	needs   []stack.NativeNeeds
	pools   []string
	reloads int
	dbs     []string
	dropped []string
	caddy   map[string]string
	fail    error
}

func (h *fakeHost) EnsureNative(_ context.Context, n stack.NativeNeeds, _ io.Writer) error {
	h.needs = append(h.needs, n)
	return h.fail
}
func (h *fakeHost) NativePool(_ context.Context, user, version, root string, _ io.Writer) (string, error) {
	h.pools = append(h.pools, user+"|"+version+"|"+root)
	return "/run/php/fleet-" + user + ".sock", nil
}
func (h *fakeHost) ReloadPHP(context.Context, string, io.Writer) error { h.reloads++; return nil }
func (h *fakeHost) RemoveNativePool(_ context.Context, user, version string, _ io.Writer) {
	h.pools = append(h.pools, "removed|"+user)
}
func (h *fakeHost) NativeDB(_ context.Context, engine, name, user, password string, _ io.Writer) error {
	h.dbs = append(h.dbs, engine+"|"+name+"|"+user+"|"+password)
	return nil
}
func (h *fakeHost) DropNativeDB(_ context.Context, engine, name, _ string, _ io.Writer) error {
	h.dropped = append(h.dropped, engine+"|"+name)
	return nil
}
func (h *fakeHost) NativeCaddy(_ context.Context, name string, body []byte) error {
	h.caddy[name] = string(body)
	return nil
}
func (h *fakeHost) RemoveNativeCaddy(_ context.Context, name string) { delete(h.caddy, name) }

func nativeDeployer(t *testing.T, f *fakeEnv, h *fakeHost) *Deployer {
	d := newDeployer(t, f)
	d.Native = h
	d.AppsRoot = t.TempDir()
	d.UnitDir = t.TempDir()
	d.MiseBin = filepath.Join(t.TempDir(), "mise")
	d.InstallMise = func(_ context.Context, p string) error { return os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755) }
	d.Caddy = nil
	return d
}

func nodeSpec() Spec {
	return Spec{App: "shop", Repo: "https://github.com/acme/shop", Ref: "main", Build: "native", Health: "/up", Domain: "shop.example.com",
		Hooks: []string{"npx prisma migrate deploy"},
		Native: &NativeSpec{Runtime: "node", Version: "22", Build: "npm run build", DB: "postgresql", Cache: "valkey", Worker: "node worker.js",
			Env: map[string]string{"DATABASE_URL": "postgres://fa_shop:${DB_PASSWORD}@127.0.0.1:5432/fa_shop", "REDIS_URL": "redis://127.0.0.1:6379"}}}
}

func userScripts(f *fakeEnv) []string {
	var s []string
	for _, c := range f.calls {
		if strings.HasPrefix(c, "runuser -u fa-shop -- /bin/sh -c ") {
			s = append(s, c)
		}
	}
	return s
}

func TestNativeNodeDeployBlueGreen(t *testing.T) {
	f := &fakeEnv{head: sha1, images: map[string]bool{}, healthy: true, fail: map[string]bool{"id -u": true}}
	h := &fakeHost{caddy: map[string]string{}}
	d := nativeDeployer(t, f, h)
	front := &fakeFront{}
	d.Front = front
	var out bytes.Buffer
	st, err := d.Deploy(context.Background(), nodeSpec(), []byte("DB_PASSWORD=s3cretPassw0rd\nAPI_KEY='it''s'\n"), "", &out)
	if err != nil {
		t.Fatal(err, out.String())
	}
	if st.Build != "native" || st.Sha != sha1 || st.HostPort < PortMin || !reRelease.MatchString(st.Container) {
		t.Fatalf("%+v", st)
	}
	if len(h.needs) != 1 || h.needs[0].DB != "postgresql" || h.needs[0].Cache != "valkey" || h.needs[0].Caddy || h.needs[0].PHP != "" {
		t.Fatalf("needs %+v", h.needs)
	}
	if len(h.dbs) != 1 || h.dbs[0] != "postgresql|fa_shop|fa_shop|s3cretPassw0rd" {
		t.Fatalf("dbs %v", h.dbs)
	}
	if !has(f.calls, "useradd --system --user-group --home-dir "+filepath.Join(d.AppsRoot, "shop", "home")) {
		t.Fatalf("no user: %v", f.calls)
	}
	scripts := strings.Join(userScripts(f), "\n")
	for _, want := range []string{d.MiseBin + " install node@22", d.MiseBin + " exec node@22 -- sh -c 'npm run build'", d.MiseBin + " exec node@22 -- sh -c 'npx prisma migrate deploy'", "npm ci"} {
		if !strings.Contains(scripts, want) {
			t.Errorf("missing %q in user scripts", want)
		}
	}
	if st, err := os.Stat(d.AppsRoot); err != nil || st.Mode().Perm() != 0o711 {
		t.Fatalf("apps root must be passable by app users (0711), got %v %v", st.Mode().Perm(), err)
	}
	env, err := os.ReadFile(filepath.Join(d.AppsRoot, "shop", "env.sh"))
	if err != nil || !strings.Contains(string(env), "DATABASE_URL='postgres://fa_shop:s3cretPassw0rd@127.0.0.1:5432/fa_shop'") || !strings.Contains(string(env), "DB_PASSWORD='s3cretPassw0rd'") {
		t.Fatalf("env.sh %q %v", env, err)
	}
	if link, _ := os.Readlink(filepath.Join(d.AppsRoot, "shop", "current")); link != filepath.Join("releases", st.Container) {
		t.Fatalf("current -> %s", link)
	}
	web := "fleet-app-shop-web@" + strconv.Itoa(st.HostPort)
	if !has(f.calls, "systemctl start "+web) || !has(f.calls, "systemctl enable "+web) || !has(f.calls, "systemctl restart fleet-app-shop-worker") {
		t.Fatalf("units: %v", f.calls)
	}
	unit, _ := os.ReadFile(filepath.Join(d.UnitDir, "fleet-app-shop-web@.service"))
	for _, want := range []string{"User=fa-shop", "Environment=FLEET_PORT=%i", "ProtectSystem=strict", "NoNewPrivileges=yes", "ExecStart=/bin/sh " + filepath.Join(d.AppsRoot, "shop", "bin", "web.sh")} {
		if !strings.Contains(string(unit), want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	launcher, _ := os.ReadFile(filepath.Join(d.AppsRoot, "shop", "bin", "web.sh"))
	if !strings.Contains(string(launcher), "exec "+d.MiseBin+" exec node@22 -- sh -c 'npm start'") || !strings.Contains(string(launcher), "NODE_ENV") {
		t.Fatalf("launcher:\n%s", launcher)
	}
	if front.proxied != "shop.example.com:"+strconv.Itoa(st.HostPort) {
		t.Fatalf("published %q", front.proxied)
	}

	// Second deploy: a new port; the old web process stops.
	f.head = sha2
	st2, err := d.Deploy(context.Background(), nodeSpec(), []byte("DB_PASSWORD=s3cretPassw0rd\n"), "", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if st2.HostPort == st.HostPort || !has(f.calls, "systemctl disable --now "+web) || len(st2.Releases) != 2 {
		t.Fatalf("%+v %v", st2, f.calls)
	}

	// Rollback reuses the release built for sha1 (we fake its directory).
	_ = os.MkdirAll(filepath.Join(d.AppsRoot, "shop", "releases", st.Container), 0o755)
	_ = os.MkdirAll(filepath.Join(d.AppsRoot, "shop", "releases", st2.Container), 0o755)
	f.calls = nil
	rb := nodeSpec()
	rb.Sha = sha1
	st3, err := d.Deploy(context.Background(), rb, []byte("DB_PASSWORD=s3cretPassw0rd\n"), "", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if st3.Container != st.Container || has(f.calls, "git fetch") || strings.Contains(strings.Join(userScripts(f), "\n"), "npm run build") {
		t.Fatalf("rollback rebuilt: %+v %v", st3, f.calls)
	}
}

func TestNativeFailedReleaseGoesBack(t *testing.T) {
	f := &fakeEnv{head: sha1, images: map[string]bool{}, healthy: true}
	h := &fakeHost{caddy: map[string]string{}}
	d := nativeDeployer(t, f, h)
	d.Front = &fakeFront{}
	st, err := d.Deploy(context.Background(), nodeSpec(), []byte("DB_PASSWORD=s3cretPassw0rd\n"), "", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(d.AppsRoot, "shop", "releases", st.Container), 0o755)
	f.head, f.healthy = sha2, false
	var out bytes.Buffer
	if _, err := d.Deploy(context.Background(), nodeSpec(), []byte("DB_PASSWORD=s3cretPassw0rd\n"), "", &out); !errors.Is(err, ErrUnhealthy) {
		t.Fatalf("got %v", err)
	}
	if link, _ := os.Readlink(filepath.Join(d.AppsRoot, "shop", "current")); link != filepath.Join("releases", st.Container) {
		t.Fatalf("current -> %s; want the old release", link)
	}
	if !strings.Contains(out.String(), "previous release keeps serving") {
		t.Fatal(out.String())
	}
	if s, _ := d.state("shop"); s.Sha != sha1 {
		t.Fatalf("state moved to %s", s.Sha)
	}
}

func TestNativePHPAndRemove(t *testing.T) {
	f := &fakeEnv{head: sha1, images: map[string]bool{}, healthy: true}
	h := &fakeHost{caddy: map[string]string{}}
	d := nativeDeployer(t, f, h)
	s := Spec{App: "blog", Repo: "https://github.com/acme/blog", Ref: "main", Build: "native", Health: "/", Domain: "blog.example.com",
		Native: &NativeSpec{Runtime: "php", Version: "8.3", Docroot: "public", Assets: true, DB: "mariadb", Shared: []string{"storage"}, Scheduler: "php artisan schedule:work"}}
	st, err := d.Deploy(context.Background(), s, []byte("DB_PASSWORD=s3cretPassw0rd\n"), "", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if h.needs[0].PHP != "8.3" || !h.needs[0].Caddy || !h.needs[0].Composer || len(h.pools) != 1 || h.reloads == 0 {
		t.Fatalf("%+v pools=%v reloads=%d", h.needs, h.pools, h.reloads)
	}
	frag := h.caddy["dev-blog"]
	root := filepath.Join(d.AppsRoot, "blog", "current", "public")
	if !strings.Contains(frag, "http://127.0.0.1:"+strconv.Itoa(st.HostPort)+" {\n\tbind 127.0.0.1") || !strings.Contains(frag, "blog.example.com {") ||
		!strings.Contains(frag, "root * "+root) || !strings.Contains(frag, "php_fastcgi unix//run/php/fleet-fa-blog.sock") {
		t.Fatalf("fragment:\n%s", frag)
	}
	scripts := ""
	for _, c := range f.calls {
		if strings.HasPrefix(c, "runuser -u fa-blog") {
			scripts += c + "\n"
		}
	}
	if !strings.Contains(scripts, "composer install --no-dev") || !strings.Contains(scripts, d.MiseBin+" exec node@22 -- sh -c 'npm run build'") || !strings.Contains(scripts, "ln -sfn") {
		t.Fatalf("scripts:\n%s", scripts)
	}
	if has(f.calls, "systemctl start fleet-app-blog-web@") {
		t.Fatal("PHP has no web process")
	}
	if !has(f.calls, "systemctl restart fleet-app-blog-scheduler") {
		t.Fatal("scheduler not started")
	}
	if err := d.Remove(context.Background(), "blog", true, io.Discard); err != nil {
		t.Fatal(err)
	}
	if len(h.dropped) != 1 || h.dropped[0] != "mariadb|fa_blog" || h.caddy["dev-blog"] != "" || !has(f.calls, "userdel fa-blog") {
		t.Fatalf("remove: %v %v %v", h.dropped, h.caddy, f.calls)
	}
}

func TestNativeValidation(t *testing.T) {
	ok := nodeSpec()
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mut := range []func(*Spec){
		func(s *Spec) { s.Native = nil },
		func(s *Spec) { s.Native.Runtime = "cobol" },
		func(s *Spec) { s.Native.DB = "mongodb" },
		func(s *Spec) { s.Native.Worker = "a\nb" },
		func(s *Spec) { s.Native.Shared = []string{"../etc"} },
		func(s *Spec) { s.Native.Env = map[string]string{"bad-key": "x"} },
		func(s *Spec) { s.Native.Runtime, s.Native.Version = "php", "7" },
		func(s *Spec) { s.Native.Runtime, s.Native.Start = "rust", "../x" },
	} {
		s := nodeSpec()
		mut(&s)
		if err := s.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted %+v", s.Native)
		}
	}
	if got := nativeUser("a-very-long-application-name-that-goes-on"); len(got) > 32 || got[:3] != "fa-" {
		t.Fatal(got)
	}
	if got := envScript(map[string]string{"A": "x${B}y", "B": "default"}, []byte("B=1\nexport C=\"two words\"\n")); string(got) != "# Written by ServerKeel on every deploy.\nA='x1y'\nB='1'\nC='two words'\n" {
		t.Fatalf("%q", got)
	}
}

type fakeFront struct{ proxied string }

func (f *fakeFront) FrontReady() bool { return true }
func (f *fakeFront) ProxyDomain(_ context.Context, _, domain string, port int, _ string, _ io.Writer) error {
	f.proxied = domain + ":" + strconv.Itoa(port)
	return nil
}
func (f *fakeFront) RemoveDomain(context.Context, string, io.Writer) error { return nil }

func TestDotEnv(t *testing.T) {
	got := string(dotEnv(map[string]string{"APP_URL": "http://${HOST}", "DB_HOST": "127.0.0.1"},
		[]byte("HOST=wiki.example.com\nAPP_KEY=base64:ab+c/d=\nQUOTE=it's \"x\" $5\nDB_HOST=db\n")))
	for _, want := range []string{
		"APP_URL='http://wiki.example.com'\n", // defaults filled from the user's values
		"APP_KEY='base64:ab+c/d='\n",
		`QUOTE="it's \"x\" \$5"` + "\n", // a single quote: double quotes, escaped
		"DB_HOST='db'\n",                // the user's value wins
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Count(got, "DB_HOST=") != 1 {
		t.Errorf("DB_HOST twice:\n%s", got)
	}
}
