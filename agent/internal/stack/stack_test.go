package stack

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denny-bold/fleet-console/agent/internal/caddy"
)

type fake struct {
	calls  []string
	policy map[string]bool  // packages with a candidate
	fail   map[string]error // by command name
	hook   map[string]func(c Cmd, out io.Writer) error
}

func (f *fake) Run(_ context.Context, c Cmd, out io.Writer) error {
	f.calls = append(f.calls, c.Name+" "+strings.Join(c.Args, " "))
	if err := f.fail[c.Name]; err != nil {
		return err
	}
	if h := f.hook[c.Name]; h != nil {
		return h(c, out)
	}
	switch c.Name {
	case "apt-cache":
		pkg := c.Args[len(c.Args)-1]
		if f.policy[pkg] {
			_, _ = io.WriteString(out, pkg+":\n  Installed: (none)\n  Candidate: 1.0\n")
		} else {
			_, _ = io.WriteString(out, pkg+":\n  Installed: (none)\n  Candidate: (none)\n")
		}
	case "caddy":
		_, _ = io.WriteString(out, "v2.10.2 h1:abc\n")
	}
	return nil
}

func root(t *testing.T, osRelease string) string {
	r := t.TempDir()
	_ = os.MkdirAll(filepath.Join(r, "etc"), 0o755)
	_ = os.WriteFile(filepath.Join(r, "etc/os-release"), []byte(osRelease), 0o644)
	return r
}

const noble = "PRETTY_NAME=\"Ubuntu 24.04.3 LTS\"\nID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n"

func TestStatusReadsTheSystem(t *testing.T) {
	r := root(t, noble)
	for _, p := range []string{"usr/sbin/php-fpm8.3", "usr/sbin/php-fpm8.4", "usr/sbin/php-fpm-weird", "usr/sbin/mariadbd", "usr/bin/restic"} {
		_ = os.MkdirAll(filepath.Dir(filepath.Join(r, p)), 0o755)
		_ = os.WriteFile(filepath.Join(r, p), nil, 0o755)
	}
	s := &Stack{Root: r, Run: &fake{}}
	st := s.Status(context.Background())
	if !st.Supported || st.OS.Codename != "noble" || strings.Join(st.PHP, ",") != "8.3,8.4" || !st.MariaDB || st.Postgres || st.Caddy != "v2.10.2" || !st.Restic || st.Installed {
		t.Fatalf("%+v", st)
	}
}

func TestInstallRefusesUnsupportedAndBadChoices(t *testing.T) {
	s := &Stack{Root: root(t, "PRETTY_NAME=\"CentOS Stream 9\"\nID=centos\nVERSION_ID=\"9\"\n"), Run: &fake{}}
	if err := s.Install(context.Background(), InstallArgs{PHP: []string{"8.3"}, DB: "none"}, io.Discard); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
	s.Root = root(t, noble)
	for _, a := range []InstallArgs{{PHP: nil, DB: "none"}, {PHP: []string{"9.9"}, DB: "none"}, {PHP: []string{"8.3; rm -rf /"}, DB: "none"}, {PHP: []string{"8.3"}, DB: "oracle"}} {
		if err := s.Install(context.Background(), a, io.Discard); err == nil {
			t.Errorf("%+v accepted", a)
		}
	}
}

func TestInstallUsesDistroPHPWhenItHasTheVersion(t *testing.T) {
	r := root(t, noble)
	f := &fake{policy: map[string]bool{"php8.3-fpm": true, "php8.3-cli": true, "php8.3-mysql": true}}
	s := &Stack{Root: r, Run: f}
	if err := s.Install(context.Background(), InstallArgs{PHP: []string{"8.3"}, DB: "mariadb"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(f.calls, "\n")
	for _, want := range []string{"apt-get -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold update",
		"install -y --no-install-recommends php8.3-fpm php8.3-cli php8.3-mysql", "mariadb-server", "systemctl enable --now php8.3-fpm"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	if strings.Contains(strings.Join(filter(f.calls, "apt-get"), "\n"), "php8.3-gd") {
		t.Error("installed a package without a candidate")
	}
	if _, err := os.Stat(filepath.Join(r, "etc/fleet-stack/installed")); err != nil {
		t.Error("not marked installed")
	}
}

func TestSiteValidationAndConfig(t *testing.T) {
	r := root(t, noble)
	_ = os.MkdirAll(filepath.Join(r, "usr/sbin"), 0o755)
	_ = os.WriteFile(filepath.Join(r, "usr/sbin/php-fpm8.3"), nil, 0o755)
	s := &Stack{Root: r, Run: &fake{}}
	for name, a := range map[string]SiteArgs{
		"bad user":     {User: "Root", Domain: "a.test", PHP: "8.3"},
		"bad domain":   {User: "shop", Domain: "a test", PHP: "8.3"},
		"missing php":  {User: "shop", Domain: "a.test", PHP: "8.1"},
		"bad db name":  {User: "shop", Domain: "a.test", PHP: "8.3", DBEngine: "mariadb", DBName: "x`; DROP", DBUser: "shop", DBPassword: "abcdefghijkl"},
		"weak db pass": {User: "shop", Domain: "a.test", PHP: "8.3", DBEngine: "mariadb", DBName: "shop", DBUser: "shop", DBPassword: "pa'ss"},
		"no caddy":     {User: "shop", Domain: "a.test", PHP: "8.3"},
	} {
		if _, err := s.CreateSite(context.Background(), a, io.Discard); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	p := pool("shop", "/var/www/shop", "caddy", "caddy")
	for _, want := range []string{"[shop]", "user = shop", "listen = /run/php/fleet-shop.sock", "listen.owner = caddy", "open_basedir] = /var/www/shop/:/tmp/"} {
		if !strings.Contains(p, want) {
			t.Errorf("pool lacks %q", want)
		}
	}
	f := string(siteFragment(&Site{User: "shop", Domain: "shop.test", Aliases: []string{"www.shop.test"}, Root: "/var/www/shop"}))
	for _, want := range []string{"shop.test, www.shop.test {", "root * /var/www/shop/public", "php_fastcgi unix//run/php/fleet-shop.sock", "respond @hidden 404"} {
		if !strings.Contains(f, want) {
			t.Errorf("fragment lacks %q:\n%s", want, f)
		}
	}
}

func TestFailedSiteIsUndoneIncludingItsDatabase(t *testing.T) {
	r := root(t, noble)
	_ = os.MkdirAll(filepath.Join(r, "usr/sbin"), 0o755)
	_ = os.WriteFile(filepath.Join(r, "usr/sbin/php-fpm8.3"), nil, 0o755)
	_ = os.MkdirAll(filepath.Join(r, "etc/php/8.3/fpm/pool.d"), 0o755)
	conf := filepath.Join(r, "etc/caddy/Caddyfile")
	_ = os.MkdirAll(filepath.Dir(conf), 0o755)
	_ = os.WriteFile(conf, []byte("{\n}\n"), 0o644)
	m := caddy.NewMonitor(nil)
	// Caddy's own binary is missing, so writing the site's config fails late,
	// after the user, pool and database exist.
	m.SetServers(&caddy.Server{ID: "host:" + conf, Kind: "host", Software: "caddy", ConfigPath: conf, HostPath: conf, Bin: filepath.Join(r, "no-caddy")})
	f := &fake{fail: map[string]error{"id": errors.New("no such user")}}
	s := &Stack{Root: r, Run: f, Caddy: m, SitesDir: filepath.Join(r, "var/www")}
	_ = s.saveState(stackState{Web: WebCaddy})
	var log strings.Builder
	_, err := s.CreateSite(context.Background(), SiteArgs{User: "shop", Domain: "shop.test", PHP: "8.3", DBEngine: "mariadb", DBName: "shop_db", DBUser: "shop", DBPassword: "abcdefghijkl1234"}, &log)
	if err == nil || !strings.Contains(err.Error(), "caddy") {
		t.Fatalf("err %v\n%s", err, log.String())
	}
	calls := strings.Join(f.calls, "\n")
	for _, want := range []string{"useradd --system", "mariadb ", "userdel shop"} {
		if !strings.Contains(calls, want) {
			t.Errorf("no %q in:\n%s", want, calls)
		}
	}
	if n := strings.Count(calls, "mariadb "); n != 2 {
		t.Errorf("database created and dropped: %d mariadb calls", n)
	}
	if _, err := os.Stat(filepath.Join(r, "var/www/shop")); err == nil {
		t.Error("site folder left behind")
	}
}

func filter(l []string, prefix string) []string {
	var out []string
	for _, x := range l {
		if strings.HasPrefix(x, prefix) {
			out = append(out, x)
		}
	}
	return out
}

func TestPrepareInstallsGitDockerAndCaddy(t *testing.T) {
	r := root(t, "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n")
	// The repositories are there already (no download in the test).
	for _, p := range []string{"usr/share/keyrings/docker.gpg", "etc/apt/sources.list.d/docker.list"} {
		_ = os.MkdirAll(filepath.Dir(filepath.Join(r, p)), 0o755)
		_ = os.WriteFile(filepath.Join(r, p), []byte("x"), 0o644)
	}
	installed := false
	f := &fake{hook: map[string]func(c Cmd, out io.Writer) error{
		"docker": func(Cmd, io.Writer) error {
			if !installed {
				return errors.New("not found")
			}
			return nil
		},
		"apt-get": func(c Cmd, _ io.Writer) error {
			if strings.Contains(strings.Join(c.Args, " "), "docker-ce") {
				installed = true
			}
			return nil
		},
	}}
	s := &Stack{Root: r, Run: f}
	if err := s.Prepare(context.Background(), PrepareArgs{Docker: true, Caddy: true}, io.Discard); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(f.calls, "\n")
	for _, want := range []string{"ca-certificates curl gnupg git", "install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin",
		"systemctl enable --now docker", "systemctl enable --now caddy"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	// Again: nothing new to install.
	f.calls = nil
	if err := s.Prepare(context.Background(), PrepareArgs{Docker: true}, io.Discard); err != nil || strings.Contains(strings.Join(f.calls, "\n"), "docker-ce") {
		t.Fatalf("%v %v", err, f.calls)
	}
	s.Root = root(t, "PRETTY_NAME=\"Alpine\"\nID=alpine\nVERSION_ID=\"3.20\"\n")
	if err := s.Prepare(context.Background(), PrepareArgs{Docker: true}, io.Discard); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
}
