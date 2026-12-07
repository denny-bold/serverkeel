package stack

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/caddy"
)

var emailRe = regexp.MustCompile(`^[^@\s]{1,64}@([a-z0-9-]+\.)+[a-z]{2,63}$`)

func webName(w string) string {
	return map[string]string{WebCaddy: "Caddy", WebNginx: "Nginx", WebApache: "Apache", WebOLS: "OpenLiteSpeed"}[w]
}

// webReady says whether vhosts can be added now.
func (s *Stack) webReady() error {
	switch s.Web() {
	case "":
		return fmt.Errorf("%w: install the web stack first", ErrNoWeb)
	case WebCaddy:
		if s.Caddy == nil || s.Caddy.HostCaddy() == nil {
			return fmt.Errorf("%w: install the web stack first", caddy.ErrNoHostCaddy)
		}
	}
	return nil
}

// FrontReady reports whether domains go through a server other than Caddy
// (App Store apps then use PutVhost instead of a Caddy fragment).
func (s *Stack) FrontReady() bool {
	w := s.Web()
	return w != "" && w != WebCaddy
}

func (s *Stack) domainsFree(domain string, aliases []string) error {
	want := append([]string{domain}, aliases...)
	for _, other := range s.sites() {
		for _, h := range append([]string{other.Domain}, other.Aliases...) {
			for _, x := range want {
				if strings.EqualFold(h, x) {
					return fmt.Errorf("%s is already served by site %s", h, other.User)
				}
			}
		}
	}
	if msg := s.hostTaken(want, ""); msg != "" {
		return errors.New(msg)
	}
	return nil
}

// portOwner names the program listening on a TCP port ("" when free).
func (s *Stack) portOwner(ctx context.Context, port int) string {
	out, err := s.quiet(ctx, "ss", "-Hltnp", fmt.Sprintf("sport = :%d", port))
	if err != nil || strings.TrimSpace(out) == "" {
		return ""
	}
	if m := regexp.MustCompile(`users:\(\("([^"]+)"`).FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return "another program"
}

var webProcs = map[string][]string{
	WebCaddy:  {"caddy"},
	WebNginx:  {"nginx"},
	WebApache: {"apache2", "httpd"},
	WebOLS:    {"litespeed", "openlitespeed", "lshttpd"},
}

// canUseWeb refuses a front server that would fight with what is there:
// another server that already has sites, apps or vhosts, or a program the
// stack does not manage holding port 80 or 443.
func (s *Stack) canUseWeb(ctx context.Context, web string) error {
	cur := s.Web()
	if cur != "" && cur != web {
		if n := len(s.sites()) + len(s.vhosts()); n > 0 {
			return fmt.Errorf("this server already serves %d site(s) through %s; move or delete them before switching to %s", n, webName(cur), webName(web))
		}
		if cur == WebCaddy && s.Caddy != nil {
			if hc := s.Caddy.HostCaddy(); hc != nil && len(hc.Fragments()) > 0 {
				return fmt.Errorf("Caddy still serves App Store domains (%s); remove their domains before switching to %s", strings.Join(hc.Fragments(), ", "), webName(web))
			}
		}
	}
	for _, port := range []int{80, 443} {
		p := s.portOwner(ctx, port)
		if p == "" || contains(webProcs[web], p) || (cur != "" && contains(webProcs[cur], p)) {
			continue
		}
		return fmt.Errorf("port %d is taken by %s; stop it first or install the stack with that web server", port, p)
	}
	return nil
}

// retireWeb stops the previous front server (it has nothing left to serve).
func (s *Stack) retireWeb(ctx context.Context, web string, out io.Writer) error {
	unit := map[string]string{WebCaddy: "caddy", WebNginx: "nginx", WebApache: "apache2", WebOLS: "lshttpd"}[web]
	step(out, "Stopping %s (switching web servers)", webName(web))
	_ = s.sh(ctx, out, "systemctl", "disable", "--now", unit)
	if web == WebOLS {
		_ = s.sh(ctx, io.Discard, olsRoot+"/bin/lswsctrl", "stop")
	}
	return nil
}

func (s *Stack) installWeb(ctx context.Context, o OS, web string, out io.Writer) error {
	if web == WebCaddy {
		return s.installCaddy(ctx, o, out)
	}
	_ = os.MkdirAll(s.path(acmeRoot+"/.well-known/acme-challenge"), 0o755)
	_ = os.MkdirAll(s.path(vhostRoot), 0o755)
	var err error
	switch web {
	case WebNginx:
		err = s.installNginx(ctx, out)
	case WebApache:
		err = s.installApache(ctx, out)
	case WebOLS:
		err = s.installOLS(ctx, o, out)
	}
	if err != nil {
		return err
	}
	step(out, "Installing certbot for Let's Encrypt certificates")
	if err := s.apt(ctx, out, "install", "-y", "--no-install-recommends", "certbot"); err != nil {
		return err
	}
	_ = s.sh(ctx, io.Discard, "systemctl", "enable", "--now", "certbot.timer")
	return nil
}

func (s *Stack) installNginx(ctx context.Context, out io.Writer) error {
	step(out, "Installing Nginx")
	if err := s.apt(ctx, out, "install", "-y", "--no-install-recommends", "nginx"); err != nil {
		return err
	}
	_ = os.Remove(s.path("/etc/nginx/sites-enabled/default"))
	v6 := ""
	v6ssl := ""
	if s.ipv6() {
		v6 = "    listen [::]:80 default_server;\n"
		v6ssl = "    listen [::]:443 ssl default_server;\n"
	}
	conf := fmt.Sprintf(nginxDefault, acmeRoot, v6, v6ssl)
	// ssl_reject_handshake needs Nginx 1.19.4 (Ubuntu 22.04 ships 1.18).
	if ver, _ := s.quiet(ctx, "nginx", "-v"); !nginxAtLeast(ver, 1, 19, 4) {
		conf = conf[:strings.LastIndex(conf, "server {")]
	}
	p := s.path("/etc/nginx/sites-available/fleet-default.conf")
	link := s.path("/etc/nginx/sites-enabled/fleet-default.conf")
	if err := s.swapConfig(ctx, WebNginx, map[string][]byte{p: []byte(conf)}, func() error {
		_ = os.Remove(link)
		return os.Symlink(p, link)
	}); err != nil {
		return err
	}
	return s.sh(ctx, out, "systemctl", "enable", "--now", "nginx")
}

func nginxAtLeast(v string, maj, min, patch int) bool {
	m := regexp.MustCompile(`nginx/(\d+)\.(\d+)\.(\d+)`).FindStringSubmatch(v)
	if m == nil {
		return false
	}
	var a [3]int
	for i := range a {
		fmt.Sscan(m[i+1], &a[i])
	}
	want := [3]int{maj, min, patch}
	for i := range a {
		if a[i] != want[i] {
			return a[i] > want[i]
		}
	}
	return true
}

func (s *Stack) installApache(ctx context.Context, out io.Writer) error {
	step(out, "Installing Apache")
	if err := s.apt(ctx, out, "install", "-y", "--no-install-recommends", "apache2"); err != nil {
		return err
	}
	// Event MPM with PHP over FastCGI: no mod_php, one PHP-FPM pool per site.
	_ = s.sh(ctx, io.Discard, "a2dismod", "-q", "-f", "mpm_prefork", "php*")
	if err := s.sh(ctx, out, "a2enmod", "-q", "mpm_event", "proxy", "proxy_fcgi", "proxy_http", "proxy_wstunnel", "setenvif", "rewrite", "headers", "ssl", "http2", "alias"); err != nil {
		return err
	}
	_ = s.sh(ctx, io.Discard, "a2dissite", "-q", "000-default")
	p := s.path("/etc/apache2/sites-available/fleet-default.conf")
	if err := s.swapConfig(ctx, WebApache, map[string][]byte{p: []byte(fmt.Sprintf(apacheDefault, acmeRoot))}, func() error {
		return s.sh(ctx, io.Discard, "a2ensite", "-q", "fleet-default")
	}); err != nil {
		return err
	}
	return s.sh(ctx, out, "systemctl", "enable", "--now", "apache2")
}

func (s *Stack) installOLS(ctx context.Context, o OS, out io.Writer) error {
	if !exists(s.path(olsRoot + "/bin/openlitespeed")) {
		step(out, "Installing OpenLiteSpeed")
		if err := s.addRepo(ctx, "litespeed", "https://rpms.litespeedtech.com/debian/lst_repo.gpg", false,
			"deb [signed-by={keyring}] https://rpms.litespeedtech.com/debian/ "+o.Codename+" main", out); err != nil {
			return fmt.Errorf("OpenLiteSpeed needs the LiteSpeed repository: %w", err)
		}
		if err := s.apt(ctx, out, "install", "-y", "--no-install-recommends", "openlitespeed"); err != nil {
			return err
		}
	} else {
		step(out, "OpenLiteSpeed is already installed")
	}
	conf := s.path(olsRoot + "/conf")
	key, crt := conf+"/fleet-default.key", conf+"/fleet-default.crt"
	if !exists(crt) {
		// The HTTPS listener needs a certificate before any site has one.
		if err := s.sh(ctx, io.Discard, "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
			"-subj", "/CN=fleet-default.invalid", "-keyout", key, "-out", crt); err != nil {
			return fmt.Errorf("default certificate: %w", err)
		}
		_ = os.Chmod(key, 0o600)
	}
	// The WebAdmin console and the example listener stay on localhost.
	adm := conf + "/../admin/conf/admin_config.conf"
	if b, err := os.ReadFile(adm); err == nil {
		nb := regexp.MustCompile(`(?m)^(\s*address\s+)\*:7080\s*$`).ReplaceAll(b, []byte("${1}127.0.0.1:7080"))
		if string(nb) != string(b) {
			_ = os.WriteFile(adm, nb, 0o600)
			step(out, "OpenLiteSpeed WebAdmin listens on 127.0.0.1:7080 only")
		}
	}
	main := conf + "/httpd_config.conf"
	b, err := os.ReadFile(main)
	if err != nil {
		return fmt.Errorf("OpenLiteSpeed config: %w", err)
	}
	b = regexp.MustCompile(`(?m)^(\s*address\s+)\*:8088\s*$`).ReplaceAll(b, []byte("${1}127.0.0.1:8088"))
	next := olsReplaceBlock(string(b), olsBlock(s.vhosts()))
	if err := s.swapConfig(ctx, WebOLS, map[string][]byte{main: []byte(next)}, nil); err != nil {
		return err
	}
	_ = s.sh(ctx, io.Discard, "systemctl", "enable", "lshttpd")
	_ = s.sh(ctx, out, olsRoot+"/bin/lswsctrl", "start")
	for i := 0; i < 10 && s.portOwner(ctx, 80) == ""; i++ {
		time.Sleep(time.Second)
	}
	return nil
}

// ProxyDomain serves an App Store app's domain through the front server.
func (s *Stack) ProxyDomain(ctx context.Context, name, domain string, port int, authHash string, out io.Writer) error {
	step(out, "Serving %s through %s", domain, webName(s.Web()))
	v := &Vhost{Name: name, Hosts: []string{domain}, Proxy: port, AuthHash: authHash}
	if old, err := s.vhost(name); err == nil {
		v.TLS, v.Expires = old.TLS, old.Expires
	}
	return s.PutVhost(ctx, v, out)
}

// RemoveDomain takes an app's domain off the front server.
func (s *Stack) RemoveDomain(ctx context.Context, name string, out io.Writer) error {
	return s.RemoveVhost(ctx, name, out)
}
