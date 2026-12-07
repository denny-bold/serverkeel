package stack

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeCert(t *testing.T, path string, hosts []string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: hosts[0]}, DNSNames: hosts,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	_ = os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

func nginxStack(t *testing.T) (*Stack, *fake, string) {
	r := root(t, noble)
	for _, d := range []string{"etc/nginx/sites-available", "etc/nginx/sites-enabled"} {
		_ = os.MkdirAll(filepath.Join(r, d), 0o755)
	}
	f := &fake{hook: map[string]func(Cmd, io.Writer) error{}}
	s := &Stack{Root: r, Run: f}
	_ = s.saveState(stackState{Web: WebNginx, Email: "ops@example.com"})
	return s, f, r
}

func TestNginxVhostGetsACertificateAndSwitchesToHTTPS(t *testing.T) {
	s, f, r := nginxStack(t)
	f.hook["certbot"] = func(c Cmd, _ io.Writer) error {
		writeCert(t, filepath.Join(r, "etc/letsencrypt/live/site-shop/fullchain.pem"), []string{"shop.example.com", "www.shop.example.com"})
		return nil
	}
	v := &Vhost{Name: "site-shop", Hosts: []string{"Shop.Example.com", "www.shop.example.com"}, Root: "/var/www/shop/public", PHPSock: "/run/php/fleet-shop.sock"}
	var log strings.Builder
	if err := s.PutVhost(context.Background(), v, &log); err != nil {
		t.Fatal(err, log.String())
	}
	if v.TLS != "active" || v.Expires == 0 {
		t.Fatalf("tls %q %v\n%s", v.TLS, v.TLSError, log.String())
	}
	calls := strings.Join(f.calls, "\n")
	for _, want := range []string{"nginx -t -q", "systemctl reload-or-restart nginx", "certbot certonly --webroot -w /var/lib/fleet-stack/acme --cert-name site-shop",
		"-d shop.example.com -d www.shop.example.com", "--email ops@example.com", "--deploy-hook systemctl reload nginx"} {
		if !strings.Contains(calls, want) {
			t.Errorf("no %q in\n%s", want, calls)
		}
	}
	conf, _ := os.ReadFile(filepath.Join(r, "etc/nginx/sites-available/fleet-site-shop.conf"))
	for _, want := range []string{"listen 443 ssl http2", "ssl_certificate /etc/letsencrypt/live/site-shop/fullchain.pem", "return 301 https://$host$request_uri",
		"fastcgi_pass unix:/run/php/fleet-shop.sock", "root /var/www/shop/public", "location ^~ /.well-known/acme-challenge/"} {
		if !strings.Contains(string(conf), want) {
			t.Errorf("config lacks %q:\n%s", want, conf)
		}
	}
	if l, err := os.Readlink(filepath.Join(r, "etc/nginx/sites-enabled/fleet-site-shop.conf")); err != nil || !strings.HasSuffix(l, "fleet-site-shop.conf") {
		t.Errorf("not enabled: %v", err)
	}
	if rec, err := s.vhost("site-shop"); err != nil || rec.TLS != "active" {
		t.Errorf("record %+v %v", rec, err)
	}
	// Another vhost cannot take the same host.
	if err := s.PutVhost(context.Background(), &Vhost{Name: "app-xy", Hosts: []string{"www.shop.example.com"}, Proxy: 8080}, io.Discard); err == nil || !strings.Contains(err.Error(), "already served by site-shop") {
		t.Errorf("duplicate host: %v", err)
	}
}

func TestCertificateFailureKeepsHTTPAndCanBeRetried(t *testing.T) {
	s, f, r := nginxStack(t)
	f.hook["certbot"] = func(c Cmd, out io.Writer) error {
		_, _ = io.WriteString(out, "Certbot failed to authenticate some domains\n  Domain: blog.example.com\n  Detail: DNS problem: NXDOMAIN looking up A for blog.example.com\n")
		return errors.New("exit status 1")
	}
	v := &Vhost{Name: "node-blog", Hosts: []string{"blog.example.com"}, Proxy: 30001}
	if err := s.PutVhost(context.Background(), v, io.Discard); err != nil {
		t.Fatal(err)
	}
	if v.TLS != "failed" || !strings.Contains(v.TLSError, "NXDOMAIN") {
		t.Fatalf("%q %q", v.TLS, v.TLSError)
	}
	conf, _ := os.ReadFile(filepath.Join(r, "etc/nginx/sites-available/fleet-node-blog.conf"))
	if strings.Contains(string(conf), "443") || !strings.Contains(string(conf), "proxy_pass http://127.0.0.1:30001") || !strings.Contains(string(conf), "try_files $uri @fleet_upstream") {
		t.Fatalf("http proxy config wrong:\n%s", conf)
	}
	f.hook["certbot"] = func(c Cmd, _ io.Writer) error {
		writeCert(t, filepath.Join(r, "etc/letsencrypt/live/node-blog/fullchain.pem"), []string{"blog.example.com"})
		return nil
	}
	got, err := s.Certify(context.Background(), "node-blog", io.Discard)
	if err != nil || got.TLS != "active" {
		t.Fatalf("%+v %v", got, err)
	}
	conf, _ = os.ReadFile(filepath.Join(r, "etc/nginx/sites-available/fleet-node-blog.conf"))
	if !strings.Contains(string(conf), "listen 443 ssl") {
		t.Fatal("not switched to https")
	}
}

func TestRejectedConfigIsRolledBack(t *testing.T) {
	s, f, r := nginxStack(t)
	f.hook["nginx"] = func(c Cmd, out io.Writer) error {
		_, _ = io.WriteString(out, "nginx: [emerg] unknown directive \"bogus\" in /etc/nginx/sites-enabled/fleet-app-xy.conf:3\n")
		return errors.New("exit status 1")
	}
	err := s.PutVhost(context.Background(), &Vhost{Name: "app-xy", Hosts: []string{"x.example.com"}, Proxy: 8080}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "unknown directive") {
		t.Fatalf("%v", err)
	}
	for _, p := range []string{"etc/nginx/sites-available/fleet-app-xy.conf", "etc/nginx/sites-enabled/fleet-app-xy.conf"} {
		if _, err := os.Lstat(filepath.Join(r, p)); err == nil {
			t.Errorf("%s left behind", p)
		}
	}
	if _, err := s.vhost("app-xy"); err == nil {
		t.Error("record saved for a rejected vhost")
	}
}

func TestRemoveVhostDropsConfigAndCertificate(t *testing.T) {
	s, f, r := nginxStack(t)
	writeCert(t, filepath.Join(r, "etc/letsencrypt/live/app-wiki/fullchain.pem"), []string{"wiki.example.com"})
	v := &Vhost{Name: "app-wiki", Hosts: []string{"wiki.example.com"}, Proxy: 8081, AuthHash: "$2y$10$abcdefghijklmnopqrstuuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0"}
	if err := s.PutVhost(context.Background(), v, io.Discard); err != nil || v.TLS != "active" {
		t.Fatalf("%v %q", err, v.TLS)
	}
	conf, _ := os.ReadFile(filepath.Join(r, "etc/nginx/sites-available/fleet-app-wiki.conf"))
	if !strings.Contains(string(conf), "auth_basic_user_file") {
		t.Error("no basic auth")
	}
	if b, _ := os.ReadFile(s.htpasswd("app-wiki")); !strings.HasPrefix(string(b), "fleet:$2y$") {
		t.Errorf("htpasswd %q", b)
	}
	if err := s.RemoveVhost(context.Background(), "app-wiki", io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "certbot delete --non-interactive --cert-name app-wiki") {
		t.Error("certificate not deleted")
	}
	if _, err := os.Stat(filepath.Join(r, "etc/nginx/sites-available/fleet-app-wiki.conf")); err == nil {
		t.Error("config left")
	}
}

func TestApacheAndOLSConfigs(t *testing.T) {
	php := &Vhost{Name: "site-shop", Hosts: []string{"shop.example.com", "www.shop.example.com"}, Root: "/var/www/shop/public", PHPSock: "/run/php/fleet-shop.sock", TLS: "active"}
	a := apacheVhost(php, "/x")
	for _, want := range []string{"<VirtualHost *:80>", "ServerAlias www.shop.example.com", "AllowOverride All",
		`SetHandler "proxy:unix:/run/php/fleet-shop.sock|fcgi://fleet-site-shop/"`, "SSLCertificateFile /etc/letsencrypt/live/site-shop/fullchain.pem",
		"RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]", "Alias /.well-known/acme-challenge/ /var/lib/fleet-stack/acme/.well-known/acme-challenge/"} {
		if !strings.Contains(a, want) {
			t.Errorf("apache lacks %q:\n%s", want, a)
		}
	}
	px := &Vhost{Name: "app-wiki", Hosts: []string{"wiki.example.com"}, Proxy: 8081}
	a = apacheVhost(px, "/x")
	for _, want := range []string{"ProxyPass / http://127.0.0.1:8081/ upgrade=websocket", "ProxyPass /.well-known/acme-challenge/ !",
		"RewriteRule ^/\\.well-known/acme-challenge/ http://127.0.0.1:8081%{REQUEST_URI} [P,L]", "ProxyPreserveHost On"} {
		if !strings.Contains(a, want) {
			t.Errorf("apache proxy lacks %q:\n%s", want, a)
		}
	}
	o := olsVhost(php, "/x")
	for _, want := range []string{"docRoot /var/www/shop/public", "vhAliases www.shop.example.com", "address uds://run/php/fleet-shop.sock",
		"add fcgi:fleet-site-shop-php php", "keyFile /etc/letsencrypt/live/site-shop/privkey.pem", "autoLoadHtaccess 1", "RewriteCond %{HTTPS} !=on"} {
		if !strings.Contains(o, want) {
			t.Errorf("ols lacks %q:\n%s", want, o)
		}
	}
	if strings.Count(o, "rewrite {") != 1 {
		t.Error("more than one rewrite block")
	}
	o = olsVhost(px, "/x")
	for _, want := range []string{"type proxy", "address 127.0.0.1:8081", "websocket / {", "docRoot /var/lib/fleet-stack/vhosts/app-wiki"} {
		if !strings.Contains(o, want) {
			t.Errorf("ols proxy lacks %q:\n%s", want, o)
		}
	}
	px.TLS = "failed"
	blk := olsBlock([]Vhost{*php, *px})
	if strings.Count(blk, "map fleet-site-shop shop.example.com, www.shop.example.com") != 2 || strings.Count(blk, "map fleet-app-wiki") != 1 {
		t.Errorf("listener maps wrong:\n%s", blk)
	}
	conf := "serverName x\nlistener Default {\n  address *:8088\n}\n"
	once := olsReplaceBlock(conf, blk)
	twice := olsReplaceBlock(once, blk)
	if once != twice || !strings.HasPrefix(once, conf) {
		t.Errorf("block replace not stable:\n%s\n---\n%s", once, twice)
	}
	c := string(caddyVhost(px, "v2.7.6"))
	if !strings.Contains(c, "reverse_proxy 127.0.0.1:8081") {
		t.Error(c)
	}
	px.AuthHash = "$2y$x"
	if c := string(caddyVhost(px, "v2.7.6")); !strings.Contains(c, "basicauth {") {
		t.Error(c)
	}
}

func TestSwitchingWebServersIsRefusedWithSitesOrForeignPort(t *testing.T) {
	s, f, _ := nginxStack(t)
	_ = s.saveVhost(&Vhost{Name: "site-shop", Hosts: []string{"shop.example.com"}, Root: "/r"})
	err := s.Install(context.Background(), InstallArgs{Web: WebApache, PHP: []string{"8.3"}, DB: "none"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "move or delete them") {
		t.Fatalf("%v", err)
	}
	_ = os.Remove(filepath.Join(s.vhostDir(), "site-shop.json"))
	f.hook["ss"] = func(c Cmd, out io.Writer) error {
		if strings.Contains(strings.Join(c.Args, " "), ":80") {
			_, _ = io.WriteString(out, `LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:(("haproxy",pid=812,fd=7))`+"\n")
		}
		return nil
	}
	err = s.Install(context.Background(), InstallArgs{Web: WebApache, PHP: []string{"8.3"}, DB: "none"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "port 80 is taken by haproxy") {
		t.Fatalf("%v", err)
	}
	if err := s.Install(context.Background(), InstallArgs{Web: "lighttpd", PHP: []string{"8.3"}, DB: "none"}, io.Discard); err == nil {
		t.Error("unknown web server accepted")
	}
}

func TestNginxDefaultDropsRejectHandshakeOnOldNginx(t *testing.T) {
	if !nginxAtLeast("nginx version: nginx/1.24.0 (Ubuntu)", 1, 19, 4) || nginxAtLeast("nginx version: nginx/1.18.0 (Ubuntu)", 1, 19, 4) {
		t.Fatal("version compare")
	}
}

func TestOLSConfigErrors(t *testing.T) {
	ok := "2026-11-27 15:50:13.474386 [ERROR] [2834] HttpFetch[1]:: SSL Verify failed.\n2026-11-27 [WARN] [2834] [config:server:vhosts:vhost:Example] Uid of /usr/local/lsws/Example/html/ is 0\n"
	if got := olsConfigErrors(ok); got != "" {
		t.Errorf("good config flagged: %s", got)
	}
	bad := "2026-11-27 [WARN] [PlainConf] [listener:y] parseFile find '{' and '}' do not match in the end of file /usr/local/lsws/conf/httpd_config.conf\n"
	if got := olsConfigErrors(bad); !strings.Contains(got, "do not match") {
		t.Errorf("broken config passed: %q", got)
	}
}
