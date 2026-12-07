package stack

// The web front: whichever server answers on ports 80 and 443. Caddy keeps
// its own certificates; for Nginx, Apache and OpenLiteSpeed the stack asks
// certbot for a Let's Encrypt certificate per vhost (webroot challenge from a
// folder every vhost shares) and switches the vhost to HTTPS when it has one.
// A vhost that cannot get a certificate keeps working over HTTP and can be
// retried with vhost.cert.

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/caddy"
)

const (
	WebCaddy  = "caddy"
	WebNginx  = "nginx"
	WebApache = "apache"
	WebOLS    = "openlitespeed"
)

var (
	webs      = []string{WebCaddy, WebNginx, WebApache, WebOLS}
	vhostRe   = regexp.MustCompile(`^(site|node|app|platform)-[a-z0-9][a-z0-9-]{1,60}$`)
	ErrNoWeb  = errors.New("no_web_server")
	olsRoot   = "/usr/local/lsws"
	acmeRoot  = "/var/lib/fleet-stack/acme"
	vhostRoot = "/var/lib/fleet-stack/vhosts"
)

// Vhost is one name-based virtual host on the front server.
type Vhost struct {
	Name     string   `json:"name"`  // site-shop, node-blog, app-wiki, platform-mailcow
	Hosts    []string `json:"hosts"` // first is the main domain
	Root     string   `json:"root,omitempty"`
	PHPSock  string   `json:"php_sock,omitempty"`
	Proxy    int      `json:"proxy,omitempty"` // 127.0.0.1 port
	AuthHash string   `json:"auth_hash,omitempty"`
	TLS      string   `json:"tls"` // auto (Caddy) | active | failed | none
	TLSError string   `json:"tls_error,omitempty"`
	Expires  int64    `json:"cert_expires,omitempty"`
}

func (v *Vhost) https() bool { return v.TLS == "active" }

func (v *Vhost) validate() error {
	if !vhostRe.MatchString(v.Name) {
		return fmt.Errorf("bad vhost name %q", v.Name)
	}
	if len(v.Hosts) == 0 {
		return errors.New("a vhost needs a domain")
	}
	for _, h := range v.Hosts {
		if !domainRe.MatchString(h) {
			return fmt.Errorf("bad domain %q", h)
		}
	}
	if (v.Proxy == 0) == (v.Root == "") {
		return errors.New("a vhost serves either files or a proxy")
	}
	if v.AuthHash != "" && !strings.HasPrefix(v.AuthHash, "$2") {
		return errors.New("basic auth needs a bcrypt hash")
	}
	return nil
}

// ---------------------------------------------------------------- stack state

type stackState struct {
	Web   string `json:"web"`
	Email string `json:"email,omitempty"`
}

func (s *Stack) state() stackState {
	var st stackState
	b, err := os.ReadFile(filepath.Join(s.stateDir(), "stack.json"))
	if err == nil {
		_ = json.Unmarshal(b, &st)
	}
	if st.Web == "" && exists(filepath.Join(s.stateDir(), "installed")) {
		st.Web = WebCaddy // stacks installed before the choice existed
	}
	return st
}

func (s *Stack) saveState(st stackState) error {
	_ = os.MkdirAll(s.stateDir(), 0o700)
	b, _ := json.MarshalIndent(st, "", "  ")
	return os.WriteFile(filepath.Join(s.stateDir(), "stack.json"), b, 0o600)
}

// Web is the front server the stack was installed with ("" before install).
func (s *Stack) Web() string { return s.state().Web }

// webUser is the account the front server reads files as; PHP-FPM sockets
// and the public folders are opened to it.
func (s *Stack) webUser() (user, group string) {
	switch s.Web() {
	case WebNginx, WebApache:
		return "www-data", "www-data"
	case WebOLS:
		u, g := "nobody", "nogroup"
		if b, err := os.ReadFile(s.path(olsRoot + "/conf/httpd_config.conf")); err == nil {
			if m := regexp.MustCompile(`(?m)^user\s+(\S+)`).FindSubmatch(b); m != nil {
				u = string(m[1])
			}
			if m := regexp.MustCompile(`(?m)^group\s+(\S+)`).FindSubmatch(b); m != nil {
				g = string(m[1])
			}
		}
		return u, g
	}
	g := s.webGroup()
	return g, g
}

// ---------------------------------------------------------------- vhost records

func (s *Stack) vhostDir() string { return filepath.Join(s.stateDir(), "vhosts") }

func (s *Stack) vhost(name string) (*Vhost, error) {
	if !vhostRe.MatchString(name) {
		return nil, ErrNoSite
	}
	b, err := os.ReadFile(filepath.Join(s.vhostDir(), name+".json"))
	if err != nil {
		return nil, ErrNoSite
	}
	var v Vhost
	return &v, json.Unmarshal(b, &v)
}

func (s *Stack) vhosts() []Vhost {
	var out []Vhost
	m, _ := filepath.Glob(filepath.Join(s.vhostDir(), "*.json"))
	for _, p := range m {
		var v Vhost
		if b, err := os.ReadFile(p); err == nil && json.Unmarshal(b, &v) == nil {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Stack) saveVhost(v *Vhost) error {
	_ = os.MkdirAll(s.vhostDir(), 0o700)
	b, _ := json.MarshalIndent(v, "", "  ")
	return os.WriteFile(filepath.Join(s.vhostDir(), v.Name+".json"), b, 0o600)
}

// hostTaken names the vhost that already serves one of hosts.
func (s *Stack) hostTaken(hosts []string, except string) string {
	for _, v := range s.vhosts() {
		if v.Name == except {
			continue
		}
		for _, h := range v.Hosts {
			for _, x := range hosts {
				if strings.EqualFold(h, x) {
					return fmt.Sprintf("%s is already served by %s", x, v.Name)
				}
			}
		}
	}
	return ""
}

// ---------------------------------------------------------------- put / remove

// PutVhost writes (or rewrites) a vhost on the front server, then gets it a
// certificate when the server needs certbot. A certificate failure is not an
// error: the vhost keeps serving HTTP and v.TLS says why.
func (s *Stack) PutVhost(ctx context.Context, v *Vhost, out io.Writer) error {
	for i, h := range v.Hosts {
		v.Hosts[i] = strings.ToLower(h)
	}
	if err := v.validate(); err != nil {
		return err
	}
	web := s.Web()
	if web == "" {
		return fmt.Errorf("%w: install the web stack first", ErrNoWeb)
	}
	s.webMu.Lock()
	defer s.webMu.Unlock()
	if msg := s.hostTaken(v.Hosts, v.Name); msg != "" {
		return errors.New(msg)
	}
	if web == WebCaddy {
		hc := s.hostCaddy(ctx)
		if hc == nil {
			return caddy.ErrNoHostCaddy
		}
		if msg, err := hc.PutFragment(ctx, v.Name, caddyVhost(v, hc.Version)); err != nil {
			return fmt.Errorf("caddy: %v %s", err, msg)
		}
		v.TLS, v.TLSError = "auto", ""
		go s.Caddy.Rescan(context.WithoutCancel(ctx))
		return s.saveVhost(v)
	}
	if v.Proxy != 0 {
		_ = os.MkdirAll(s.path(vhostRoot+"/"+v.Name), 0o755)
	}
	_ = os.MkdirAll(s.path(acmeRoot+"/.well-known/acme-challenge"), 0o755)
	if v.AuthHash != "" {
		// Readable by the web server's workers only.
		p := s.htpasswd(v.Name)
		if err := os.WriteFile(p, []byte("fleet:"+v.AuthHash+"\n"), 0o640); err != nil {
			return err
		}
		_ = os.Chmod(p, 0o640)
		_, g := s.webUser()
		_ = s.sh(ctx, io.Discard, "chown", "root:"+g, p)
	}
	// Reuse a certificate that already covers every host.
	if exp, ok := s.certCovers(v.Name, v.Hosts); ok {
		v.TLS, v.TLSError, v.Expires = "active", "", exp
	} else if v.TLS == "active" {
		v.TLS = "none"
	}
	if err := s.writeVhost(ctx, web, v); err != nil {
		return err
	}
	if err := s.saveVhost(v); err != nil {
		return err
	}
	if !v.https() {
		s.certify(ctx, web, v, out)
	}
	return nil
}

// RemoveVhost takes a vhost off the front server and drops its certificate.
func (s *Stack) RemoveVhost(ctx context.Context, name string, out io.Writer) error {
	web := s.Web()
	v, err := s.vhost(name)
	if err != nil {
		// Sites made before vhost records existed only have a Caddy fragment.
		if web == WebCaddy && vhostRe.MatchString(name) {
			if hc := s.hostCaddy(ctx); hc != nil {
				if msg, err := hc.RemoveFragment(ctx, name); err != nil {
					return fmt.Errorf("caddy: %v %s", err, msg)
				}
			}
		}
		return nil
	}
	s.webMu.Lock()
	defer s.webMu.Unlock()
	switch web {
	case WebCaddy:
		if hc := s.hostCaddy(ctx); hc != nil {
			if msg, err := hc.RemoveFragment(ctx, name); err != nil {
				return fmt.Errorf("caddy: %v %s", err, msg)
			}
			go s.Caddy.Rescan(context.WithoutCancel(ctx))
		}
	case WebNginx, WebApache, WebOLS:
		if err := s.dropVhost(ctx, web, v); err != nil {
			return err
		}
		if v.TLS == "active" || v.TLS == "failed" {
			_ = s.sh(ctx, io.Discard, "certbot", "delete", "--non-interactive", "--cert-name", name)
		}
		_ = os.Remove(s.htpasswd(name))
		_ = os.RemoveAll(s.path(vhostRoot + "/" + name))
	}
	return os.Remove(filepath.Join(s.vhostDir(), name+".json"))
}

// Certify retries the certificate for a vhost (vhost.cert).
func (s *Stack) Certify(ctx context.Context, name string, out io.Writer) (*Vhost, error) {
	v, err := s.vhost(name)
	if err != nil {
		return nil, err
	}
	web := s.Web()
	if web == WebCaddy {
		step(out, "Caddy manages the certificate for %s on its own", v.Hosts[0])
		return v, nil
	}
	s.webMu.Lock()
	defer s.webMu.Unlock()
	if exp, ok := s.certCovers(v.Name, v.Hosts); ok {
		v.TLS, v.TLSError, v.Expires = "active", "", exp
		if err := s.writeVhost(ctx, web, v); err != nil {
			return nil, err
		}
		return v, s.saveVhost(v)
	}
	// Rewrite the vhost first so it has the current challenge handling.
	if err := s.writeVhost(ctx, web, v); err != nil {
		return nil, err
	}
	s.certify(ctx, web, v, out)
	return v, nil
}

func (s *Stack) certify(ctx context.Context, web string, v *Vhost, out io.Writer) {
	step(out, "Requesting a certificate for %s", strings.Join(v.Hosts, ", "))
	args := []string{"certonly", "--webroot", "-w", acmeRoot, "--cert-name", v.Name, "--non-interactive", "--agree-tos",
		"--keep-until-expiring", "--expand", "--deploy-hook", reloadCmd(web)}
	for _, h := range v.Hosts {
		args = append(args, "-d", h)
	}
	if e := s.state().Email; e != "" {
		args = append(args, "--email", e)
	} else {
		args = append(args, "--register-unsafely-without-email")
	}
	var env []string
	if s.ACMEServer != "" {
		args = append(args, "--server", s.ACMEServer)
	}
	if s.ACMECA != "" {
		env = append(env, "REQUESTS_CA_BUNDLE="+s.ACMECA)
	}
	var log bytes.Buffer
	err := s.run().Run(ctx, Cmd{Name: "certbot", Args: args, Env: env}, io.MultiWriter(&log, out))
	exp, ok := s.certCovers(v.Name, v.Hosts)
	if err != nil || !ok {
		v.TLS, v.TLSError = "failed", certbotReason(log.String(), err)
		step(out, "No certificate yet (%s); %s keeps working over HTTP. Retry once DNS points here.", v.TLSError, v.Hosts[0])
		_ = s.saveVhost(v)
		return
	}
	v.TLS, v.TLSError, v.Expires = "active", "", exp
	if err := s.writeVhost(ctx, web, v); err != nil {
		v.TLS, v.TLSError = "failed", err.Error()
		_ = s.writeVhost(ctx, web, v)
	} else {
		step(out, "HTTPS is on for %s (certificate valid until %s)", v.Hosts[0], time.Unix(exp, 0).UTC().Format("2006-01-02"))
	}
	_ = s.saveVhost(v)
}

// RetryCerts asks again for every vhost that has no certificate yet, so a
// site or app whose DNS was pointed here after it was created gets HTTPS
// without anyone pressing a button. It runs every interval until ctx ends.
func (s *Stack) RetryCerts(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		web := s.Web()
		if web == "" || web == WebCaddy {
			continue
		}
		for _, v := range s.vhosts() {
			if v.TLS == "failed" || v.TLS == "none" {
				_, _ = s.Certify(ctx, v.Name, io.Discard)
			}
		}
	}
}

// certbotReason picks the line that says why certbot failed.
func certbotReason(log string, err error) string {
	for _, l := range strings.Split(log, "\n") {
		l = strings.TrimSpace(l)
		for _, k := range []string{"Detail:", "Error:", "urn:ietf:params:acme:error"} {
			if i := strings.Index(l, k); i >= 0 {
				return strings.TrimSpace(l[i:])
			}
		}
	}
	if err != nil {
		return "certbot: " + err.Error()
	}
	return "certbot did not produce a certificate"
}

func (s *Stack) certPaths(name string) (cert, key string) {
	return "/etc/letsencrypt/live/" + name + "/fullchain.pem", "/etc/letsencrypt/live/" + name + "/privkey.pem"
}

// certCovers reports whether certbot's certificate for name covers every host
// and is still valid for a day; it returns the expiry.
func (s *Stack) certCovers(name string, hosts []string) (int64, bool) {
	c, _ := s.certPaths(name)
	b, err := os.ReadFile(s.path(c))
	if err != nil {
		return 0, false
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return 0, false
	}
	crt, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || time.Until(crt.NotAfter) < 24*time.Hour {
		return 0, false
	}
	for _, h := range hosts {
		if crt.VerifyHostname(h) != nil {
			return 0, false
		}
	}
	return crt.NotAfter.Unix(), true
}

func reloadCmd(web string) string {
	switch web {
	case WebNginx:
		return "systemctl reload nginx"
	case WebApache:
		return "systemctl reload apache2"
	case WebOLS:
		return olsRoot + "/bin/lswsctrl restart"
	}
	return "true"
}

func (s *Stack) htpasswd(name string) string {
	return s.path(vhostRoot + "/" + name + ".htpasswd")
}

// ---------------------------------------------------------------- per-server files

func (s *Stack) confPath(web, name string) string {
	switch web {
	case WebNginx:
		return s.path("/etc/nginx/sites-available/fleet-" + name + ".conf")
	case WebApache:
		return s.path("/etc/apache2/sites-available/fleet-" + name + ".conf")
	case WebOLS:
		return s.path(olsRoot + "/conf/vhosts/fleet-" + name + "/vhconf.conf")
	}
	return ""
}

func (s *Stack) ipv6() bool { return exists(s.path("/proc/net/if_inet6")) }

// writeVhost writes the vhost's config, tests the whole server config and
// reloads. A failed test puts the previous files back.
func (s *Stack) writeVhost(ctx context.Context, web string, v *Vhost) error {
	p := s.confPath(web, v.Name)
	var conf string
	switch web {
	case WebNginx:
		conf = nginxVhost(v, s.ipv6(), s.htpasswd(v.Name))
	case WebApache:
		conf = apacheVhost(v, s.htpasswd(v.Name))
	case WebOLS:
		conf = olsVhost(v, s.htpasswd(v.Name))
	default:
		return fmt.Errorf("unknown web server %q", web)
	}
	files := map[string][]byte{p: []byte(conf)}
	if web == WebOLS {
		all := s.vhosts()
		found := false
		for i := range all {
			if all[i].Name == v.Name {
				all[i], found = *v, true
			}
		}
		if !found {
			all = append(all, *v)
		}
		main, err := s.olsMain(all)
		if err != nil {
			return err
		}
		files[s.path(olsRoot+"/conf/httpd_config.conf")] = main
	}
	return s.swapConfig(ctx, web, files, func() error {
		switch web {
		case WebNginx:
			link := s.path("/etc/nginx/sites-enabled/fleet-" + v.Name + ".conf")
			_ = os.Remove(link)
			return os.Symlink(p, link)
		case WebApache:
			return s.sh(ctx, io.Discard, "a2ensite", "-q", "fleet-"+v.Name)
		}
		return nil
	})
}

func (s *Stack) dropVhost(ctx context.Context, web string, v *Vhost) error {
	p := s.confPath(web, v.Name)
	files := map[string][]byte{p: nil}
	if web == WebOLS {
		var rest []Vhost
		for _, x := range s.vhosts() {
			if x.Name != v.Name {
				rest = append(rest, x)
			}
		}
		main, err := s.olsMain(rest)
		if err != nil {
			return err
		}
		files[s.path(olsRoot+"/conf/httpd_config.conf")] = main
	}
	switch web {
	case WebNginx:
		_ = os.Remove(s.path("/etc/nginx/sites-enabled/fleet-" + v.Name + ".conf"))
	case WebApache:
		_ = s.sh(ctx, io.Discard, "a2dissite", "-q", "fleet-"+v.Name)
	}
	err := s.swapConfig(ctx, web, files, nil)
	if web == WebOLS {
		_ = os.RemoveAll(filepath.Dir(p))
	}
	return err
}

// swapConfig writes files (nil content deletes), runs enable, tests the
// server config and reloads; on a failed test every file goes back.
func (s *Stack) swapConfig(ctx context.Context, web string, files map[string][]byte, enable func() error) error {
	old := map[string][]byte{}
	for p, b := range files {
		if prev, err := os.ReadFile(p); err == nil {
			old[p] = prev
		}
		if b == nil {
			_ = os.Remove(p)
			continue
		}
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			return err
		}
	}
	restore := func() {
		for p := range files {
			if prev, ok := old[p]; ok {
				_ = os.WriteFile(p, prev, 0o644)
			} else {
				_ = os.Remove(p)
			}
		}
	}
	if enable != nil {
		if err := enable(); err != nil {
			restore()
			return err
		}
	}
	if msg, err := s.testConfig(ctx, web); err != nil {
		restore()
		if web == WebNginx {
			for p, b := range files {
				if b != nil && old[p] == nil {
					_ = os.Remove(s.path("/etc/nginx/sites-enabled/" + filepath.Base(p)))
				}
			}
		}
		return fmt.Errorf("%s rejected the configuration: %s", web, msg)
	}
	if err := s.reloadWeb(ctx, web); err != nil {
		restore()
		_ = s.reloadWeb(context.WithoutCancel(ctx), web)
		return fmt.Errorf("%s did not come back with the new configuration (the previous one is back): %w", web, err)
	}
	return nil
}

func (s *Stack) testConfig(ctx context.Context, web string) (string, error) {
	var out string
	var err error
	switch web {
	case WebNginx:
		out, err = s.quiet(ctx, "nginx", "-t", "-q")
	case WebApache:
		out, err = s.quiet(ctx, "apache2ctl", "configtest")
	case WebOLS:
		// OpenLiteSpeed's -t exits non-zero even for a good config and only
		// warns about most mistakes; judge by what it prints instead.
		out, _ = s.quiet(ctx, olsRoot+"/bin/openlitespeed", "-t")
		if bad := olsConfigErrors(out); bad != "" {
			return bad, errors.New("config test reported errors")
		}
		return "", nil
	}
	if err != nil {
		return configError(out), err
	}
	return "", nil
}

// olsConfigErrors picks the lines of `openlitespeed -t` that mean the
// configuration is broken (not network fetches or ownership notes).
func olsConfigErrors(out string) string {
	var bad []string
	for _, l := range strings.Split(out, "\n") {
		switch {
		case strings.Contains(l, "HttpFetch"):
		case strings.Contains(l, "[ERROR]"), strings.Contains(l, "do not match"), strings.Contains(l, "[PlainConf]") && strings.Contains(l, "[ERROR"):
			bad = append(bad, strings.TrimSpace(l))
		}
	}
	return strings.Join(bad[:min(3, len(bad))], " | ")
}

// configError keeps the lines that say what is wrong.
func configError(out string) string {
	var keep []string
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "emerg") || strings.Contains(l, "ERROR") || strings.Contains(l, "Syntax error") || strings.Contains(l, "AH0") {
			keep = append(keep, strings.TrimSpace(l))
		}
	}
	if len(keep) == 0 {
		return lastLine(out)
	}
	return strings.Join(keep[:min(3, len(keep))], " | ")
}

func (s *Stack) reloadWeb(ctx context.Context, web string) error {
	switch web {
	case WebNginx:
		return s.sh(ctx, io.Discard, "systemctl", "reload-or-restart", "nginx")
	case WebApache:
		return s.sh(ctx, io.Discard, "systemctl", "reload-or-restart", "apache2")
	case WebOLS:
		if err := s.sh(ctx, io.Discard, olsRoot+"/bin/lswsctrl", "restart"); err != nil {
			return err
		}
		// lswsctrl returns before the new server answers; wait for it.
		for i := 0; i < 20; i++ {
			if out, err := s.quiet(ctx, olsRoot+"/bin/lswsctrl", "status"); err == nil && strings.Contains(out, "running") {
				return nil
			}
			time.Sleep(500 * time.Millisecond)
		}
		return errors.New("OpenLiteSpeed is not running after the restart")
	}
	return nil
}

// ---------------------------------------------------------------- Caddy

func caddyVhost(v *Vhost, caddyVersion string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# Fleet Console %s. Changes here are replaced when it changes.\n%s {\n", v.Name, strings.Join(v.Hosts, ", "))
	if v.AuthHash != "" {
		d := "basic_auth"
		if oldCaddy(caddyVersion) {
			d = "basicauth"
		}
		fmt.Fprintf(&b, "\t%s {\n\t\tfleet %s\n\t}\n", d, v.AuthHash)
	}
	switch {
	case v.PHPSock != "":
		fmt.Fprintf(&b, "\troot * %s\n\tencode zstd gzip\n\tphp_fastcgi unix/%s\n\tfile_server\n\t@hidden path /.git/* /.env /composer.* /vendor/*\n\trespond @hidden 404\n", v.Root, v.PHPSock)
	case v.Root != "":
		fmt.Fprintf(&b, "\troot * %s\n\tencode zstd gzip\n\tfile_server\n", v.Root)
	default:
		fmt.Fprintf(&b, "\treverse_proxy 127.0.0.1:%d\n", v.Proxy)
	}
	b.WriteString("}\n")
	return []byte(b.String())
}

func oldCaddy(v string) bool {
	m := regexp.MustCompile(`v?2\.(\d+)`).FindStringSubmatch(v)
	if m == nil {
		return false
	}
	n, _ := strconv.Atoi(m[1])
	return n < 8
}

// ---------------------------------------------------------------- Nginx

const nginxDefault = `# Written by Fleet Console: unknown hosts get nothing; ACME challenges still work.
map $http_upgrade $fleet_connection_upgrade {
    default upgrade;
    ''      close;
}
server {
    listen 80 default_server;
%[2]s    server_name _;
    location ^~ /.well-known/acme-challenge/ { root %[1]s; default_type text/plain; }
    location / { return 444; }
}
server {
    listen 443 ssl default_server;
%[3]s    ssl_reject_handshake on;
}
`

func nginxVhost(v *Vhost, ipv6 bool, htpasswd string) string {
	var b strings.Builder
	// "listen ... http2" works on every Nginx the stack supports (1.18 to
	// 1.26); the newer "http2 on;" needs 1.25.1.
	listen := func(port string, ssl bool) {
		x := ""
		if ssl {
			x = " ssl http2"
		}
		fmt.Fprintf(&b, "    listen %s%s;\n", port, x)
		if ipv6 {
			fmt.Fprintf(&b, "    listen [::]:%s%s;\n", port, x)
		}
	}
	acme := fmt.Sprintf("    location ^~ /.well-known/acme-challenge/ {\n        root %s;\n        default_type text/plain;\n        auth_basic off;\n%s    }\n", acmeRoot, map[bool]string{true: "        try_files $uri @fleet_upstream;\n", false: ""}[v.Proxy != 0])
	fmt.Fprintf(&b, "# Fleet Console %s. Changes here are replaced when it changes.\nserver {\n", v.Name)
	listen("80", false)
	fmt.Fprintf(&b, "    server_name %s;\n", strings.Join(v.Hosts, " "))
	if v.https() {
		b.WriteString(acme)
		b.WriteString("    location / { return 301 https://$host$request_uri; }\n")
		if v.Proxy != 0 {
			b.WriteString(nginxUpstream(v))
		}
		b.WriteString("}\nserver {\n")
		listen("443", true)
		fmt.Fprintf(&b, "    server_name %s;\n", strings.Join(v.Hosts, " "))
		fmt.Fprintf(&b, "    ssl_certificate /etc/letsencrypt/live/%[1]s/fullchain.pem;\n    ssl_certificate_key /etc/letsencrypt/live/%[1]s/privkey.pem;\n", v.Name)
		b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_session_cache shared:fleet_ssl:10m;\n    add_header Strict-Transport-Security \"max-age=15552000\" always;\n")
	}
	fmt.Fprintf(&b, "    access_log /var/log/nginx/fleet-%[1]s.access.log;\n    error_log /var/log/nginx/fleet-%[1]s.error.log;\n", v.Name)
	if v.AuthHash != "" {
		fmt.Fprintf(&b, "    auth_basic \"Restricted\";\n    auth_basic_user_file %s;\n", htpasswd)
	}
	if !v.https() {
		b.WriteString(acme)
	}
	switch {
	case v.Root != "":
		fmt.Fprintf(&b, "    root %s;\n    index index.php index.html;\n    client_max_body_size 128m;\n", v.Root)
		b.WriteString("    location ~ (^|/)\\.(git|env|ht) { return 404; }\n    location ~ ^/(composer\\.(json|lock)|vendor/) { return 404; }\n")
		if v.PHPSock != "" {
			b.WriteString("    location / { try_files $uri $uri/ /index.php?$query_string; }\n")
			fmt.Fprintf(&b, "    location ~ \\.php$ {\n        try_files $fastcgi_script_name =404;\n        fastcgi_split_path_info ^(.+\\.php)(/.+)$;\n        fastcgi_pass unix:%s;\n        fastcgi_index index.php;\n        include fastcgi_params;\n        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n        fastcgi_param PATH_INFO $fastcgi_path_info;\n        fastcgi_read_timeout 300s;\n    }\n", v.PHPSock)
		} else {
			b.WriteString("    location / { try_files $uri $uri/ =404; }\n")
		}
	default:
		b.WriteString("    client_max_body_size 0;\n    location / {\n        proxy_pass " + upstreamURL(v) + ";\n" + nginxProxyHeaders + "    }\n")
		b.WriteString(nginxUpstream(v))
	}
	b.WriteString("}\n")
	return b.String()
}

const nginxProxyHeaders = `        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $fleet_connection_upgrade;
        proxy_read_timeout 3600s;
        proxy_buffering off;
        proxy_request_buffering off;
`

// nginxUpstream is the named location ACME challenges fall through to, so a
// backend that answers its own challenges (Mailcow) still gets them.
func nginxUpstream(v *Vhost) string {
	return "    location @fleet_upstream {\n        proxy_pass " + upstreamURL(v) + ";\n        proxy_set_header Host $host;\n    }\n"
}

func upstreamURL(v *Vhost) string { return fmt.Sprintf("http://127.0.0.1:%d", v.Proxy) }

// ---------------------------------------------------------------- Apache

const apacheDefault = `# Written by Fleet Console: unknown hosts are refused; ACME challenges still work.
<VirtualHost *:80>
    ServerName fleet-default.invalid
    DocumentRoot %[1]s
    <Directory %[1]s>
        Require all denied
    </Directory>
    <Directory %[1]s/.well-known/acme-challenge>
        Require all granted
    </Directory>
</VirtualHost>
`

func apacheVhost(v *Vhost, htpasswd string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Fleet Console %s. Changes here are replaced when it changes.\n", v.Name)
	head := func(port string) {
		fmt.Fprintf(&b, "<VirtualHost *:%s>\n    ServerName %s\n", port, v.Hosts[0])
		if len(v.Hosts) > 1 {
			fmt.Fprintf(&b, "    ServerAlias %s\n", strings.Join(v.Hosts[1:], " "))
		}
		fmt.Fprintf(&b, "    ErrorLog ${APACHE_LOG_DIR}/fleet-%[1]s.error.log\n    CustomLog ${APACHE_LOG_DIR}/fleet-%[1]s.access.log combined\n", v.Name)
	}
	acme := fmt.Sprintf("    Alias /.well-known/acme-challenge/ %[1]s/.well-known/acme-challenge/\n    <Directory %[1]s/.well-known/acme-challenge>\n        Require all granted\n    </Directory>\n", acmeRoot)
	if v.Proxy != 0 {
		// A challenge file certbot wrote wins; any other token goes on to the
		// backend, so one that runs its own ACME client (Mailcow) still works.
		acme += fmt.Sprintf("    RewriteEngine On\n    RewriteCond %[1]s%%{REQUEST_URI} !-f\n    RewriteRule ^/\\.well-known/acme-challenge/ %[2]s%%{REQUEST_URI} [P,L]\n", acmeRoot, upstreamURL(v))
	}
	body := func(secure bool) {
		if v.AuthHash != "" {
			fmt.Fprintf(&b, "    <Location />\n        AuthType Basic\n        AuthName \"Restricted\"\n        AuthUserFile %s\n        Require valid-user\n    </Location>\n", htpasswd)
			b.WriteString("    <Location /.well-known/acme-challenge/>\n        Require all granted\n    </Location>\n")
		}
		switch {
		case v.Root != "":
			fmt.Fprintf(&b, "    DocumentRoot %[1]s\n    <Directory %[1]s>\n        Options -Indexes +FollowSymLinks\n        AllowOverride All\n        Require all granted\n        DirectoryIndex index.php index.html\n    </Directory>\n", v.Root)
			b.WriteString("    RedirectMatch 404 (^|/)\\.(git|env)\n    LimitRequestBody 134217728\n")
			if v.PHPSock != "" {
				fmt.Fprintf(&b, "    <FilesMatch \"\\.php$\">\n        SetHandler \"proxy:unix:%s|fcgi://fleet-%s/\"\n    </FilesMatch>\n", v.PHPSock, v.Name)
			}
		default:
			b.WriteString("    ProxyPreserveHost On\n    ProxyRequests Off\n    ProxyTimeout 3600\n")
			proto := "http"
			if secure {
				proto = "https"
			}
			fmt.Fprintf(&b, "    RequestHeader set X-Forwarded-Proto \"%s\"\n    ProxyPass /.well-known/acme-challenge/ !\n", proto)
			fmt.Fprintf(&b, "    ProxyPass / %s/ upgrade=websocket\n", upstreamURL(v))
			fmt.Fprintf(&b, "    ProxyPassReverse / %s/\n", upstreamURL(v))
		}
	}
	head("80")
	b.WriteString(acme)
	if v.https() {
		if v.Proxy == 0 {
			b.WriteString("    RewriteEngine On\n")
		}
		b.WriteString("    RewriteCond %{REQUEST_URI} !^/\\.well-known/acme-challenge/\n    RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]\n")
		b.WriteString("</VirtualHost>\n<IfModule mod_ssl.c>\n")
		head("443")
		fmt.Fprintf(&b, "    SSLEngine on\n    SSLCertificateFile /etc/letsencrypt/live/%[1]s/fullchain.pem\n    SSLCertificateKeyFile /etc/letsencrypt/live/%[1]s/privkey.pem\n    Protocols h2 http/1.1\n    Header always set Strict-Transport-Security \"max-age=15552000\"\n", v.Name)
		body(true)
		b.WriteString("</VirtualHost>\n</IfModule>\n")
		return b.String()
	}
	body(false)
	b.WriteString("</VirtualHost>\n")
	return b.String()
}

// ---------------------------------------------------------------- OpenLiteSpeed

const (
	olsBegin = "# BEGIN Fleet Console (managed: listeners and vhosts are rewritten on every change)"
	olsEnd   = "# END Fleet Console"
)

// olsMain returns httpd_config.conf with the managed block rebuilt for vhosts.
func (s *Stack) olsMain(vs []Vhost) ([]byte, error) {
	p := s.path(olsRoot + "/conf/httpd_config.conf")
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("OpenLiteSpeed config: %w", err)
	}
	return []byte(olsReplaceBlock(string(b), olsBlock(vs))), nil
}

func olsReplaceBlock(conf, block string) string {
	if i := strings.Index(conf, olsBegin); i >= 0 {
		if j := strings.Index(conf[i:], olsEnd); j >= 0 {
			conf = conf[:i] + conf[i+j+len(olsEnd):]
		} else {
			conf = conf[:i]
		}
	}
	return strings.TrimRight(conf, "\n") + "\n\n" + block
}

func olsBlock(vs []Vhost) string {
	var b strings.Builder
	b.WriteString(olsBegin + "\n")
	for _, v := range vs {
		fmt.Fprintf(&b, "virtualhost fleet-%[1]s {\n  vhRoot %[2]s\n  configFile $SERVER_ROOT/conf/vhosts/fleet-%[1]s/vhconf.conf\n  allowSymbolLink 1\n  enableScript 1\n  restrained 0\n  setUIDMode 0\n}\n", v.Name, olsVhRoot(&v))
	}
	b.WriteString("listener fleet-http {\n  address *:80\n  secure 0\n")
	for _, v := range vs {
		fmt.Fprintf(&b, "  map fleet-%s %s\n", v.Name, strings.Join(v.Hosts, ", "))
	}
	b.WriteString("}\nlistener fleet-https {\n  address *:443\n  secure 1\n  keyFile $SERVER_ROOT/conf/fleet-default.key\n  certFile $SERVER_ROOT/conf/fleet-default.crt\n  sslProtocol 24\n  enableSpdy 15\n")
	for _, v := range vs {
		if v.TLS == "active" {
			fmt.Fprintf(&b, "  map fleet-%s %s\n", v.Name, strings.Join(v.Hosts, ", "))
		}
	}
	b.WriteString("}\n" + olsEnd + "\n")
	return b.String()
}

func olsVhRoot(v *Vhost) string {
	if v.Root != "" {
		return filepath.Dir(v.Root)
	}
	return vhostRoot + "/" + v.Name
}

func olsVhost(v *Vhost, htpasswd string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Fleet Console %s. Changes here are replaced when it changes.\n", v.Name)
	root := v.Root
	if root == "" {
		root = vhostRoot + "/" + v.Name
	}
	fmt.Fprintf(&b, "docRoot %s\nvhDomain %s\n", root, v.Hosts[0])
	if len(v.Hosts) > 1 {
		fmt.Fprintf(&b, "vhAliases %s\n", strings.Join(v.Hosts[1:], ", "))
	}
	fmt.Fprintf(&b, "enableGzip 1\n\nerrorlog $SERVER_ROOT/logs/fleet-%[1]s.error.log {\n  useServer 0\n  logLevel ERROR\n  rollingSize 10M\n}\n\naccesslog $SERVER_ROOT/logs/fleet-%[1]s.access.log {\n  useServer 0\n  rollingSize 10M\n  keepDays 30\n}\n\n", v.Name)
	// ACME challenges are answered from the shared webroot. (Unlike the
	// other servers, a proxied backend's own tokens do not fall through
	// here: OpenLiteSpeed rewrites cannot test for the file reliably.)
	fmt.Fprintf(&b, "context /.well-known/acme-challenge/ {\n  location %s/.well-known/acme-challenge/\n  allowBrowse 1\n  addDefaultCharset off\n}\n\n", acmeRoot)
	if v.AuthHash != "" {
		fmt.Fprintf(&b, "realm fleet {\n  userDB {\n    location %s\n  }\n}\n\n", htpasswd)
	}
	auth := ""
	if v.AuthHash != "" {
		auth = "  realm fleet\n  authName Restricted\n  required user fleet\n"
	}
	switch {
	case v.Root != "":
		b.WriteString("index {\n  useServer 0\n  indexFiles index.php, index.html\n}\n\n")
		if v.PHPSock != "" {
			fmt.Fprintf(&b, "extprocessor fleet-%[1]s-php {\n  type fcgi\n  address uds:/%[2]s\n  maxConns 10\n  initTimeout 60\n  retryTimeout 0\n  persistConn 1\n  respBuffer 0\n  autoStart 0\n}\n\nscripthandler {\n  add fcgi:fleet-%[1]s-php php\n}\n\n", v.Name, v.PHPSock)
		}
		fmt.Fprintf(&b, "context / {\n  location %s/\n  allowBrowse 1\n%s}\n\n", v.Root, auth)
		b.WriteString("context exp:(^|/)\\.(git|env) {\n  allowBrowse 0\n}\n\n")
	default:
		fmt.Fprintf(&b, "extprocessor fleet-%[1]s-up {\n  type proxy\n  address 127.0.0.1:%[2]d\n  maxConns 200\n  initTimeout 60\n  retryTimeout 0\n  respBuffer 0\n}\n\n", v.Name, v.Proxy)
		fmt.Fprintf(&b, "context / {\n  type proxy\n  handler fleet-%s-up\n  addDefaultCharset off\n%s}\n\n", v.Name, auth)
		fmt.Fprintf(&b, "websocket / {\n  address 127.0.0.1:%d\n}\n\n", v.Proxy)
	}
	if v.https() {
		fmt.Fprintf(&b, "vhssl {\n  keyFile /etc/letsencrypt/live/%[1]s/privkey.pem\n  certFile /etc/letsencrypt/live/%[1]s/fullchain.pem\n  certChain 1\n}\n\n", v.Name)
	}
	fmt.Fprintf(&b, "rewrite {\n  enable 1\n  autoLoadHtaccess %d\n", map[bool]int{true: 1, false: 0}[v.Root != ""])
	if v.https() {
		b.WriteString("  rules <<<END_rules\nRewriteCond %{HTTPS} !=on\nRewriteCond %{REQUEST_URI} !^/\\.well-known/\nRewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]\nEND_rules\n")
	}
	b.WriteString("}\n")
	return b.String()
}
