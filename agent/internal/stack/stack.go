// Package stack installs and runs the Fleet web stack on Debian and Ubuntu:
// a front web server (Caddy, Nginx, Apache or OpenLiteSpeed), PHP-FPM
// (several versions side by side), Node.js runtimes, MariaDB or PostgreSQL,
// restic for backups and chrooted SFTP users. Each site gets its own Linux
// user, folder (/var/www/<user>), PHP-FPM pool or Node service, and vhost, so
// sites cannot read each other's files. It replaces what Plesk or cPanel
// would do for the common case, with nothing to license.
package stack

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/caddy"
)

type Cmd struct {
	Name  string
	Args  []string
	Stdin []byte
	Env   []string
	Dir   string
	// StdinFile streams a file to the command (database dumps too big to
	// hold in memory). Ignored when Stdin is set.
	StdinFile string
}

type Runner interface {
	Run(ctx context.Context, c Cmd, out io.Writer) error
}

type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, c Cmd, out io.Writer) error {
	x := exec.CommandContext(ctx, c.Name, c.Args...)
	x.Stdout, x.Stderr = out, out
	if c.Stdin != nil {
		x.Stdin = bytes.NewReader(c.Stdin)
	} else if c.StdinFile != "" {
		f, err := os.Open(c.StdinFile)
		if err != nil {
			return err
		}
		defer f.Close()
		x.Stdin = f
	}
	x.Env = append(append(os.Environ(), "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a", "LC_ALL=C"), c.Env...)
	x.Dir = c.Dir
	x.WaitDelay = 10 * time.Second
	return x.Run()
}

type Stack struct {
	Root     string // "/" (tests use a temp dir for files)
	Run      Runner
	Caddy    *caddy.Monitor
	HTTP     *http.Client
	SitesDir string // /var/www
	StateDir string // /etc/fleet-stack
	// ACME server and CA bundle for certbot (empty: Let's Encrypt). Tests
	// point these at Pebble.
	ACMEServer string
	ACMECA     string
	NodeDir    string // /opt/fleet-stack/node
	mu         sync.Mutex
	webMu      sync.Mutex
}

var (
	versionRe = regexp.MustCompile(`^(7\.4|8\.[0-5])$`)
	userRe    = regexp.MustCompile(`^[a-z][a-z0-9]{2,30}$`)
	dbNameRe  = regexp.MustCompile(`^[a-z][a-z0-9_]{2,31}$`)
	secretRe  = regexp.MustCompile(`^[A-Za-z0-9]{12,128}$`)
	domainRe  = regexp.MustCompile(`^(?i)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	snapRe    = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

	ErrUnsupported = errors.New("unsupported_os")
	ErrNoSite      = errors.New("site_not_found")
)

// Extensions installed with every PHP version when the repository has them.
var Extensions = []string{"fpm", "cli", "common", "mysql", "pgsql", "sqlite3", "curl", "gd", "intl", "mbstring", "xml", "zip", "bcmath", "opcache", "redis", "imagick", "soap"}

func (s *Stack) run() Runner {
	if s.Run == nil {
		return ExecRunner{}
	}
	return s.Run
}

func (s *Stack) path(p string) string {
	if s.Root == "" || s.Root == "/" {
		return p
	}
	return filepath.Join(s.Root, p)
}

func (s *Stack) sitesDir() string {
	if s.SitesDir == "" {
		return s.path("/var/www")
	}
	return s.SitesDir
}

func (s *Stack) stateDir() string {
	if s.StateDir == "" {
		return s.path("/etc/fleet-stack")
	}
	return s.StateDir
}

func (s *Stack) sh(ctx context.Context, out io.Writer, name string, args ...string) error {
	return s.run().Run(ctx, Cmd{Name: name, Args: args}, out)
}

func (s *Stack) quiet(ctx context.Context, name string, args ...string) (string, error) {
	var b bytes.Buffer
	err := s.run().Run(ctx, Cmd{Name: name, Args: args}, &b)
	return b.String(), err
}

func step(out io.Writer, f string, a ...any) { fmt.Fprintf(out, "→ "+f+"\n", a...) }

// ---------------------------------------------------------------- status

type OS struct {
	ID       string `json:"id"`
	Version  string `json:"version"`
	Codename string `json:"codename"`
	Pretty   string `json:"pretty"`
}

type Status struct {
	OS        OS       `json:"os"`
	Supported bool     `json:"supported"`
	Installed bool     `json:"installed"` // the stack was installed by Fleet
	PHP       []string `json:"php"`
	MariaDB   bool     `json:"mariadb"`
	Postgres  bool     `json:"postgresql"`
	Caddy     string   `json:"caddy"` // version, "" when absent
	HostCaddy bool     `json:"host_caddy"`
	Web       string   `json:"web"` // front server chosen at install
	Nginx     string   `json:"nginx"`
	Apache    string   `json:"apache"`
	OLS       string   `json:"openlitespeed"`
	Certbot   bool     `json:"certbot"`
	Email     string   `json:"email"`
	Node      []string `json:"node"` // installed Node.js majors
	Vhosts    []Vhost  `json:"vhosts"`
	Restic    bool     `json:"restic"`
	SFTP      bool     `json:"sftp"`
	Docker    bool     `json:"docker"`
	Sites     []Site   `json:"sites"`
}

func (s *Stack) osRelease() OS {
	var o OS
	f, err := os.Open(s.path("/etc/os-release"))
	if err != nil {
		return o
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"`)
		switch k {
		case "ID":
			o.ID = v
		case "VERSION_ID":
			o.Version = v
		case "VERSION_CODENAME":
			o.Codename = v
		case "PRETTY_NAME":
			o.Pretty = v
		}
	}
	return o
}

func supported(o OS) bool {
	switch o.ID {
	case "debian":
		return o.Version == "12" || o.Version == "13"
	case "ubuntu":
		return o.Version == "22.04" || o.Version == "24.04" || o.Version == "26.04"
	}
	return false
}

func (s *Stack) installedPHP() []string {
	m, _ := filepath.Glob(s.path("/usr/sbin/php-fpm*"))
	var out []string
	for _, p := range m {
		v := strings.TrimPrefix(filepath.Base(p), "php-fpm")
		if versionRe.MatchString(v) {
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func (s *Stack) Status(ctx context.Context) Status {
	st := Status{OS: s.osRelease(), Sites: []Site{}}
	st.Supported = supported(st.OS)
	st.Installed = exists(filepath.Join(s.stateDir(), "installed"))
	st.PHP = s.installedPHP()
	if st.PHP == nil {
		st.PHP = []string{}
	}
	st.MariaDB = exists(s.path("/usr/sbin/mariadbd")) || exists(s.path("/usr/sbin/mysqld"))
	st.Postgres = exists(s.path("/usr/lib/postgresql"))
	if out, err := s.quiet(ctx, "caddy", "version"); err == nil {
		st.Caddy = strings.Fields(out + " ?")[0]
	}
	st.HostCaddy = s.Caddy != nil && s.Caddy.HostCaddy() != nil
	ss := s.state()
	st.Web, st.Email = ss.Web, ss.Email
	if out, err := s.quiet(ctx, "nginx", "-v"); err == nil {
		st.Nginx = strings.TrimSpace(strings.TrimPrefix(lastLine(out), "nginx version: "))
	}
	if out, err := s.quiet(ctx, "apache2", "-v"); err == nil {
		if f := strings.Fields(strings.SplitN(out, "\n", 2)[0]); len(f) >= 3 {
			st.Apache = f[2]
		}
	}
	if b, err := os.ReadFile(s.path(olsRoot + "/VERSION")); err == nil {
		st.OLS = strings.TrimSpace(string(b))
	}
	st.Certbot = exists(s.path("/usr/bin/certbot"))
	st.Node = s.nodeMajors()
	st.Vhosts = s.vhosts()
	if st.Vhosts == nil {
		st.Vhosts = []Vhost{}
	}
	st.Restic = exists(s.path("/usr/bin/restic"))
	st.SFTP = exists(s.path("/etc/ssh/sshd_config.d/fleet-sftp.conf"))
	st.Docker = exists(s.path("/usr/bin/docker"))
	st.Sites = s.sites()
	return st
}

// ---------------------------------------------------------------- install

type InstallArgs struct {
	Web   string   // caddy (default) | nginx | apache | openlitespeed
	PHP   []string // "8.3", "8.4"
	Node  []string // "22", "24"
	DB    string   // mariadb | postgresql | none
	SFTP  bool
	Email string // Let's Encrypt account (Nginx, Apache, OpenLiteSpeed)
}

// Install sets up (or adds to) the stack. Every step is safe to repeat.
func (s *Stack) Install(ctx context.Context, a InstallArgs, out io.Writer) error {
	o := s.osRelease()
	if !supported(o) {
		return fmt.Errorf("%w: the web stack runs on Debian 12/13 and Ubuntu 22.04/24.04 (this is %s)", ErrUnsupported, orUnknown(o.Pretty))
	}
	if a.Web == "" {
		a.Web = WebCaddy
	}
	if !contains(webs, a.Web) {
		return fmt.Errorf("web server must be one of %s", strings.Join(webs, ", "))
	}
	if len(a.PHP) == 0 && len(a.Node) == 0 {
		return errors.New("choose at least one PHP or Node.js version")
	}
	for _, v := range a.Node {
		if !nodeRe.MatchString(v) {
			return fmt.Errorf("Node.js %q is not offered", v)
		}
	}
	if a.Email != "" && !emailRe.MatchString(a.Email) {
		return errors.New("bad email address")
	}
	for _, v := range a.PHP {
		if !versionRe.MatchString(v) {
			return fmt.Errorf("PHP %q is not offered", v)
		}
	}
	if a.DB != "mariadb" && a.DB != "postgresql" && a.DB != "none" {
		return errors.New("database must be mariadb, postgresql or none")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.canUseWeb(ctx, a.Web); err != nil {
		return err
	}

	step(out, "Updating package lists")
	if err := s.apt(ctx, out, "update"); err != nil {
		return err
	}
	step(out, "Installing base tools")
	if err := s.apt(ctx, out, "install", "-y", "--no-install-recommends", "ca-certificates", "curl", "gnupg", "restic", "unzip", "acl", "git", "xz-utils", "openssl", "rsync", "cron"); err != nil {
		return err
	}
	ss := s.state()
	if ss.Web != "" && ss.Web != a.Web {
		if err := s.retireWeb(ctx, ss.Web, out); err != nil {
			return err
		}
	}
	if err := s.installWeb(ctx, o, a.Web, out); err != nil {
		return err
	}
	ss.Web = a.Web
	if a.Email != "" {
		ss.Email = a.Email
	}
	if err := s.saveState(ss); err != nil {
		return err
	}
	if err := s.installPHP(ctx, o, a.PHP, out); err != nil {
		return err
	}
	for _, v := range a.Node {
		if err := s.installNode(ctx, v, out); err != nil {
			return err
		}
	}
	switch a.DB {
	case "mariadb":
		step(out, "Installing MariaDB")
		if err := s.apt(ctx, out, "install", "-y", "--no-install-recommends", "mariadb-server", "mariadb-client"); err != nil {
			return err
		}
		_ = s.sh(ctx, out, "systemctl", "enable", "--now", "mariadb")
	case "postgresql":
		step(out, "Installing PostgreSQL")
		if err := s.apt(ctx, out, "install", "-y", "--no-install-recommends", "postgresql"); err != nil {
			return err
		}
		_ = s.sh(ctx, out, "systemctl", "enable", "--now", "postgresql")
	}
	if a.SFTP {
		if err := s.setupSFTP(ctx, out); err != nil {
			fmt.Fprintln(out, "SFTP not set up:", err)
		}
	}
	if err := os.MkdirAll(filepath.Join(s.stateDir(), "sites"), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(s.sitesDir(), 0o755); err != nil {
		return err
	}
	_ = os.WriteFile(filepath.Join(s.stateDir(), "installed"), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600)
	parts := []string{webName(a.Web)}
	if p := s.installedPHP(); len(p) > 0 {
		parts = append(parts, "PHP "+strings.Join(p, ", "))
	}
	if n := s.nodeMajors(); len(n) > 0 {
		parts = append(parts, "Node.js "+strings.Join(n, ", "))
	}
	if db := map[string]string{"mariadb": "MariaDB", "postgresql": "PostgreSQL"}[a.DB]; db != "" {
		parts = append(parts, db)
	}
	step(out, "Web stack ready: %s", strings.Join(parts, ", "))
	return nil
}

func orUnknown(s string) string {
	if s == "" {
		return "an unknown system"
	}
	return s
}

func (s *Stack) apt(ctx context.Context, out io.Writer, args ...string) error {
	if args[0] == "install" {
		// Finish a package setup an earlier run left half done; apt refuses to install until it is.
		_ = s.run().Run(ctx, Cmd{Name: "dpkg", Args: []string{"--configure", "-a", "--force-confdef", "--force-confold"}}, out)
	}
	if err := s.run().Run(ctx, Cmd{Name: "apt-get", Args: append([]string{"-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}, args...)}, out); err != nil {
		return fmt.Errorf("apt-get %s: %w", args[0], err)
	}
	return nil
}

func (s *Stack) hasCandidate(ctx context.Context, pkg string) bool {
	out, err := s.quiet(ctx, "apt-cache", "policy", pkg)
	return err == nil && strings.Contains(out, "Candidate:") && !strings.Contains(out, "Candidate: (none)")
}

// addRepo downloads a signing key and adds an apt source that only trusts it.
func (s *Stack) addRepo(ctx context.Context, name, keyURL string, armored bool, line string, out io.Writer) error {
	keyring := s.path("/usr/share/keyrings/" + name + ".gpg")
	list := s.path("/etc/apt/sources.list.d/" + name + ".list")
	if exists(list) && exists(keyring) {
		return nil
	}
	c := s.HTTP
	if c == nil {
		c = &http.Client{Timeout: 30 * time.Second}
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, keyURL, nil)
	res, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("download %s key: %w", name, err)
	}
	defer res.Body.Close()
	key, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil || res.StatusCode != 200 {
		return fmt.Errorf("download %s key: HTTP %d", name, res.StatusCode)
	}
	if armored {
		var b bytes.Buffer
		if err := s.run().Run(ctx, Cmd{Name: "gpg", Args: []string{"--dearmor", "--batch", "--yes", "-o", keyring}, Stdin: key}, &b); err != nil {
			return fmt.Errorf("import %s key: %s", name, strings.TrimSpace(b.String()))
		}
	} else if err := os.WriteFile(keyring, key, 0o644); err != nil {
		return err
	}
	_ = os.Chmod(keyring, 0o644)
	if err := os.WriteFile(list, []byte(strings.ReplaceAll(line, "{keyring}", keyring)+"\n"), 0o644); err != nil {
		return err
	}
	step(out, "Added the %s package repository", name)
	return s.apt(ctx, out, "update")
}

func (s *Stack) installCaddy(ctx context.Context, o OS, out io.Writer) error {
	if _, err := s.quiet(ctx, "caddy", "version"); err != nil {
		step(out, "Installing Caddy")
		err := s.addRepo(ctx, "caddy-stable", "https://dl.cloudsmith.io/public/caddy/stable/gpg.key", true,
			"deb [signed-by={keyring}] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main", out)
		if err != nil {
			fmt.Fprintln(out, "Caddy's own repository is not reachable; using the distribution's package:", err)
		}
		if err := s.apt(ctx, out, "install", "-y", "--no-install-recommends", "caddy"); err != nil {
			return err
		}
	} else {
		step(out, "Caddy is already installed")
	}
	_ = s.sh(ctx, out, "systemctl", "enable", "--now", "caddy")
	if s.Caddy != nil {
		for i := 0; i < 10 && s.Caddy.HostCaddy() == nil; i++ {
			s.Caddy.Rescan(ctx)
			if s.Caddy.HostCaddy() == nil {
				time.Sleep(2 * time.Second)
			}
		}
		if s.Caddy.HostCaddy() == nil {
			return errors.New("Caddy is installed but not running as a service on this server")
		}
	}
	return nil
}

func (s *Stack) installPHP(ctx context.Context, o OS, versions []string, out io.Writer) error {
	for _, v := range versions {
		if !s.hasCandidate(ctx, "php"+v+"-fpm") {
			var err error
			if o.ID == "ubuntu" {
				err = s.addRepo(ctx, "ondrej-php", "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x14AA40EC0831756756D7F66C4F4EA0AAE5267A6C", true,
					"deb [signed-by={keyring}] https://ppa.launchpadcontent.net/ondrej/php/ubuntu "+o.Codename+" main", out)
			} else {
				err = s.addRepo(ctx, "sury-php", "https://packages.sury.org/php/apt.gpg", false,
					"deb [signed-by={keyring}] https://packages.sury.org/php/ "+o.Codename+" main", out)
			}
			if err != nil {
				return fmt.Errorf("PHP %s needs the PHP repository: %w", v, err)
			}
			if !s.hasCandidate(ctx, "php"+v+"-fpm") {
				return fmt.Errorf("PHP %s is not available for %s", v, o.Pretty)
			}
		}
		pkgs := []string{}
		for _, e := range Extensions {
			if p := "php" + v + "-" + e; s.hasCandidate(ctx, p) {
				pkgs = append(pkgs, p)
			}
		}
		step(out, "Installing PHP %s (%d packages)", v, len(pkgs))
		if err := s.apt(ctx, out, append([]string{"install", "-y", "--no-install-recommends"}, pkgs...)...); err != nil {
			return err
		}
		_ = s.sh(ctx, out, "systemctl", "enable", "--now", "php"+v+"-fpm")
	}
	return nil
}

const sftpConf = `# Written by Fleet Console: site users get SFTP into their own folder only.
Match Group fleet-sftp
    ChrootDirectory /var/www/%u
    ForceCommand internal-sftp -u 0022
    PasswordAuthentication yes
    AllowTcpForwarding no
    X11Forwarding no
    PermitTunnel no
`

func (s *Stack) setupSFTP(ctx context.Context, out io.Writer) error {
	if !exists(s.path("/usr/sbin/sshd")) {
		return errors.New("no SSH server on this machine")
	}
	step(out, "Setting up SFTP for site users")
	if err := s.sh(ctx, out, "groupadd", "-f", "fleet-sftp"); err != nil {
		return err
	}
	conf := s.path("/etc/ssh/sshd_config.d/fleet-sftp.conf")
	_ = os.MkdirAll(filepath.Dir(conf), 0o755)
	old, hadOld := os.ReadFile(conf)
	if err := os.WriteFile(conf, []byte(sftpConf), 0o644); err != nil {
		return err
	}
	// Ubuntu 24.04 starts sshd per connection (ssh.socket); /run/sshd only
	// exists while it runs, and `sshd -t` refuses to check without it.
	_ = os.MkdirAll(s.path("/run/sshd"), 0o755)
	if msg, err := s.quiet(ctx, "sshd", "-t"); err != nil {
		if hadOld == nil {
			_ = os.WriteFile(conf, old, 0o644)
		} else {
			_ = os.Remove(conf)
		}
		return fmt.Errorf("sshd rejected the SFTP settings: %s", strings.TrimSpace(msg))
	}
	// Ubuntu calls the unit ssh (socket-activated on 24.04), others sshd.
	if err := s.sh(ctx, io.Discard, "systemctl", "try-reload-or-restart", "ssh"); err != nil {
		_ = s.sh(ctx, io.Discard, "systemctl", "try-reload-or-restart", "sshd")
	}
	return nil
}

// ---------------------------------------------------------------- sites

type Site struct {
	User     string   `json:"user"`
	Domain   string   `json:"domain"`
	Aliases  []string `json:"aliases"`
	PHP      string   `json:"php"`
	DBEngine string   `json:"db_engine,omitempty"`
	DBName   string   `json:"db_name,omitempty"`
	DBUser   string   `json:"db_user,omitempty"`
	// More databases and users on the same engine (imported sites); backed
	// up, restored and dropped with the site.
	DBs     []string `json:"dbs,omitempty"`
	DBUsers []string `json:"db_users,omitempty"`
	SFTP    bool     `json:"sftp"`
	Created int64    `json:"created"`
	Root    string   `json:"root"`
	Kind    string   `json:"kind,omitempty"` // php (default) | node
	Node    *NodeApp `json:"node,omitempty"`
	// From the vhost record, filled in when read.
	TLS      string `json:"tls,omitempty"`
	TLSError string `json:"tls_error,omitempty"`
	Expires  int64  `json:"cert_expires,omitempty"`
}

func (st *Site) vhostName() string {
	if st.Kind == "node" {
		return "node-" + st.User
	}
	return "site-" + st.User
}

func (s *Stack) withTLS(st *Site) {
	if v, err := s.vhost(st.vhostName()); err == nil {
		st.TLS, st.TLSError, st.Expires = v.TLS, v.TLSError, v.Expires
	} else if s.Web() == WebCaddy {
		st.TLS = "auto"
	}
}

type SiteArgs struct {
	User, Domain, PHP        string
	Aliases                  []string
	DBEngine, DBName, DBUser string
	DBPassword, SFTPPassword string
	Kind                     string // php (default) | node
	Node                     NodeArgs
}

func (s *Stack) sites() []Site {
	var out []Site
	m, _ := filepath.Glob(filepath.Join(s.stateDir(), "sites", "*.json"))
	for _, p := range m {
		var st Site
		if b, err := os.ReadFile(p); err == nil && json.Unmarshal(b, &st) == nil {
			s.withTLS(&st)
			out = append(out, st)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}

func (s *Stack) site(user string) (*Site, error) {
	if !userRe.MatchString(user) {
		return nil, ErrNoSite
	}
	var st Site
	b, err := os.ReadFile(filepath.Join(s.stateDir(), "sites", user+".json"))
	if err != nil {
		return nil, ErrNoSite
	}
	err = json.Unmarshal(b, &st)
	s.withTLS(&st)
	return &st, err
}

func (s *Stack) saveSite(st *Site) error {
	c := *st
	c.TLS, c.TLSError, c.Expires = "", "", 0
	b, _ := json.MarshalIndent(&c, "", "  ")
	_ = os.MkdirAll(filepath.Join(s.stateDir(), "sites"), 0o700)
	return os.WriteFile(filepath.Join(s.stateDir(), "sites", st.User+".json"), b, 0o600)
}

func (s *Stack) webGroup() string {
	if _, err := s.quiet(context.Background(), "getent", "passwd", "caddy"); err == nil {
		return "caddy"
	}
	return "www-data"
}

func pool(user, root, owner, group string) string {
	return fmt.Sprintf(`; Written by Fleet Console for %[1]s.
[%[1]s]
user = %[1]s
group = %[1]s
listen = /run/php/fleet-%[1]s.sock
listen.owner = %[3]s
listen.group = %[4]s
listen.mode = 0660
pm = ondemand
pm.max_children = 10
pm.process_idle_timeout = 30s
pm.max_requests = 500
chdir = /
php_admin_value[open_basedir] = %[2]s/:/tmp/:/usr/share/php/
php_admin_value[upload_tmp_dir] = %[2]s/tmp
php_admin_value[session.save_path] = %[2]s/tmp
php_admin_value[error_log] = %[2]s/logs/php-error.log
php_admin_flag[log_errors] = on
php_value[upload_max_filesize] = 128M
php_value[post_max_size] = 128M
php_value[memory_limit] = 256M
`, user, root, owner, group)
}

// siteVhost is the front server's view of a PHP site.
func siteVhost(st *Site) *Vhost {
	if st.Kind == "node" {
		return &Vhost{Name: "node-" + st.User, Hosts: append([]string{st.Domain}, st.Aliases...), Proxy: st.Node.Port}
	}
	return &Vhost{Name: "site-" + st.User, Hosts: append([]string{st.Domain}, st.Aliases...),
		Root: st.Root + "/public", PHPSock: "/run/php/fleet-" + st.User + ".sock"}
}

func siteFragment(st *Site) []byte { return caddyVhost(siteVhost(st), "") }

func (s *Stack) poolPath(v, user string) string {
	return s.path(fmt.Sprintf("/etc/php/%s/fpm/pool.d/fleet-%s.conf", v, user))
}

func (s *Stack) reloadFPM(ctx context.Context, v string, out io.Writer) error {
	if msg, err := s.quiet(ctx, "php-fpm"+v, "-t"); err != nil {
		return fmt.Errorf("PHP-FPM %s config test failed: %s", v, lastLine(msg))
	}
	return s.sh(ctx, out, "systemctl", "reload-or-restart", "php"+v+"-fpm")
}

func lastLine(s string) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	return l[len(l)-1]
}

// CreateSite adds a site: user, folders, PHP pool, database, SFTP and the
// Caddy fragment. A failure removes what was created.
func (s *Stack) CreateSite(ctx context.Context, a SiteArgs, out io.Writer) (st *Site, err error) {
	if !userRe.MatchString(a.User) {
		return nil, fmt.Errorf("bad site user %q", a.User)
	}
	if !domainRe.MatchString(a.Domain) {
		return nil, fmt.Errorf("bad domain %q", a.Domain)
	}
	for _, al := range a.Aliases {
		if !domainRe.MatchString(al) {
			return nil, fmt.Errorf("bad alias %q", al)
		}
	}
	switch a.Kind {
	case "", "php":
		a.Kind = "php"
		if !versionRe.MatchString(a.PHP) || !contains(s.installedPHP(), a.PHP) {
			return nil, fmt.Errorf("PHP %s is not installed here; add it with Install web stack", a.PHP)
		}
	case "node":
		a.PHP = ""
		if err := s.checkNodeArgs(&a); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("site kind must be php or node")
	}
	if a.DBEngine != "" {
		if a.DBEngine != "mariadb" && a.DBEngine != "postgresql" {
			return nil, errors.New("database must be mariadb or postgresql")
		}
		if !dbNameRe.MatchString(a.DBName) || !dbNameRe.MatchString(a.DBUser) || !secretRe.MatchString(a.DBPassword) {
			return nil, errors.New("bad database name, user or password")
		}
	}
	if a.SFTPPassword != "" && !secretRe.MatchString(a.SFTPPassword) {
		return nil, errors.New("bad SFTP password")
	}
	if err := s.webReady(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.site(a.User); err == nil {
		return nil, fmt.Errorf("site user %s already exists", a.User)
	}
	if _, err := s.quiet(ctx, "id", a.User); err == nil {
		return nil, fmt.Errorf("a Linux user named %s already exists", a.User)
	}
	if err := s.domainsFree(a.Domain, a.Aliases); err != nil {
		return nil, err
	}

	root := filepath.Join(s.sitesDir(), a.User)
	st = &Site{User: a.User, Domain: strings.ToLower(a.Domain), Aliases: a.Aliases, PHP: a.PHP, Root: root, Created: time.Now().Unix(), SFTP: a.SFTPPassword != ""}
	if a.Kind == "node" {
		st.Kind = "node"
	}
	if st.Aliases == nil {
		st.Aliases = []string{}
	}
	var undo []func()
	defer func() {
		if err != nil {
			step(out, "Site not created; undoing")
			for i := len(undo) - 1; i >= 0; i-- {
				undo[i]()
			}
		}
	}()
	bg := context.WithoutCancel(ctx)

	step(out, "Creating user %s and %s", a.User, root)
	if err = s.sh(ctx, out, "useradd", "--system", "--home-dir", root, "--no-create-home", "--shell", "/usr/sbin/nologin", "--user-group", a.User); err != nil {
		return nil, err
	}
	undo = append(undo, func() { _ = s.sh(bg, io.Discard, "userdel", a.User) })
	if err = os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	undo = append(undo, func() { _ = os.RemoveAll(root) })
	// The chroot (site root) must belong to root; everything inside to the site.
	_ = os.Chown(root, 0, 0)
	for _, d := range []struct {
		name string
		mode os.FileMode
	}{{"public", 0o755}, {"logs", 0o750}, {"tmp", 0o700}} {
		p := filepath.Join(root, d.name)
		if err = os.MkdirAll(p, d.mode); err != nil {
			return nil, err
		}
		if err = s.sh(ctx, io.Discard, "chown", a.User+":"+a.User, p); err != nil {
			return nil, err
		}
	}
	_ = os.MkdirAll(filepath.Join(root, ".fleet"), 0o700)
	webU, webG := s.webUser()
	if a.Kind == "php" {
		index := filepath.Join(root, "public", "index.php")
		_ = os.WriteFile(index, []byte("<?php // Placeholder from Fleet Console. Replace with your site.\n?><!doctype html><title>"+st.Domain+"</title><body style=\"font-family:system-ui;margin:4rem\"><h1>"+st.Domain+"</h1><p>This site is ready. Upload your files to <code>public/</code>.</p><p>PHP <?= PHP_VERSION ?></p></body>\n"), 0o644)
		_ = s.sh(ctx, io.Discard, "chown", a.User+":"+a.User, index)
	}
	// The front server reads static files directly.
	_ = s.sh(ctx, io.Discard, "setfacl", "-m", "u:"+webU+":rx", filepath.Join(root, "public"))
	_ = s.sh(ctx, io.Discard, "setfacl", "-d", "-m", "u:"+webU+":rx", filepath.Join(root, "public"))

	if a.Kind == "php" {
		step(out, "PHP %s pool", a.PHP)
		pp := s.poolPath(a.PHP, a.User)
		if err = os.WriteFile(pp, []byte(pool(a.User, root, webU, webG)), 0o644); err != nil {
			return nil, err
		}
		undo = append(undo, func() { _ = os.Remove(pp); _ = s.reloadFPM(bg, a.PHP, io.Discard) })
		if err = s.reloadFPM(ctx, a.PHP, out); err != nil {
			return nil, err
		}
	}

	if a.DBEngine != "" {
		step(out, "Database %s (%s)", a.DBName, a.DBEngine)
		if err = s.createDB(ctx, a, out); err != nil {
			return nil, err
		}
		st.DBEngine, st.DBName, st.DBUser = a.DBEngine, a.DBName, a.DBUser
		db := *st // st is the named result: nil by the time undo runs
		undo = append(undo, func() { _ = s.dropDB(bg, &db, io.Discard) })
	}
	if a.SFTPPassword != "" {
		step(out, "SFTP login for %s", a.User)
		if !exists(s.path("/etc/ssh/sshd_config.d/fleet-sftp.conf")) {
			if err = s.setupSFTP(ctx, out); err != nil {
				return nil, err
			}
		}
		if err = s.sh(ctx, out, "usermod", "-aG", "fleet-sftp", a.User); err != nil {
			return nil, err
		}
		if err = s.run().Run(ctx, Cmd{Name: "chpasswd", Stdin: []byte(a.User + ":" + a.SFTPPassword + "\n")}, out); err != nil {
			return nil, err
		}
	}

	if a.Kind == "node" {
		node := *st
		undo = append(undo, func() { s.dropNodeService(bg, &node, io.Discard) })
		if err = s.setupNode(ctx, st, a, out); err != nil {
			return nil, err
		}
	}
	step(out, "Serving %s through %s", strings.Join(append([]string{st.Domain}, st.Aliases...), ", "), webName(s.Web()))
	v := siteVhost(st)
	undo = append(undo, func() { _ = s.RemoveVhost(bg, v.Name, io.Discard) })
	if err = s.PutVhost(ctx, v, out); err != nil {
		return nil, err
	}
	if err = s.saveSite(st); err != nil {
		return nil, err
	}
	s.withTLS(st)
	step(out, "Site %s is ready", st.Domain)
	return st, nil
}

// hostCaddy finds the Caddy service the sites go into, rescanning once if
// the last scan missed it (a reload in progress, a restart).
func (s *Stack) hostCaddy(ctx context.Context) *caddy.Server {
	if s.Caddy == nil {
		return nil
	}
	if hc := s.Caddy.HostCaddy(); hc != nil {
		return hc
	}
	s.Caddy.Rescan(ctx)
	return s.Caddy.HostCaddy()
}

func (s *Stack) createDB(ctx context.Context, a SiteArgs, out io.Writer) error {
	if a.DBEngine == "mariadb" {
		sql := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%[1]s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n"+
			"CREATE USER IF NOT EXISTS '%[2]s'@'localhost' IDENTIFIED BY '%[3]s';\n"+
			"GRANT ALL PRIVILEGES ON `%[1]s`.* TO '%[2]s'@'localhost';\nFLUSH PRIVILEGES;\n", a.DBName, a.DBUser, a.DBPassword)
		return s.run().Run(ctx, Cmd{Name: "mariadb", Stdin: []byte(sql)}, out)
	}
	sql := fmt.Sprintf("CREATE USER %[2]s WITH PASSWORD '%[3]s';\nCREATE DATABASE %[1]s OWNER %[2]s;\n", a.DBName, a.DBUser, a.DBPassword)
	return s.run().Run(ctx, Cmd{Name: "runuser", Args: []string{"-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-q"}, Stdin: []byte(sql)}, out)
}

func (s *Stack) dropDB(ctx context.Context, st *Site, out io.Writer) error {
	if st.DBEngine == "mariadb" && (len(st.DBs) > 0 || len(st.DBUsers) > 0) {
		var b strings.Builder
		for _, d := range st.DBs {
			fmt.Fprintf(&b, "DROP DATABASE IF EXISTS `%s`;\n", d)
		}
		for _, u := range st.DBUsers {
			fmt.Fprintf(&b, "DROP USER IF EXISTS '%s'@'localhost';\n", u)
		}
		if err := s.run().Run(ctx, Cmd{Name: "mariadb", Stdin: []byte(b.String())}, out); err != nil {
			return err
		}
		if st.DBName == "" {
			return nil
		}
	}
	switch st.DBEngine {
	case "mariadb":
		sql := fmt.Sprintf("DROP DATABASE IF EXISTS `%s`;\nDROP USER IF EXISTS '%s'@'localhost';\n", st.DBName, st.DBUser)
		return s.run().Run(ctx, Cmd{Name: "mariadb", Stdin: []byte(sql)}, out)
	case "postgresql":
		sql := fmt.Sprintf("DROP DATABASE IF EXISTS %s;\nDROP USER IF EXISTS %s;\n", st.DBName, st.DBUser)
		return s.run().Run(ctx, Cmd{Name: "runuser", Args: []string{"-u", "postgres", "--", "psql", "-q"}, Stdin: []byte(sql)}, out)
	}
	return nil
}

// SetPHP moves a site to another installed PHP version.
func (s *Stack) SetPHP(ctx context.Context, user, version string, out io.Writer) (*Site, error) {
	st, err := s.site(user)
	if err != nil {
		return nil, err
	}
	if st.Kind == "node" {
		return nil, errors.New("this is a Node.js site; it has no PHP version")
	}
	if !versionRe.MatchString(version) || !contains(s.installedPHP(), version) {
		return nil, fmt.Errorf("PHP %s is not installed here", version)
	}
	if st.PHP == version {
		return st, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	from, to := s.poolPath(st.PHP, user), s.poolPath(version, user)
	b, err := os.ReadFile(from)
	if err != nil {
		u, g := s.webUser()
		b = []byte(pool(user, st.Root, u, g))
	}
	if err := os.WriteFile(to, b, 0o644); err != nil {
		return nil, err
	}
	_ = os.Remove(from)
	if err := s.reloadFPM(ctx, st.PHP, out); err != nil {
		fmt.Fprintln(out, err)
	}
	if err := s.reloadFPM(ctx, version, out); err != nil {
		_ = os.WriteFile(from, b, 0o644)
		_ = os.Remove(to)
		_ = s.reloadFPM(ctx, st.PHP, io.Discard)
		return nil, err
	}
	step(out, "%s now runs PHP %s", st.Domain, version)
	st.PHP = version
	return st, s.saveSite(st)
}

// DeleteSite removes a site. keepFiles moves the folder to
// /var/www/.removed/<user>-<time>; dropDB also deletes its database.
func (s *Stack) DeleteSite(ctx context.Context, user string, keepFiles, dropDB bool, out io.Writer) (string, error) {
	st, err := s.site(user)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	step(out, "Removing %s from %s", st.Domain, webName(s.Web()))
	if err := s.RemoveVhost(ctx, st.vhostName(), out); err != nil {
		return "", err
	}
	if st.Kind == "node" {
		s.dropNodeService(ctx, st, out)
	} else {
		_ = os.Remove(s.poolPath(st.PHP, user))
		_ = s.reloadFPM(ctx, st.PHP, out)
	}
	if dropDB && st.DBEngine != "" {
		step(out, "Deleting database %s", strings.Join(append([]string{st.DBName}, st.DBs...), ", "))
		if err := s.dropDB(ctx, st, out); err != nil {
			fmt.Fprintln(out, "database:", err)
		}
	}
	kept := ""
	if keepFiles {
		kept = filepath.Join(s.sitesDir(), ".removed", fmt.Sprintf("%s-%s", user, time.Now().UTC().Format("20060102T150405Z")))
		_ = os.MkdirAll(filepath.Dir(kept), 0o700)
		step(out, "Keeping the files in %s", kept)
		if err := os.Rename(st.Root, kept); err != nil {
			return "", err
		}
	} else {
		step(out, "Deleting %s", st.Root)
		if err := os.RemoveAll(st.Root); err != nil {
			return "", err
		}
	}
	_ = s.sh(ctx, io.Discard, "pkill", "-u", user)
	if err := s.sh(ctx, out, "userdel", user); err != nil {
		fmt.Fprintln(out, "userdel:", err)
	}
	_ = os.Remove(filepath.Join(s.stateDir(), "sites", user+".json"))
	return kept, nil
}

// ---------------------------------------------------------------- backups

func (s *Stack) resticEnv() ([]string, string, bool, error) {
	pass := filepath.Join(s.stateDir(), "restic.pass")
	created := false
	if !exists(pass) {
		raw := make([]byte, 32)
		_, _ = rand.Read(raw)
		if err := os.MkdirAll(s.stateDir(), 0o700); err != nil {
			return nil, "", false, err
		}
		if err := os.WriteFile(pass, []byte(base64.RawURLEncoding.EncodeToString(raw)+"\n"), 0o600); err != nil {
			return nil, "", false, err
		}
		created = true
	}
	repo := s.path("/var/backups/fleet-sites")
	return []string{"RESTIC_REPOSITORY=" + repo, "RESTIC_PASSWORD_FILE=" + pass}, repo, created, nil
}

func (s *Stack) RepoPassword() string {
	b, _ := os.ReadFile(filepath.Join(s.stateDir(), "restic.pass"))
	return strings.TrimSpace(string(b))
}

type Snapshot struct {
	ID    string `json:"id"`
	Short string `json:"short_id"`
	Time  string `json:"time"`
	Bytes int64  `json:"bytes,omitempty"`
}

// BackupSite dumps the site's database into its folder and snapshots both.
func (s *Stack) BackupSite(ctx context.Context, user string, out io.Writer) (*Snapshot, bool, error) {
	st, err := s.site(user)
	if err != nil {
		return nil, false, err
	}
	env, repo, created, err := s.resticEnv()
	if err != nil {
		return nil, false, err
	}
	if !exists(filepath.Join(repo, "config")) {
		_ = os.MkdirAll(repo, 0o700)
		step(out, "Creating the backup repository")
		if err := s.run().Run(ctx, Cmd{Name: "restic", Args: []string{"init"}, Env: env}, out); err != nil {
			return nil, created, err
		}
	}
	dump := filepath.Join(st.Root, ".fleet", "db.sql")
	_ = os.MkdirAll(filepath.Dir(dump), 0o700)
	if st.DBEngine != "" {
		step(out, "Dumping database %s", st.DBName)
		f, err := os.OpenFile(dump, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, created, err
		}
		var c Cmd
		if st.DBEngine == "mariadb" {
			c = Cmd{Name: "mariadb-dump", Args: []string{"--single-transaction", "--routines", "--triggers", st.DBName}}
		} else {
			c = Cmd{Name: "runuser", Args: []string{"-u", "postgres", "--", "pg_dump", "--clean", "--if-exists", st.DBName}}
		}
		err = s.run().Run(ctx, c, f)
		f.Close()
		if err != nil {
			return nil, created, fmt.Errorf("database dump failed: %w", err)
		}
	}
	for _, d := range st.DBs {
		step(out, "Dumping database %s", d)
		f, err := os.OpenFile(filepath.Join(st.Root, ".fleet", "db-"+d+".sql"), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, created, err
		}
		err = s.run().Run(ctx, Cmd{Name: "mariadb-dump", Args: []string{"--single-transaction", "--routines", "--triggers", d}}, f)
		f.Close()
		if err != nil {
			return nil, created, fmt.Errorf("database dump of %s failed: %w", d, err)
		}
	}
	step(out, "Taking the snapshot")
	var js bytes.Buffer
	if err := s.run().Run(ctx, Cmd{Name: "restic", Args: []string{"backup", st.Root, filepath.Join(s.stateDir(), "sites", user+".json"), "--tag", "site-" + user, "--host", "fleet", "--json",
		"--exclude", filepath.Join(st.Root, "app", "node_modules"), "--exclude", filepath.Join(st.Root, "app", ".next", "cache"), "--exclude", filepath.Join(st.Root, "tmp", ".npm"), "--exclude", filepath.Join(st.Root, "tmp", ".cache")}, Env: env}, &js); err != nil {
		fmt.Fprintln(out, lastLine(js.String()))
		return nil, created, fmt.Errorf("backup: %w", err)
	}
	snap := &Snapshot{Time: time.Now().UTC().Format(time.RFC3339)}
	for _, l := range strings.Split(js.String(), "\n") {
		var v struct {
			MessageType string `json:"message_type"`
			SnapshotID  string `json:"snapshot_id"`
			Total       int64  `json:"total_bytes_processed"`
		}
		if json.Unmarshal([]byte(l), &v) == nil && v.MessageType == "summary" {
			snap.ID, snap.Bytes = v.SnapshotID, v.Total
		}
	}
	if snap.ID == "" {
		return nil, created, errors.New("backup finished without a snapshot id")
	}
	snap.Short = snap.ID[:min(8, len(snap.ID))]
	step(out, "Snapshot %s saved", snap.Short)
	return snap, created, nil
}

func (s *Stack) Snapshots(ctx context.Context, user string) ([]Snapshot, error) {
	if _, err := s.site(user); err != nil {
		return nil, err
	}
	env, repo, _, err := s.resticEnv()
	if err != nil {
		return nil, err
	}
	if !exists(filepath.Join(repo, "config")) {
		return []Snapshot{}, nil
	}
	var b bytes.Buffer
	if err := s.run().Run(ctx, Cmd{Name: "restic", Args: []string{"snapshots", "--tag", "site-" + user, "--json"}, Env: env}, &b); err != nil {
		return nil, fmt.Errorf("list snapshots: %s", lastLine(b.String()))
	}
	var snaps []Snapshot
	t := b.Bytes()
	if i := bytes.IndexByte(t, '['); i >= 0 {
		t = t[i:]
	}
	if err := json.Unmarshal(bytes.TrimSpace(t), &snaps); err != nil {
		return nil, err
	}
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].Time > snaps[j].Time })
	return snaps, nil
}

// RestoreSite puts a snapshot's files back and reloads its database dump.
// The folder it replaces is kept in /var/www/.pre-restore/<user>.
func (s *Stack) RestoreSite(ctx context.Context, user, snapshot string, out io.Writer) error {
	st, err := s.site(user)
	if err != nil {
		return err
	}
	if !snapRe.MatchString(snapshot) {
		return errors.New("bad snapshot id")
	}
	env, _, _, err := s.resticEnv()
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tmp := filepath.Join(s.sitesDir(), ".restore-"+user)
	_ = os.RemoveAll(tmp)
	defer os.RemoveAll(tmp)
	step(out, "Reading snapshot %s", snapshot[:min(8, len(snapshot))])
	if err := s.run().Run(ctx, Cmd{Name: "restic", Args: []string{"restore", snapshot, "--target", tmp, "--include", st.Root}, Env: env}, out); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	src := filepath.Join(tmp, st.Root)
	if !exists(filepath.Join(src, "public")) {
		return errors.New("the snapshot does not hold this site")
	}
	prev := filepath.Join(s.sitesDir(), ".pre-restore", user)
	_ = os.RemoveAll(prev)
	_ = os.MkdirAll(filepath.Dir(prev), 0o700)
	if err := os.Rename(st.Root, prev); err != nil {
		return err
	}
	if err := os.Rename(src, st.Root); err != nil {
		_ = os.Rename(prev, st.Root)
		return err
	}
	dump := filepath.Join(st.Root, ".fleet", "db.sql")
	if st.DBEngine != "" && exists(dump) {
		step(out, "Loading the database dump into %s", st.DBName)
		sql, err := os.ReadFile(dump)
		if err != nil {
			return err
		}
		c := Cmd{Name: "mariadb", Args: []string{st.DBName}, Stdin: sql}
		if st.DBEngine == "postgresql" {
			c = Cmd{Name: "runuser", Args: []string{"-u", "postgres", "--", "psql", "-q", "-d", st.DBName}, Stdin: sql}
		}
		if err := s.run().Run(ctx, c, out); err != nil {
			return fmt.Errorf("database restore: %w", err)
		}
	}
	for _, d := range st.DBs {
		p := filepath.Join(st.Root, ".fleet", "db-"+d+".sql")
		if !exists(p) {
			continue
		}
		step(out, "Loading the database dump into %s", d)
		sql, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := s.run().Run(ctx, Cmd{Name: "mariadb", Args: []string{d}, Stdin: sql}, out); err != nil {
			return fmt.Errorf("database restore of %s: %w", d, err)
		}
	}
	if st.Kind == "node" && st.Node != nil {
		// node_modules is not in the snapshot: install, build and restart.
		if err := s.buildNode(ctx, st, out); err != nil {
			return fmt.Errorf("files restored, but the rebuild failed: %w", err)
		}
		_ = s.sh(ctx, out, "systemctl", "restart", nodeUnit(st.User))
	}
	step(out, "%s restored; the replaced files are in %s", st.Domain, prev)
	return nil
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- for imports

// Sites lists the sites on this server.
func (s *Stack) Sites() []Site { return s.sites() }

// InstalledPHP lists the PHP versions installed here.
func (s *Stack) InstalledPHP() []string { return s.installedPHP() }

// HasMariaDB reports whether MariaDB (or MySQL) runs here.
func (s *Stack) HasMariaDB() bool {
	return exists(s.path("/usr/sbin/mariadbd")) || exists(s.path("/usr/sbin/mysqld"))
}

// WebUser is the account the front server reads files as.
func (s *Stack) WebUser() string { u, _ := s.webUser(); return u }

// DomainsFree says whether a domain and its aliases are free on this server.
func (s *Stack) DomainsFree(domain string, aliases []string) error {
	return s.domainsFree(domain, aliases)
}

// SetDatabases records the databases an imported site uses (MariaDB): the
// first becomes the site's main database, the rest are kept with it.
func (s *Stack) SetDatabases(user string, dbs, users []string) (*Site, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.site(user)
	if err != nil {
		return nil, err
	}
	if len(dbs) == 0 {
		return st, nil
	}
	st.DBEngine, st.DBName = "mariadb", dbs[0]
	st.DBs = append([]string(nil), dbs[1:]...)
	if len(users) > 0 {
		st.DBUser = users[0]
		st.DBUsers = append([]string(nil), users[1:]...)
	}
	return st, s.saveSite(st)
}
