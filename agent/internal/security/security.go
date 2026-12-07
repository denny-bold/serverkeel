// Package security reads how well a server is locked down (a hardening
// score built from CIS benchmark checks) and what it exposes: secret files
// in web folders (.env, .git, private keys, database dumps, backups),
// world-writable files, and services listening on every address that
// shouldn't be (databases, the Docker API, php-fpm).
//
// It only reads. Fixes are playbooks the panel sends (playbook.run); the
// check IDs here are the contract with the panel, which owns the titles,
// the explanations and the fixes.
package security

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Check is one hardening check.
type Check struct {
	ID     string   `json:"id"`
	Status string   `json:"status"` // pass | fail | na
	Detail string   `json:"detail,omitempty"`
	Items  []string `json:"items,omitempty"` // what failed: users, services, settings
}

// Finding is a file in a web folder that shouldn't be there.
type Finding struct {
	Path string `json:"path"`
	Kind string `json:"kind"` // env | git | key | dump | backup
	Root string `json:"root"`
	Site bool   `json:"site"` // under a site's own document root (sent by the panel)
	Size int64  `json:"size"`
}

// Listener is a TCP port open on every address (or a public one).
type Listener struct {
	Port    int    `json:"port"`
	Addr    string `json:"addr"`
	Process string `json:"process,omitempty"`
	Service string `json:"service,omitempty"` // what usually listens there
	Risky   bool   `json:"risky"`             // shouldn't face the internet
}

// Report is what security.scan returns.
type Report struct {
	Checks        []Check    `json:"checks"`
	Files         []Finding  `json:"files"`
	WorldWritable []string   `json:"worldWritable"`
	WWCount       int        `json:"worldWritableCount"`
	Listening     []Listener `json:"listening"`
	Roots         []string   `json:"roots"`
	Container     bool       `json:"container"`
	Family        string     `json:"family"`
	Truncated     bool       `json:"truncated,omitempty"`
}

// Exec runs a program and returns its output and exit code.
type Exec func(ctx context.Context, name string, args ...string) (string, int)

// Scanner reads a server. Root is "" in production (tests point it at a folder).
type Scanner struct {
	Root string
	Exec Exec
	// MaxEntries bounds each folder walk.
	MaxEntries int
}

func (s *Scanner) p(path string) string { return filepath.Join(s.Root, path) }

func (s *Scanner) run(ctx context.Context, name string, args ...string) (string, int) {
	if s.Exec != nil {
		return s.Exec(ctx, name, args...)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	var b bytes.Buffer
	c.Stdout, c.Stderr = &b, &b
	err := c.Run()
	code := 0
	if err != nil {
		code = -1
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
	}
	return strings.TrimSpace(b.String()), code
}

func (s *Scanner) read(path string) string {
	b, _ := os.ReadFile(s.p(path))
	return strings.TrimSpace(string(b))
}

// Scan runs everything. siteRoots are document roots the panel knows from the server's web servers.
func (s *Scanner) Scan(ctx context.Context, siteRoots []string) Report {
	r := Report{Container: s.container(ctx), Family: s.family()}
	r.Checks = s.checks(ctx, r.Container)
	r.Roots, r.Files, r.Truncated = s.webFiles(siteRoots)
	r.WorldWritable, r.WWCount = s.worldWritable(append([]string{"/etc", "/usr/local", "/opt"}, r.Roots...))
	r.Listening = s.listening()
	return r
}

func (s *Scanner) container(ctx context.Context) bool {
	if v := s.read("/run/systemd/container"); v != "" {
		return true
	}
	if _, err := os.Stat(s.p("/.dockerenv")); err == nil {
		return true
	}
	if s.Root == "" {
		if out, code := s.run(ctx, "systemd-detect-virt", "--container"); code == 0 && out != "none" && out != "" {
			return true
		}
	}
	return false
}

func (s *Scanner) family() string {
	ids := ""
	for _, l := range strings.Split(s.read("/etc/os-release"), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && (k == "ID" || k == "ID_LIKE") {
			ids += " " + strings.ToLower(strings.Trim(v, `"'`))
		}
	}
	for _, f := range strings.Fields(ids) {
		switch f {
		case "debian", "ubuntu":
			return "debian"
		case "rhel", "fedora", "centos", "rocky", "almalinux":
			return "rhel"
		}
	}
	return "other"
}

// --- hardening checks ---

func pass(id string) Check           { return Check{ID: id, Status: "pass"} }
func na(id, why string) Check        { return Check{ID: id, Status: "na", Detail: why} }
func failed(id, detail string) Check { return Check{ID: id, Status: "fail", Detail: detail} }
func when(ok bool, id, detail string) Check {
	if ok {
		return pass(id)
	}
	return failed(id, detail)
}

func (s *Scanner) checks(ctx context.Context, container bool) []Check {
	var out []Check
	out = append(out, s.sshChecks(ctx)...)
	out = append(out, s.accountChecks()...)
	out = append(out, s.permChecks()...)
	out = append(out, s.sysctlChecks(container)...)
	out = append(out, s.serviceChecks(ctx, container)...)
	return out
}

func (s *Scanner) sshChecks(ctx context.Context) []Check {
	ids := []string{"ssh.root_login", "ssh.password_auth", "ssh.empty_passwords", "ssh.max_auth_tries", "ssh.x11", "ssh.idle_timeout"}
	out, code := s.run(ctx, "sshd", "-T")
	if code != 0 || !strings.Contains(out, "permitrootlogin") {
		why := "no SSH server"
		if code != 127 && code != -1 {
			why = "sshd -T failed: " + firstLine(out)
		}
		var cs []Check
		for _, id := range ids {
			cs = append(cs, na(id, why))
		}
		return cs
	}
	c := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), " "); ok {
			if _, seen := c[k]; !seen {
				c[k] = strings.TrimSpace(v)
			}
		}
	}
	tries, _ := strconv.Atoi(c["maxauthtries"])
	alive, _ := strconv.Atoi(c["clientaliveinterval"])
	return []Check{
		when(c["permitrootlogin"] != "yes", "ssh.root_login", "PermitRootLogin "+c["permitrootlogin"]),
		when(c["passwordauthentication"] == "no", "ssh.password_auth", "PasswordAuthentication "+c["passwordauthentication"]),
		when(c["permitemptypasswords"] != "yes", "ssh.empty_passwords", "PermitEmptyPasswords "+c["permitemptypasswords"]),
		when(tries > 0 && tries <= 4, "ssh.max_auth_tries", "MaxAuthTries "+c["maxauthtries"]),
		when(c["x11forwarding"] != "yes", "ssh.x11", "X11Forwarding "+c["x11forwarding"]),
		when(alive > 0 && alive <= 900, "ssh.idle_timeout", "ClientAliveInterval "+c["clientaliveinterval"]),
	}
}

func (s *Scanner) accountChecks() []Check {
	var uid0, empty []string
	for _, l := range strings.Split(s.read("/etc/passwd"), "\n") {
		f := strings.Split(l, ":")
		if len(f) >= 3 && f[2] == "0" && f[0] != "root" {
			uid0 = append(uid0, f[0])
		}
	}
	shadow := s.read("/etc/shadow")
	for _, l := range strings.Split(shadow, "\n") {
		f := strings.Split(l, ":")
		if len(f) >= 2 && f[0] != "" && f[1] == "" {
			empty = append(empty, f[0])
		}
	}
	cs := []Check{when(len(uid0) == 0, "acct.uid0", "other accounts with UID 0: "+strings.Join(uid0, ", "))}
	cs[0].Items = uid0
	e := na("acct.empty_password", "can't read /etc/shadow")
	if shadow != "" {
		e = when(len(empty) == 0, "acct.empty_password", "no password at all: "+strings.Join(empty, ", "))
		e.Items = empty
	}
	return append(cs, e)
}

func (s *Scanner) permChecks() []Check {
	type pc struct {
		id, path string
		deny     os.FileMode // bits that must not be set
		show     string
	}
	var cs []Check
	for _, c := range []pc{
		{"perm.shadow", "/etc/shadow", 0o027, "group-writable or readable by others"},
		{"perm.passwd", "/etc/passwd", 0o022, "writable by group or others"},
		{"perm.sshd_config", "/etc/ssh/sshd_config", 0o077, "readable by group or others"},
		{"perm.crontab", "/etc/crontab", 0o077, "readable by group or others"},
	} {
		st, err := os.Stat(s.p(c.path))
		if err != nil {
			cs = append(cs, na(c.id, c.path+" doesn't exist"))
			continue
		}
		m := st.Mode().Perm()
		bad := m&c.deny != 0
		if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Uid != 0 && s.Root == "" {
			bad = true
		}
		cs = append(cs, when(!bad, c.id, c.path+" is "+strconv.FormatUint(uint64(m), 8)+": "+c.show))
	}
	return cs
}

func (s *Scanner) sysctl(key string) string {
	return s.read("/proc/sys/" + strings.ReplaceAll(key, ".", "/"))
}

func (s *Scanner) sysctlChecks(container bool) []Check {
	forward := s.sysctl("net.ipv4.ip_forward") == "1"
	want := func(id string, kv ...string) Check {
		var bad []string
		for i := 0; i+1 < len(kv); i += 2 {
			if v := s.sysctl(kv[i]); v != "" && v != kv[i+1] {
				bad = append(bad, kv[i]+" = "+v)
			}
		}
		c := when(len(bad) == 0, id, strings.Join(bad, ", "))
		c.Items = bad
		return c
	}
	cs := []Check{
		want("net.redirects", "net.ipv4.conf.all.accept_redirects", "0", "net.ipv4.conf.default.accept_redirects", "0", "net.ipv6.conf.all.accept_redirects", "0"),
		want("net.source_route", "net.ipv4.conf.all.accept_source_route", "0", "net.ipv4.conf.default.accept_source_route", "0"),
		want("net.syncookies", "net.ipv4.tcp_syncookies", "1"),
		want("net.martians", "net.ipv4.conf.all.log_martians", "1"),
	}
	if forward { // routers, hypervisors and Docker hosts forward on purpose
		cs = append(cs, na("net.send_redirects", "this server forwards packets (a router, hypervisor or container host)"),
			na("net.rp_filter", "this server forwards packets (a router, hypervisor or container host)"))
	} else {
		cs = append(cs, want("net.send_redirects", "net.ipv4.conf.all.send_redirects", "0", "net.ipv4.conf.default.send_redirects", "0"),
			want("net.rp_filter", "net.ipv4.conf.all.rp_filter", "1"))
	}
	if container {
		cs = append(cs, na("kernel.aslr", "set by the host"), na("kernel.suid_dumpable", "set by the host"))
	} else {
		cs = append(cs, want("kernel.aslr", "kernel.randomize_va_space", "2"), want("kernel.suid_dumpable", "fs.suid_dumpable", "0"))
	}
	return cs
}

func (s *Scanner) active(ctx context.Context, unit string) bool {
	_, code := s.run(ctx, "systemctl", "is-active", "--quiet", unit)
	return code == 0
}

func (s *Scanner) serviceChecks(ctx context.Context, container bool) []Check {
	var cs []Check
	// Firewall: ufw, firewalld, the Proxmox firewall, or an input chain that drops by default.
	fw := ""
	if out, code := s.run(ctx, "ufw", "status"); code == 0 && strings.Contains(out, "Status: active") {
		fw = "ufw"
	} else if s.active(ctx, "firewalld") {
		fw = "firewalld"
	} else if out, code := s.run(ctx, "pve-firewall", "status"); code == 0 && strings.Contains(out, "running") && strings.Contains(out, "enabled") {
		fw = "pve-firewall"
	} else if out, code := s.run(ctx, "nft", "list", "ruleset"); code == 0 && regexp.MustCompile(`hook input[^}]*policy drop`).MatchString(out) {
		fw = "nftables"
	} else if out, code := s.run(ctx, "iptables", "-S", "INPUT"); code == 0 && strings.Contains(out, "-P INPUT DROP") {
		fw = "iptables"
	}
	cs = append(cs, when(fw != "", "svc.firewall", "no firewall is filtering incoming connections"))

	// Automatic security updates.
	switch s.family() {
	case "debian":
		_, code := s.run(ctx, "dpkg-query", "-W", "-f=${Status}", "unattended-upgrades")
		conf := s.read("/etc/apt/apt.conf.d/20auto-upgrades")
		on := code == 0 && regexp.MustCompile(`Unattended-Upgrade\s+"1"`).MatchString(conf)
		cs = append(cs, when(on, "svc.auto_updates", "unattended-upgrades isn't installed or isn't turned on"))
	case "rhel":
		_, code := s.run(ctx, "systemctl", "is-enabled", "--quiet", "dnf-automatic.timer")
		_, code2 := s.run(ctx, "systemctl", "is-enabled", "--quiet", "dnf-automatic-install.timer")
		cs = append(cs, when(code == 0 || code2 == 0, "svc.auto_updates", "dnf-automatic isn't on"))
	default:
		cs = append(cs, na("svc.auto_updates", "not a Debian or Red Hat family system"))
	}

	if container {
		cs = append(cs, na("svc.time_sync", "the host keeps time"), na("svc.auditd", "runs on the host"))
	} else {
		synced := false
		for _, u := range []string{"systemd-timesyncd", "chronyd", "chrony", "ntpd", "ntp", "ntpsec"} {
			if s.active(ctx, u) {
				synced = true
				break
			}
		}
		cs = append(cs, when(synced, "svc.time_sync", "no time sync service is running"))
		cs = append(cs, when(s.active(ctx, "auditd"), "svc.auditd", "auditd isn't running"))
	}

	var legacy []string
	for _, u := range []string{"telnet.socket", "inetd", "xinetd", "rsh.socket", "rlogin.socket", "rexec.socket", "tftp.socket", "tftpd-hpa", "avahi-daemon", "cups", "rpcbind", "nfs-server", "smbd", "vsftpd", "snmpd"} {
		if s.active(ctx, u) {
			legacy = append(legacy, u)
		}
	}
	c := when(len(legacy) == 0, "svc.legacy", "running: "+strings.Join(legacy, ", "))
	c.Items = legacy
	return append(cs, c)
}

// --- web folders ---

var defaultRoots = []string{"/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html", "/var/www/vhosts"}

func (s *Scanner) roots(siteRoots []string) ([]string, map[string]bool) {
	site := map[string]bool{}
	var all []string
	add := func(p string, isSite bool) {
		p = filepath.Clean(p)
		if p == "/" || !filepath.IsAbs(p) {
			return
		}
		if st, err := os.Stat(s.p(p)); err != nil || !st.IsDir() {
			return
		}
		if isSite {
			site[p] = true
		}
		for _, x := range all {
			if x == p {
				return
			}
		}
		all = append(all, p)
	}
	for _, r := range siteRoots {
		add(r, true)
	}
	for _, r := range defaultRoots {
		add(r, false)
	}
	homes, _ := filepath.Glob(s.p("/home/*/public_html"))
	for _, h := range homes {
		add(strings.TrimPrefix(h, s.Root), false)
	}
	// Drop roots inside other roots: the outer walk covers them.
	sort.Strings(all)
	var out []string
	for _, r := range all {
		inside := false
		for _, o := range out {
			if strings.HasPrefix(r, o+"/") {
				inside = true
			}
		}
		if !inside {
			out = append(out, r)
		}
	}
	return out, site
}

var (
	envRe    = regexp.MustCompile(`^\.env(\.[A-Za-z0-9_-]+)?$`)
	envOK    = map[string]bool{".env.example": true, ".env.sample": true, ".env.dist": true, ".env.template": true, ".env.defaults": true}
	dumpRe   = regexp.MustCompile(`(?i)\.(sql|sql\.gz|sql\.zip|sql\.bz2|sql\.xz|dump)$`)
	backupRe = regexp.MustCompile(`(?i)(\.(bak|old|orig|save|swp|swo)|~)$|backup.*\.(zip|tar|tar\.gz|tgz|gz|7z|rar)$`)
	keyRe    = regexp.MustCompile(`(?i)^(id_(rsa|dsa|ecdsa|ed25519))$|\.(pem|key|p12|pfx)$`)
	skipDirs = map[string]bool{"node_modules": true, "vendor": true, ".cache": true, "cache": true, ".npm": true, ".composer": true, "proc": true}
)

func (s *Scanner) webFiles(siteRoots []string) ([]string, []Finding, bool) {
	roots, site := s.roots(siteRoots)
	var found []Finding
	truncated := false
	max := s.MaxEntries
	if max <= 0 {
		max = 200000
	}
	for _, root := range roots {
		seen := 0
		_ = filepath.WalkDir(s.p(root), func(full string, d fs.DirEntry, err error) error {
			if err != nil {
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			seen++
			if seen > max || len(found) >= 300 {
				truncated = true
				return fs.SkipAll
			}
			rel := strings.TrimPrefix(full, s.Root)
			name := d.Name()
			if d.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			if d.IsDir() {
				if name == ".git" {
					found = append(found, Finding{Path: rel, Kind: "git", Root: root, Site: underSite(rel, site)})
					return fs.SkipDir
				}
				if skipDirs[name] && full != s.p(root) {
					return fs.SkipDir
				}
				return nil
			}
			kind := ""
			switch {
			case envRe.MatchString(name) && !envOK[name]:
				kind = "env"
			case dumpRe.MatchString(name):
				kind = "dump"
			case keyRe.MatchString(name) && privateKey(full):
				kind = "key"
			case backupRe.MatchString(name):
				kind = "backup"
			}
			if kind != "" {
				var size int64
				if fi, err := d.Info(); err == nil {
					size = fi.Size()
				}
				found = append(found, Finding{Path: rel, Kind: kind, Root: root, Site: underSite(rel, site), Size: size})
			}
			return nil
		})
	}
	return roots, found, truncated
}

func underSite(p string, site map[string]bool) bool {
	for r := range site {
		if p == r || strings.HasPrefix(p, r+"/") {
			return true
		}
	}
	return false
}

func privateKey(path string) bool {
	low := strings.ToLower(path)
	if strings.HasSuffix(low, ".p12") || strings.HasSuffix(low, ".pfx") {
		return true
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 4096)
	n, _ := io.ReadFull(f, b)
	return strings.Contains(string(b[:n]), "PRIVATE KEY")
}

// worldWritable lists files anyone may change, and folders anyone may write to without the sticky bit.
func (s *Scanner) worldWritable(dirs []string) ([]string, int) {
	var list []string
	count := 0
	max := s.MaxEntries
	if max <= 0 {
		max = 200000
	}
	done := map[string]bool{}
	for _, dir := range dirs {
		if done[dir] {
			continue
		}
		done[dir] = true
		seen := 0
		_ = filepath.WalkDir(s.p(dir), func(full string, d fs.DirEntry, err error) error {
			if err != nil {
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			seen++
			if seen > max {
				return fs.SkipAll
			}
			if d.Type()&fs.ModeSymlink != 0 || (d.IsDir() && skipDirs[d.Name()]) {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return nil
			}
			m := fi.Mode()
			if m.Perm()&0o002 == 0 || (m.IsDir() && m&os.ModeSticky != 0) || (!m.IsDir() && !m.IsRegular()) {
				return nil
			}
			count++
			if len(list) < 100 {
				list = append(list, strings.TrimPrefix(full, s.Root))
			}
			return nil
		})
	}
	return list, count
}

// --- listening ports ---

// Ports that shouldn't face the internet, and what usually listens there.
var risky = map[int]string{
	3306: "MySQL/MariaDB", 5432: "PostgreSQL", 6379: "Redis/Valkey", 27017: "MongoDB", 9200: "Elasticsearch/OpenSearch", 9300: "Elasticsearch cluster",
	11211: "Memcached", 5984: "CouchDB", 8086: "InfluxDB", 9042: "Cassandra", 2379: "etcd", 5672: "RabbitMQ", 15672: "RabbitMQ admin",
	2375: "Docker API (no TLS)", 9000: "php-fpm (FastCGI) or ClickHouse", 8123: "ClickHouse HTTP", 1433: "SQL Server", 1521: "Oracle", 6443: "Kubernetes API",
	10250: "Kubelet", 7001: "Redis Cluster", 26379: "Redis Sentinel", 4369: "Erlang port mapper", 8500: "Consul",
}

var known = map[int]string{22: "SSH", 80: "HTTP", 443: "HTTPS", 25: "SMTP", 465: "SMTPS", 587: "SMTP submission", 993: "IMAPS", 995: "POP3S", 143: "IMAP", 110: "POP3",
	53: "DNS", 8006: "Proxmox web", 8443: "HTTPS (alt)", 8080: "HTTP (alt)", 3000: "app", 51820: "WireGuard", 4085: "Virtualizor", 8083: "panel", 21: "FTP"}

func (s *Scanner) listening() []Listener {
	procs := s.socketOwners()
	seen := map[string]bool{}
	var out []Listener
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(s.p(file))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Scan() // header
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) < 10 || fl[3] != "0A" { // LISTEN
				continue
			}
			ip, port, ok := parseAddr(fl[1])
			if !ok || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
				continue
			}
			addr := ip.String()
			if ip.IsUnspecified() {
				addr = "*"
			}
			key := addr + ":" + strconv.Itoa(port)
			if seen[key] || (addr == "*" && seen["*:"+strconv.Itoa(port)]) {
				continue
			}
			seen[key] = true
			l := Listener{Port: port, Addr: addr, Process: procs[fl[9]]}
			if svc, ok := risky[port]; ok {
				l.Service, l.Risky = svc, true
			} else {
				l.Service = known[port]
			}
			out = append(out, l)
		}
		f.Close()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

func parseAddr(s string) (net.IP, int, bool) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return nil, 0, false
	}
	b, err := hex.DecodeString(h)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return nil, 0, false
	}
	// /proc stores each 32-bit word in host (little-endian) order.
	for i := 0; i+4 <= len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return nil, 0, false
	}
	ip := net.IP(b)
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip, int(port), true
}

// socketOwners maps socket inodes to process names, from /proc/*/fd.
func (s *Scanner) socketOwners() map[string]string {
	owners := map[string]string{}
	pids, _ := filepath.Glob(s.p("/proc/[0-9]*"))
	for _, pd := range pids {
		fds, err := os.ReadDir(pd + "/fd")
		if err != nil {
			continue
		}
		name := ""
		for _, fd := range fds {
			link, err := os.Readlink(pd + "/fd/" + fd.Name())
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			if name == "" {
				b, _ := os.ReadFile(pd + "/comm")
				name = strings.TrimSpace(string(b))
			}
			owners[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = name
		}
	}
	return owners
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	if len(l) > 200 {
		l = l[:200]
	}
	return l
}
