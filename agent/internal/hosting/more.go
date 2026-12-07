package hosting

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// CyberPanel, CloudPanel, aaPanel, Virtualmin, ISPConfig, Froxlor and
// KeyHelp: accounts read from each panel's own CLI, config files or
// database, so they show in Hosting with their sites, PHP and owners.

// --- CyberPanel ------------------------------------------------------------------

const cyberpanelBin = "/usr/bin/cyberpanel"

func (h *Host) scanCyberPanel(ctx context.Context) (*Report, error) {
	rep := &Report{Panel: "cyberpanel", Product: "CyberPanel", Accounts: []Account{}, Hostname: h.hostname(ctx)}
	if b, err := os.ReadFile(h.path("/usr/local/CyberCP/version.txt")); err == nil {
		var v struct {
			Version string `json:"version"`
			Build   any    `json:"build"`
		}
		if json.Unmarshal(b, &v) == nil && v.Version != "" {
			rep.Version = v.Version
			if v.Build != nil {
				rep.Version += "." + strings.TrimSuffix(fmt.Sprint(v.Build), ".0")
			}
		} else {
			rep.Version = firstLine(string(b))
		}
	}
	if rep.Hostname != "" {
		rep.URL = "https://" + rep.Hostname + ":8090"
	}
	out, err := h.run(ctx, h.path(cyberpanelBin), "listWebsitesJson")
	if err != nil {
		rep.Partial = "listWebsitesJson: " + err.Error()
		return rep, nil
	}
	sites, err := decodeLoose(out)
	if err != nil {
		rep.Partial = "listWebsitesJson: unexpected answer"
		return rep, nil
	}
	for _, s := range sites {
		dom := str(s["domain"])
		if dom == "" {
			continue
		}
		a := Account{Domain: dom, Owner: str(s["admin"]), Plan: str(s["package"]), Email: str(s["adminEmail"]), IP: str(s["ipAddress"]),
			Suspended: strings.EqualFold(str(s["state"]), "suspended")}
		a.Username = h.ownerOf("/home/" + dom)
		a.LoginAs = a.Owner
		if a.LoginAs == "" {
			a.LoginAs = "admin"
		}
		if b, err := os.ReadFile(h.path("/usr/local/lsws/conf/vhosts/" + dom + "/vhost.conf")); err == nil {
			if m := lsphpRe.FindStringSubmatch(string(b)); m != nil {
				a.PHPHandler = "lsphp" + m[1] + m[2]
				a.PHP = m[1] + "." + strings.TrimLeft(m[2], "0")
				if a.PHP == m[1]+"." {
					a.PHP += "0"
				}
			}
		}
		a.DiskUsedMB = h.dirMB("/home/" + dom)
		rep.Accounts = append(rep.Accounts, a)
	}
	sortAccounts(rep.Accounts)
	return rep, nil
}

var lsphpRe = regexp.MustCompile(`lsphp(\d)(\d{1,2})\b`)

// decodeLoose reads a JSON list of objects, also when it arrives wrapped in a
// JSON string (CyberPanel prints its JSON that way).
func decodeLoose(b []byte) ([]map[string]any, error) {
	var list []map[string]any
	if err := json.Unmarshal(b, &list); err == nil {
		return list, nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	err := json.Unmarshal([]byte(s), &list)
	return list, err
}

// --- CloudPanel ------------------------------------------------------------------

var clpVersion = regexp.MustCompile(`(?m)^APP_VERSION=['"]?([0-9][0-9.]*)`)

func (h *Host) scanCloudPanel(ctx context.Context) (*Report, error) {
	rep := &Report{Panel: "cloudpanel", Product: "CloudPanel", Accounts: []Account{}, Hostname: h.hostname(ctx)}
	// Not `clpctl --version`: that prints its Symfony CLI version (6.0.8), not CloudPanel's.
	if b, err := os.ReadFile(h.path("/home/clp/htdocs/app/files/.env")); err == nil {
		if m := clpVersion.FindSubmatch(b); m != nil {
			rep.Version = string(m[1])
		}
	}
	if rep.Version == "" {
		if out, err := h.run(ctx, "dpkg-query", "-W", "-f=${Version}", "cloudpanel"); err == nil {
			rep.Version = versionAny.FindString(string(out))
		}
	}
	if rep.Hostname != "" {
		rep.URL = "https://" + rep.Hostname + ":8443"
	}
	vhosts, _ := filepath.Glob(h.path("/etc/nginx/sites-enabled/*.conf"))
	for _, f := range vhosts {
		names, root := nginxSite(f)
		// Sites live in /home/<site user>/htdocs/<domain>.
		rel := strings.TrimPrefix(root, "/home/")
		parts := strings.Split(rel, "/")
		if len(names) == 0 || rel == root || len(parts) < 3 || parts[1] != "htdocs" {
			continue
		}
		a := Account{Domain: names[0], Username: parts[0], LoginAs: parts[0], Owner: parts[0], DiskUsedMB: h.dirMB(root)}
		if len(names) > 1 {
			a.Addons = names[1:]
		}
		if pools, _ := filepath.Glob(h.path("/etc/php/*/fpm/pool.d/" + names[0] + ".conf")); len(pools) > 0 {
			a.PHP = filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(pools[0]))))
			a.PHPHandler = "php" + a.PHP + "-fpm"
		}
		rep.Accounts = append(rep.Accounts, a)
	}
	sortAccounts(rep.Accounts)
	return rep, nil
}

var versionAny = regexp.MustCompile(`\d+\.\d+(?:\.\d+)*`)

// nginxSite returns the names of the first server block that has a root, and that root.
func nginxSite(path string) ([]string, string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, ""
	}
	var names []string
	root := ""
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(l), ";"))
		if strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "server_name":
			if names == nil {
				for _, n := range f[1:] {
					if n != "_" && strings.Contains(n, ".") && !strings.HasPrefix(n, "www.") {
						names = append(names, strings.ToLower(n))
					}
				}
			}
		case "root":
			if root == "" {
				root = filepath.Clean(strings.Trim(f[1], `"'`))
			}
		}
	}
	return names, root
}

// --- aaPanel -----------------------------------------------------------------

func (h *Host) scanAaPanel(ctx context.Context) (*Report, error) {
	rep := &Report{Panel: "aapanel", Product: "aaPanel", Accounts: []Account{}, Hostname: h.hostname(ctx)}
	if b, err := os.ReadFile(h.path("/www/server/panel/class/common.py")); err == nil {
		if m := regexp.MustCompile(`version\s*=\s*['"](\d+(?:\.\d+)+)['"]`).FindStringSubmatch(string(b)); m != nil {
			rep.Version = m[1]
		}
	}
	if port := firstLine(readFile(h.path("/www/server/panel/data/port.pl"))); port != "" && rep.Hostname != "" {
		scheme := "http"
		if h.exists("/www/server/panel/data/ssl.pl") {
			scheme = "https"
		}
		rep.URL = scheme + "://" + rep.Hostname + ":" + port + firstLine(readFile(h.path("/www/server/panel/data/admin_path.pl")))
	}
	seen := map[string]bool{}
	confs, _ := filepath.Glob(h.path("/www/server/panel/vhost/nginx/*.conf"))
	for _, f := range confs {
		names, root := nginxSite(f)
		b := readFile(f)
		if len(names) == 0 || (!strings.HasPrefix(root, "/www/wwwroot/") && root != "/www/server/stop") {
			continue
		}
		a := Account{Domain: names[0], Username: "www", LoginAs: strings.TrimSuffix(filepath.Base(f), ".conf"), Suspended: root == "/www/server/stop"}
		if len(names) > 1 {
			a.Addons = names[1:]
		}
		if m := regexp.MustCompile(`enable-php-(\d)(\d{1,2})\.conf`).FindStringSubmatch(b); m != nil {
			a.PHP = m[1] + "." + strconv.Itoa(atoi(m[2]))
			a.PHPHandler = "php-" + m[1] + m[2]
		}
		if !a.Suspended {
			a.DiskUsedMB = h.dirMB(root)
		}
		seen[a.Domain] = true
		rep.Accounts = append(rep.Accounts, a)
	}
	// Apache-only installs keep their sites in vhost/apache.
	confs, _ = filepath.Glob(h.path("/www/server/panel/vhost/apache/*.conf"))
	for _, f := range confs {
		b := readFile(f)
		name := directive(b, "ServerName")
		root := strings.Trim(directive(b, "DocumentRoot"), `"`)
		if name == "" || seen[name] || (!strings.HasPrefix(root, "/www/wwwroot/") && root != "/www/server/stop") {
			continue
		}
		a := Account{Domain: strings.ToLower(name), Username: "www", LoginAs: strings.TrimSuffix(filepath.Base(f), ".conf"), Suspended: root == "/www/server/stop"}
		if m := regexp.MustCompile(`php-cgi-(\d)(\d{1,2})\.sock`).FindStringSubmatch(b); m != nil {
			a.PHP = m[1] + "." + strconv.Itoa(atoi(m[2]))
		}
		rep.Accounts = append(rep.Accounts, a)
	}
	sortAccounts(rep.Accounts)
	return rep, nil
}

// directive: the value of the first "Name value" line (Apache style).
func directive(conf, name string) string {
	for _, l := range strings.Split(conf, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && strings.EqualFold(f[0], name) {
			return f[1]
		}
	}
	return ""
}

// --- Virtualmin --------------------------------------------------------------

func (h *Host) virtualminBin() string {
	if h.exists("/usr/sbin/virtualmin") {
		return h.path("/usr/sbin/virtualmin")
	}
	return h.path("/usr/bin/virtualmin")
}

func (h *Host) scanVirtualmin(ctx context.Context) (*Report, error) {
	rep := &Report{Panel: "virtualmin", Product: "Virtualmin", Accounts: []Account{}, Hostname: h.hostname(ctx)}
	for _, p := range []string{"/usr/share/webmin/virtual-server/module.info", "/usr/libexec/webmin/virtual-server/module.info"} {
		if c := confMap(h.path(p)); c != nil && c["version"] != "" {
			rep.Version = c["version"]
			break
		}
	}
	if rep.Hostname != "" {
		rep.URL = "https://" + rep.Hostname + ":10000"
	}
	out, err := h.run(ctx, h.virtualminBin(), "list-domains", "--multiline")
	if err != nil {
		rep.Partial = "list-domains: " + err.Error()
		return rep, nil
	}
	children := map[string][]string{}
	for _, d := range parseVirtualmin(string(out)) {
		if p := d["Parent domain"]; p != "" {
			children[p] = append(children[p], d["_name"])
			continue
		}
		if d["Type"] != "" && !strings.Contains(strings.ToLower(d["Type"]), "top-level") {
			continue
		}
		a := Account{Domain: d["_name"], Username: d["Username"], LoginAs: d["Username"], Plan: d["Plan"], Email: d["Contact email"],
			IP: d["IP address"], Suspended: d["Disabled"] != "", Owner: d["Reseller"]}
		if v := d["PHP version"]; v != "" {
			a.PHP = phpVersion("php" + v)
			a.PHPHandler = d["PHP execution mode"]
		}
		if b, err := strconv.ParseInt(d["Server byte quota used"], 10, 64); err == nil {
			a.DiskUsedMB = b >> 20
		} else {
			a.DiskUsedMB = parseMB(strings.ReplaceAll(strings.ReplaceAll(d["Server quota used"], " ", ""), "B", ""))
		}
		if b, err := strconv.ParseInt(d["Server byte quota"], 10, 64); err == nil && b > 0 {
			mb := b >> 20
			a.DiskLimitMB = &mb
		}
		if ts, err := strconv.ParseInt(d["Created timestamp"], 10, 64); err == nil && ts > 0 {
			a.Created = unixDate(ts)
		}
		if a.LoginAs == "" {
			continue
		}
		rep.Accounts = append(rep.Accounts, a)
	}
	for i := range rep.Accounts {
		rep.Accounts[i].Addons = children[rep.Accounts[i].Domain]
	}
	sortAccounts(rep.Accounts)
	return rep, nil
}

// parseVirtualmin reads "list-domains --multiline": a domain name at the start
// of a line, then indented "Key: value" lines.
func parseVirtualmin(s string) []map[string]string {
	var out []map[string]string
	var cur map[string]string
	sc := bufio.NewScanner(strings.NewReader(s))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		l := sc.Text()
		if strings.TrimSpace(l) == "" {
			continue
		}
		if l[0] != ' ' && l[0] != '\t' {
			cur = map[string]string{"_name": strings.ToLower(strings.TrimSpace(l))}
			out = append(out, cur)
			continue
		}
		if cur == nil {
			continue
		}
		if k, v, ok := strings.Cut(strings.TrimSpace(l), ":"); ok {
			cur[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

// --- ISPConfig ---------------------------------------------------------------

const ispconfigConf = "/usr/local/ispconfig/server/lib/config.inc.php"

var phpAssign = regexp.MustCompile(`\$(?:conf|sql)\[['"]([a-z_]+)['"]\]\s*=\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")`)

// phpVars reads $conf['x'] = '...' / $sql['x'] = '...' lines of a PHP config.
func phpVars(b string) map[string]string {
	m := map[string]string{}
	unq := strings.NewReplacer(`\'`, `'`, `\"`, `"`, `\\`, `\`)
	for _, x := range phpAssign.FindAllStringSubmatch(b, -1) {
		if _, seen := m[x[1]]; !seen {
			m[x[1]] = unq.Replace(x[2] + x[3])
		}
	}
	return m
}

func (h *Host) scanISPConfig(ctx context.Context) (*Report, error) {
	rep := &Report{Panel: "ispconfig", Product: "ISPConfig", Accounts: []Account{}, Hostname: h.hostname(ctx)}
	conf := readFile(h.path(ispconfigConf))
	if m := regexp.MustCompile(`ISPC_APP_VERSION['"]\s*,\s*['"]([^'"]+)`).FindStringSubmatch(conf); m != nil {
		rep.Version = m[1]
	}
	if rep.Hostname != "" {
		rep.URL = "https://" + rep.Hostname + ":8080"
	}
	v := phpVars(conf)
	q := `SELECT w.domain, w.active, COALESCE(w.system_user,''), COALESCE(w.hd_quota,-1), COALESCE(p.name,''), COALESCE(w.php,''),
 COALESCE(c.username,''), COALESCE(c.contact_name,''), COALESCE(c.email,''), COALESCE(w.ip_address,'')
FROM web_domain w LEFT JOIN sys_group g ON g.groupid = w.sys_groupid LEFT JOIN client c ON c.client_id = g.client_id
LEFT JOIN server_php p ON p.server_php_id = w.server_php_id
WHERE w.type = 'vhost' AND w.parent_domain_id = 0 ORDER BY w.domain`
	out, err := h.mysql(ctx, v["db_host"], v["db_user"], v["db_password"], v["db_database"], q)
	if err != nil {
		rep.Partial = "web domains: " + err.Error()
		return rep, nil
	}
	for _, f := range rows(out, 10) {
		a := Account{Domain: f[0], Suspended: f[1] != "y", Username: f[2], Owner: f[6], OwnerName: f[7], Email: f[8], IP: f[9], LoginAs: f[6]}
		if a.LoginAs == "" {
			a.LoginAs, a.Owner = "admin", "admin"
		}
		if mb, err := strconv.ParseInt(f[3], 10, 64); err == nil && mb > 0 {
			a.DiskLimitMB = &mb
		}
		a.PHPHandler = f[5]
		if f[4] != "" {
			a.PHP = versionAny.FindString(f[4])
		}
		rep.Accounts = append(rep.Accounts, a)
	}
	sortAccounts(rep.Accounts)
	return rep, nil
}

// --- Froxlor -----------------------------------------------------------------

func (h *Host) froxlorDir() string {
	for _, d := range []string{"/var/www/froxlor", "/var/www/html/froxlor", "/var/www/html"} {
		if h.exists(d+"/lib/userdata.inc.php") && (h.exists(d+"/lib/Froxlor") || h.exists(d+"/lib/classes") || strings.HasSuffix(d, "froxlor")) {
			return d
		}
	}
	return ""
}

func (h *Host) scanFroxlor(ctx context.Context) (*Report, error) {
	rep := &Report{Panel: "froxlor", Product: "Froxlor", Accounts: []Account{}, Hostname: h.hostname(ctx)}
	if rep.Hostname != "" {
		rep.URL = "https://" + rep.Hostname + "/froxlor"
	}
	v := phpVars(readFile(h.path(h.froxlorDir() + "/lib/userdata.inc.php")))
	if out, err := h.mysql(ctx, v["host"], v["user"], v["password"], v["db"], "SELECT value FROM panel_settings WHERE settinggroup='panel' AND varname='version'"); err == nil {
		rep.Version = firstLine(string(out))
	}
	q := `SELECT d.domain, c.loginname, TRIM(CONCAT(COALESCE(c.firstname,''),' ',COALESCE(c.name,''))), COALESCE(c.company,''), COALESCE(c.email,''),
 c.deactivated, COALESCE(c.diskspace,0), COALESCE(c.diskspace_used,0), d.deactivated
FROM panel_domains d JOIN panel_customers c ON c.customerid = d.customerid
WHERE d.parentdomainid = 0 AND d.email_only = 0 ORDER BY d.domain`
	out, err := h.mysql(ctx, v["host"], v["user"], v["password"], v["db"], q)
	if err != nil {
		rep.Partial = "domains: " + err.Error()
		return rep, nil
	}
	for _, f := range rows(out, 9) {
		name := f[2]
		if name == "" {
			name = f[3]
		}
		a := Account{Domain: f[0], Username: f[1], LoginAs: f[1], Owner: f[1], OwnerName: name, Email: f[4], Suspended: f[5] == "1" || f[8] == "1"}
		if kb, err := strconv.ParseInt(f[7], 10, 64); err == nil {
			a.DiskUsedMB = kb >> 10
		}
		if kb, err := strconv.ParseInt(f[6], 10, 64); err == nil && kb > 0 {
			mb := kb >> 10
			a.DiskLimitMB = &mb
		}
		rep.Accounts = append(rep.Accounts, a)
	}
	sortAccounts(rep.Accounts)
	return rep, nil
}

// --- KeyHelp -----------------------------------------------------------------

// KeyHelp keeps each user's sites in /home/users/<user>/www/<domain>.
func (h *Host) scanKeyHelp(ctx context.Context) (*Report, error) {
	rep := &Report{Panel: "keyhelp", Product: "KeyHelp", Accounts: []Account{}, Hostname: h.hostname(ctx),
		Partial: "plans, PHP and disk limits are not read from KeyHelp"}
	if rep.Hostname != "" {
		rep.URL = "https://" + rep.Hostname
	}
	users, _ := os.ReadDir(h.path("/home/users"))
	for _, u := range users {
		if !u.IsDir() || !validUser.MatchString(u.Name()) {
			continue
		}
		sites, _ := os.ReadDir(h.path("/home/users/" + u.Name() + "/www"))
		var names []string
		for _, s := range sites {
			if s.IsDir() && strings.Contains(s.Name(), ".") {
				names = append(names, strings.ToLower(s.Name()))
			}
		}
		if len(names) == 0 {
			continue
		}
		sort.Strings(names)
		rep.Accounts = append(rep.Accounts, Account{Domain: names[0], Addons: names[1:], Username: u.Name(), LoginAs: u.Name(), Owner: u.Name(),
			DiskUsedMB: h.dirMB("/home/users/" + u.Name())})
	}
	sortAccounts(rep.Accounts)
	return rep, nil
}

// --- shared ------------------------------------------------------------------

// mysql runs one query with the panel's own database login, passed in a
// private options file (never on the command line).
func (h *Host) mysql(ctx context.Context, host, user, pass, db, query string) ([]byte, error) {
	if user == "" || db == "" {
		return nil, fmt.Errorf("database login not found in the panel's config")
	}
	f, err := os.CreateTemp("", "fleet-my-*.cnf")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	if host == "" {
		host = "localhost"
	}
	fmt.Fprintf(f, "[client]\nuser=%q\npassword=%q\nhost=%q\n", user, pass, host)
	f.Close()
	bin := "mysql"
	if _, err := exec.LookPath("mysql"); err != nil {
		bin = "mariadb"
	}
	return h.run(ctx, bin, "--defaults-extra-file="+f.Name(), "-N", "-B", "-e", query, db)
}

// rows splits tab-separated query output, keeping rows with at least n fields.
func rows(b []byte, n int) [][]string {
	var out [][]string
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		f := strings.Split(l, "\t")
		if len(f) >= n && f[0] != "" {
			for i := range f {
				if f[i] == "NULL" {
					f[i] = ""
				}
			}
			out = append(out, f)
		}
	}
	return out
}

func (h *Host) ownerOf(p string) string {
	fi, err := os.Stat(h.path(p))
	if err != nil {
		return ""
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	if u, err := user.LookupId(strconv.Itoa(int(st.Uid))); err == nil {
		return u.Username
	}
	return ""
}

// dirMB adds up file sizes under p, giving up after 200k files.
func (h *Host) dirMB(p string) int64 {
	var total int64
	n := 0
	_ = filepath.WalkDir(h.path(p), func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if n++; n > 200000 {
			return filepath.SkipAll
		}
		if d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				total += fi.Size()
			}
		}
		return nil
	})
	return total >> 20
}

func readFile(p string) string {
	b, _ := os.ReadFile(p)
	return string(b)
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(l)
}

func str(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	return fmt.Sprint(v)
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

func unixDate(ts int64) string { return time.Unix(ts, 0).UTC().Format("2006-01-02") }
