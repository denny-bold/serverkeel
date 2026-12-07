// Package hosting reads the hosting control panel on this server (Plesk or
// cPanel/WHM) through its own root command-line tools, so no API keys are
// needed and nothing has to reach the panel over the network:
//
//	cPanel  whmapi1 listaccts / php_get_vhost_versions / version / create_user_session
//	Plesk   plesk version / plesk db (psa database, read-only) / plesk login
//
// Scan lists accounts (subscriptions on Plesk) with plan, disk, mailboxes,
// PHP version and status. Login makes a one-time sign-in link for one
// account's owner, or for the panel administrator.
package hosting

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Runner runs a panel tool; tests replace it.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Host finds and reads the panel. Root prefixes every filesystem path (tests).
type Host struct {
	Root string
	Run  Runner
	HTTP *http.Client // DirectAdmin API calls; nil = default (tests replace it)
}

type Report struct {
	Panel    string    `json:"panel"` // plesk | cpanel | directadmin | hestia | cyberpanel | cloudpanel | aapanel | virtualmin | ispconfig | froxlor | keyhelp | "" (none)
	Product  string    `json:"product,omitempty"`
	Version  string    `json:"version,omitempty"`
	Hostname string    `json:"hostname,omitempty"`
	URL      string    `json:"url,omitempty"` // admin panel address
	Accounts []Account `json:"accounts"`
	Partial  string    `json:"partial,omitempty"` // what could not be read
	Update   *Update   `json:"update,omitempty"`
}

// Update: whether the panel itself has a newer version for its update channel.
type Update struct {
	Latest    string `json:"latest"`         // newest version available
	Tier      string `json:"tier,omitempty"` // cPanel release tier
	Available bool   `json:"available"`
}

type Account struct {
	Username    string   `json:"username"`        // cPanel user; Plesk system (FTP) user
	Domain      string   `json:"domain"`          // main domain / subscription name
	LoginAs     string   `json:"login_as"`        // who "Sign in as owner" signs in as
	Owner       string   `json:"owner,omitempty"` // reseller/customer login
	OwnerName   string   `json:"owner_name,omitempty"`
	Plan        string   `json:"plan,omitempty"`
	DiskUsedMB  int64    `json:"disk_used_mb"`
	DiskLimitMB *int64   `json:"disk_limit_mb"` // nil = unlimited / unknown
	Mailboxes   *int     `json:"mailboxes"`
	PHP         string   `json:"php,omitempty"` // "8.2"
	PHPHandler  string   `json:"php_handler,omitempty"`
	Suspended   bool     `json:"suspended"`
	IP          string   `json:"ip,omitempty"`
	Email       string   `json:"email,omitempty"`
	Created     string   `json:"created,omitempty"` // YYYY-MM-DD
	Addons      []string `json:"addons,omitempty"`
}

// ErrNoPanel: neither Plesk nor cPanel is installed here.
var ErrNoPanel = errors.New("no_panel")

func (h *Host) path(p string) string { return filepath.Join(h.Root, p) }

func (h *Host) exists(p string) bool {
	_, err := os.Stat(h.path(p))
	return err == nil
}

func (h *Host) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if h.Run != nil {
		return h.Run(ctx, name, args...)
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(string(out))
		}
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return out, fmt.Errorf("%s: %v: %s", filepath.Base(name), err, msg)
	}
	return out, nil
}

// Kind says which panel is installed.
func (h *Host) Kind() string {
	switch {
	case h.exists("/usr/local/cpanel/cpanel") && h.exists("/usr/local/cpanel/bin/whmapi1"):
		return "cpanel"
	case h.exists("/usr/local/psa/version") && (h.exists("/usr/sbin/plesk") || h.exists("/usr/local/psa/bin/plesk")):
		return "plesk"
	case h.exists("/usr/local/directadmin/directadmin") && h.exists("/usr/local/directadmin/data/users"):
		return "directadmin"
	case h.exists("/usr/local/hestia/bin/v-list-users") || h.exists("/usr/local/vesta/bin/v-list-users"):
		return "hestia"
	case h.exists("/usr/local/CyberCP") && h.exists(cyberpanelBin):
		return "cyberpanel"
	case h.exists("/usr/bin/clpctl") || h.exists("/home/clp/htdocs/app"):
		return "cloudpanel"
	case h.exists("/www/server/panel/class") && h.exists("/www/server/panel/vhost"):
		return "aapanel"
	case (h.exists("/usr/sbin/virtualmin") || h.exists("/usr/bin/virtualmin")) && (h.exists("/usr/share/webmin/virtual-server") || h.exists("/usr/libexec/webmin/virtual-server")):
		return "virtualmin"
	case h.exists(ispconfigConf):
		return "ispconfig"
	case h.froxlorDir() != "":
		return "froxlor"
	case h.exists("/home/keyhelp/www/keyhelp") || h.exists("/etc/keyhelp"):
		return "keyhelp"
	}
	return ""
}

func (h *Host) Scan(ctx context.Context) (*Report, error) {
	switch h.Kind() {
	case "cpanel":
		return h.scanCpanel(ctx)
	case "plesk":
		return h.scanPlesk(ctx)
	case "directadmin":
		return h.scanDirectAdmin(ctx)
	case "hestia":
		return h.scanHestia(ctx)
	case "cyberpanel":
		return h.scanCyberPanel(ctx)
	case "cloudpanel":
		return h.scanCloudPanel(ctx)
	case "aapanel":
		return h.scanAaPanel(ctx)
	case "virtualmin":
		return h.scanVirtualmin(ctx)
	case "ispconfig":
		return h.scanISPConfig(ctx)
	case "froxlor":
		return h.scanFroxlor(ctx)
	case "keyhelp":
		return h.scanKeyHelp(ctx)
	}
	return &Report{Accounts: []Account{}}, nil
}

// validUser: a panel login. No leading dash, so it can never be read as an option.
var validUser = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)

// Apps a sign-in link can open directly (cPanel app keys). Plesk opens the
// subscription's home, where Files and Backup Manager are one click away.
var cpanelApps = map[string]string{"files": "FileManager_Home", "backups": "Backups_Home"}

// Login returns a one-time sign-in URL. user "" = the panel administrator;
// app "" = the panel's home, "files" or "backups" = that tool (cPanel).
func (h *Host) Login(ctx context.Context, user, app string) (string, error) {
	if user != "" && !validUser.MatchString(user) {
		return "", errors.New("bad_user")
	}
	if _, ok := cpanelApps[app]; app != "" && (!ok || user == "") {
		return "", errors.New("bad_app")
	}
	switch h.Kind() {
	case "cpanel":
		return h.loginCpanel(ctx, user, cpanelApps[app])
	case "plesk":
		return h.loginPlesk(ctx, user)
	case "directadmin":
		return h.loginDirectAdmin(ctx, user)
	}
	return "", ErrNoPanel
}

// --- cPanel ------------------------------------------------------------------

const whmapi = "/usr/local/cpanel/bin/whmapi1"

type whmMeta struct {
	Result int    `json:"result"`
	Reason string `json:"reason"`
}

func (h *Host) whm(ctx context.Context, fn string, into any, args ...string) error {
	out, err := h.run(ctx, h.path(whmapi), append([]string{"--output=json", fn}, args...)...)
	if err != nil {
		return err
	}
	var env struct {
		Data     json.RawMessage `json:"data"`
		Metadata whmMeta         `json:"metadata"`
	}
	if err := json.Unmarshal(out, &env); err != nil {
		return fmt.Errorf("%s: unreadable answer", fn)
	}
	if env.Metadata.Result != 1 {
		return fmt.Errorf("%s: %s", fn, env.Metadata.Reason)
	}
	if into != nil && len(env.Data) > 0 {
		return json.Unmarshal(env.Data, into)
	}
	return nil
}

// flexInt accepts 0/1 as a number or a string.
type flexInt int

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	n, _ := strconv.Atoi(s)
	*f = flexInt(n)
	return nil
}

func (h *Host) scanCpanel(ctx context.Context) (*Report, error) {
	rep := &Report{Panel: "cpanel", Product: "cPanel & WHM", Accounts: []Account{}}
	var ver struct {
		Version string `json:"version"`
	}
	if err := h.whm(ctx, "version", &ver); err == nil {
		rep.Version = ver.Version
	}
	rep.Hostname = h.hostname(ctx)
	if rep.Hostname != "" {
		rep.URL = "https://" + rep.Hostname + ":2087"
	}

	var list struct {
		Acct []struct {
			User      string  `json:"user"`
			Domain    string  `json:"domain"`
			Owner     string  `json:"owner"`
			Plan      string  `json:"plan"`
			DiskUsed  string  `json:"diskused"`
			DiskLimit string  `json:"disklimit"`
			Suspended flexInt `json:"suspended"`
			IP        string  `json:"ip"`
			Email     string  `json:"email"`
			Partition string  `json:"partition"`
			UnixStart flexInt `json:"unix_startdate"`
		} `json:"acct"`
	}
	if err := h.whm(ctx, "listaccts", &list, "want=user,domain,owner,plan,diskused,disklimit,suspended,ip,email,partition,unix_startdate"); err != nil {
		return nil, err
	}

	php := map[string]string{} // account -> version of its main vhost (or any)
	var vh struct {
		Versions []struct {
			Account    string  `json:"account"`
			Vhost      string  `json:"vhost"`
			Version    string  `json:"version"`
			MainDomain flexInt `json:"main_domain"`
		} `json:"versions"`
	}
	if err := h.whm(ctx, "php_get_vhost_versions", &vh); err != nil {
		rep.Partial = "PHP versions: " + err.Error()
	}
	for _, v := range vh.Versions {
		if _, seen := php[v.Account]; !seen || v.MainDomain == 1 {
			php[v.Account] = v.Version
		}
	}

	for _, a := range list.Acct {
		acc := Account{
			Username: a.User, Domain: a.Domain, LoginAs: a.User, Owner: a.Owner, Plan: a.Plan,
			DiskUsedMB: parseMB(a.DiskUsed), DiskLimitMB: limitMB(a.DiskLimit),
			Suspended: a.Suspended == 1, IP: a.IP, Email: a.Email,
		}
		if a.UnixStart > 0 {
			acc.Created = time.Unix(int64(a.UnixStart), 0).UTC().Format("2006-01-02")
		}
		if v := php[a.User]; v != "" {
			acc.PHPHandler = v
			acc.PHP = phpVersion(v)
		}
		part := a.Partition
		if part == "" {
			part = "home"
		}
		acc.Mailboxes = h.countMailboxes(filepath.Join("/", part, a.User, "mail"))
		rep.Accounts = append(rep.Accounts, acc)
	}
	sortAccounts(rep.Accounts)
	rep.Update = h.cpanelUpdate(ctx, rep.Version)
	return rep, nil
}

// cpanelUpdate compares the running version with the newest one on the
// server's release tier (/etc/cpupdate.conf CPANEL=, default "release").
func (h *Host) cpanelUpdate(ctx context.Context, running string) *Update {
	if running == "" {
		return nil
	}
	tier := "release"
	if b, err := os.ReadFile(h.path("/etc/cpupdate.conf")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && strings.TrimSpace(k) == "CPANEL" {
				tier = strings.ToLower(strings.TrimSpace(v))
			}
		}
	}
	tiers := map[string]string{}
	if err := h.whm(ctx, "get_available_tiers", &tiers); err != nil {
		return nil
	}
	latest := tiers[tier]
	if latest == "" {
		// A pinned version ("11.124") rather than a named tier.
		if v, ok := tiers[strings.TrimPrefix(tier, "11.")]; ok {
			latest = v
		} else if v, ok := tiers["11."+strings.TrimPrefix(tier, "11.")]; ok {
			latest = v
		}
	}
	if latest == "" {
		return nil
	}
	return &Update{Latest: latest, Tier: tier, Available: newer(latest, running)}
}

// countMailboxes counts ~/mail/<domain>/<box> directories (cPanel's layout).
func (h *Host) countMailboxes(dir string) *int {
	domains, err := os.ReadDir(h.path(dir))
	if err != nil {
		return nil
	}
	n := 0
	for _, d := range domains {
		if !d.IsDir() || strings.HasPrefix(d.Name(), ".") || !strings.Contains(d.Name(), ".") {
			continue // maildir folders (.Sent, cur, new, tmp) of the main account
		}
		boxes, err := os.ReadDir(filepath.Join(h.path(dir), d.Name()))
		if err != nil {
			continue
		}
		for _, b := range boxes {
			if b.IsDir() && !strings.HasPrefix(b.Name(), ".") {
				n++
			}
		}
	}
	return &n
}

func (h *Host) loginCpanel(ctx context.Context, user, app string) (string, error) {
	svc, who := "cpaneld", user
	if user == "" {
		svc, who = "whostmgrd", "root"
	} else {
		var sum struct {
			Acct []struct {
				User string `json:"user"`
			} `json:"acct"`
		}
		if err := h.whm(ctx, "accountsummary", &sum, "user="+user); err != nil || len(sum.Acct) == 0 {
			return "", errors.New("no_such_account")
		}
	}
	var s struct {
		URL string `json:"url"`
	}
	args := []string{"user=" + who, "service=" + svc}
	if app != "" {
		args = append(args, "app="+app)
	}
	if err := h.whm(ctx, "create_user_session", &s, args...); err != nil {
		return "", err
	}
	if !strings.HasPrefix(s.URL, "https://") {
		return "", errors.New("no_link")
	}
	return s.URL, nil
}

// --- Plesk -------------------------------------------------------------------

func (h *Host) plesk() string {
	if h.exists("/usr/sbin/plesk") {
		return h.path("/usr/sbin/plesk")
	}
	return h.path("/usr/local/psa/bin/plesk")
}

// pleskQuery: one row per subscription. Disk limit and plan come from the
// subscription's limits and service plan; a fallback without them covers
// schema differences between Plesk versions.
const pleskQuery = `SELECT d.name, d.status, d.real_size, c.login, c.pname, c.type,
 COALESCE(su.login, ''), COALESCE(h.php_handler_id, ''), COALESCE(MAX(t.name), ''),
 (SELECT COUNT(*) FROM mail m WHERE m.dom_id = d.id AND m.postbox = 'true'),
 COALESCE((SELECT l.value FROM SubscriptionProperties sp JOIN Limits l ON l.id = sp.value
   WHERE sp.subscription_id = MAX(s.id) AND sp.name = 'limitsId' AND l.limit_name = 'disk_space' LIMIT 1), -1),
 COALESCE(c.email, ''), DATE(d.cr_date)
FROM domains d
JOIN clients c ON c.id = d.cl_id
LEFT JOIN hosting h ON h.dom_id = d.id
LEFT JOIN sys_users su ON su.id = h.sys_user_id
LEFT JOIN Subscriptions s ON s.object_id = d.id AND s.object_type = 'domain'
LEFT JOIN PlansSubscriptions ps ON ps.subscription_id = s.id
LEFT JOIN Templates t ON t.id = ps.plan_id AND t.type = 'domain'
WHERE d.webspace_id = 0
GROUP BY d.id, d.name, d.status, d.real_size, c.login, c.pname, c.type, su.login, h.php_handler_id, c.email, d.cr_date
ORDER BY d.name`

const pleskQuerySimple = `SELECT d.name, d.status, d.real_size, c.login, c.pname, c.type,
 COALESCE(su.login, ''), COALESCE(h.php_handler_id, ''), '', -1, -1, COALESCE(c.email, ''), DATE(d.cr_date)
FROM domains d JOIN clients c ON c.id = d.cl_id
LEFT JOIN hosting h ON h.dom_id = d.id LEFT JOIN sys_users su ON su.id = h.sys_user_id
WHERE d.webspace_id = 0 ORDER BY d.name`

func (h *Host) scanPlesk(ctx context.Context) (*Report, error) {
	rep := &Report{Panel: "plesk", Product: "Plesk", Accounts: []Account{}}
	if out, err := h.run(ctx, h.plesk(), "version"); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(k) == "Product version" {
				v = strings.TrimSpace(v) // "Plesk Obsidian 18.0.61.5"
				if i := strings.LastIndex(v, " "); i > 0 {
					rep.Product, rep.Version = v[:i], v[i+1:]
				} else {
					rep.Version = v
				}
			}
		}
	}
	rep.Hostname = h.hostname(ctx)
	if rep.Hostname != "" {
		rep.URL = "https://" + rep.Hostname + ":8443"
	}

	out, err := h.run(ctx, h.plesk(), "db", "-Ne", pleskQuery)
	if err != nil {
		var err2 error
		if out, err2 = h.run(ctx, h.plesk(), "db", "-Ne", pleskQuerySimple); err2 != nil {
			return nil, err
		}
		rep.Partial = "plans, disk limits and mailboxes: " + err.Error()
	}
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		f := strings.Split(line, "\t")
		if len(f) < 13 || f[0] == "" {
			continue
		}
		acc := Account{
			Domain: f[0], Suspended: f[1] != "0", Owner: f[3], OwnerName: f[4], Username: f[6],
			PHPHandler: f[7], PHP: phpVersion(f[7]), Plan: f[8], Email: f[11], Created: f[12],
			LoginAs: f[3], // the subscription owner (customer, reseller or admin)
		}
		if f[5] == "admin" {
			acc.Owner, acc.OwnerName = "admin", "Administrator"
		}
		if b, err := strconv.ParseInt(f[2], 10, 64); err == nil {
			acc.DiskUsedMB = int64(math.Round(float64(b) / (1 << 20)))
		}
		if n, err := strconv.Atoi(f[9]); err == nil && n >= 0 {
			acc.Mailboxes = &n
		}
		if b, err := strconv.ParseInt(f[10], 10, 64); err == nil && b > 0 {
			mb := int64(math.Round(float64(b) / (1 << 20)))
			acc.DiskLimitMB = &mb
		}
		if acc.Created == "NULL" {
			acc.Created = ""
		}
		rep.Accounts = append(rep.Accounts, acc)
	}
	sortAccounts(rep.Accounts)
	rep.Update = h.pleskUpdate(ctx, rep.Version)
	return rep, nil
}

var versionRe = regexp.MustCompile(`\b(\d+\.\d+\.\d+(?:\.\d+)?)\b`)

// pleskUpdate lists the versions "plesk listupgrade" offers and reports the newest.
func (h *Host) pleskUpdate(ctx context.Context, running string) *Update {
	if running == "" {
		return nil
	}
	out, err := h.run(ctx, h.plesk(), "listupgrade")
	if err != nil {
		return nil
	}
	latest := running
	for _, m := range versionRe.FindAllStringSubmatch(string(out), -1) {
		if newer(m[1], latest) {
			latest = m[1]
		}
	}
	return &Update{Latest: latest, Available: newer(latest, running)}
}

func (h *Host) loginPlesk(ctx context.Context, user string) (string, error) {
	args := []string{"login"}
	if user != "" {
		args = append(args, user)
	}
	out, err := h.run(ctx, h.plesk(), args...)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "not found") || strings.Contains(strings.ToLower(err.Error()), "unable to find") {
			return "", errors.New("no_such_account")
		}
		return "", err
	}
	// Two absolute links (host name, then IP); prefer the host name one.
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "https://") {
			return l, nil
		}
	}
	return "", errors.New("no_link")
}

// --- helpers -----------------------------------------------------------------

func (h *Host) hostname(ctx context.Context) string {
	if out, err := h.run(ctx, "hostname", "-f"); err == nil {
		if s := strings.TrimSpace(string(out)); s != "" && !strings.ContainsAny(s, " \t") {
			return s
		}
	}
	s, _ := os.Hostname()
	return s
}

var phpDigits = regexp.MustCompile(`php-?(\d)\.?(\d{1,2})`)

// phpVersion turns ea-php81, alt-php74, plesk-php82-fpm, php-8.3 into "8.1" etc.
func phpVersion(handler string) string {
	m := phpDigits.FindStringSubmatch(strings.ToLower(handler))
	if m == nil {
		return ""
	}
	minor, _ := strconv.Atoi(m[2])
	return m[1] + "." + strconv.Itoa(minor)
}

// parseMB reads cPanel sizes like "14M", "1.5G", "unlimited".
func parseMB(s string) int64 {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" || s == "UNLIMITED" || s == "NONE" {
		return 0
	}
	mult := 1.0
	switch {
	case strings.HasSuffix(s, "G"):
		mult, s = 1024, strings.TrimSuffix(s, "G")
	case strings.HasSuffix(s, "T"):
		mult, s = 1024*1024, strings.TrimSuffix(s, "T")
	case strings.HasSuffix(s, "K"):
		mult, s = 1.0/1024, strings.TrimSuffix(s, "K")
	case strings.HasSuffix(s, "M"):
		s = strings.TrimSuffix(s, "M")
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0
	}
	return int64(math.Round(f * mult))
}

func limitMB(s string) *int64 {
	if v := parseMB(s); v > 0 {
		return &v
	}
	return nil
}

// newer reports whether version a is higher than b (dotted numbers).
func newer(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(pa), len(pb)); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x > y
		}
	}
	return false
}

func sortAccounts(a []Account) {
	sort.Slice(a, func(i, j int) bool { return a[i].Domain < a[j].Domain })
}
