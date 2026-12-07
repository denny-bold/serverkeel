package hosting

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Acting on accounts with each panel's own root tools:
//
//	cPanel       whmapi1 suspendacct / unsuspendacct / changepackage / php_set_vhost_versions / createacct / removeacct
//	Plesk        plesk bin subscription --webspace-off/-on, --switch-subscription, --create, --remove; plesk bin domain -php_handler_id
//	DirectAdmin  da suspend-user / unsuspend-user / login-url; the rest through its HTTP API with a key from "da api-url"
//	HestiaCP     v-suspend-user, v-unsuspend-user, v-change-user-package, v-change-web-domain-backend-tpl, v-add-user, v-delete-user
//	CyberPanel   cyberpanel changePackage / changePHP / createWebsite / deleteWebsite
//	Virtualmin   virtualmin disable-domain / enable-domain / modify-domain --apply-plan / modify-web --php-version

// ActArgs: one action on one account.
type ActArgs struct {
	Action   string // suspend | unsuspend | plan | php | create | delete
	User     string // the account's panel user (cPanel, DirectAdmin, Hestia)
	Domain   string // the account's main domain (Plesk, CyberPanel, Virtualmin, PHP changes)
	Value    string // plan name, PHP version/handler, or suspend reason
	Email    string // create
	Password string // create (panels that need one)
}

// Options: what an account can be switched to.
type Options struct {
	Plans []string `json:"plans"`
	PHP   []Choice `json:"php"`
}

type Choice struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// ErrUnsupported: this panel does not offer that action here.
var ErrUnsupported = errors.New("unsupported")

var (
	validDomain = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	validValue  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+()@-]{0,127}$`)
	validEmail  = regexp.MustCompile(`^[^\s@,;]{1,64}@[A-Za-z0-9.-]{1,253}$`)
)

func (a ActArgs) check() error {
	if a.User != "" && !validUser.MatchString(a.User) {
		return errors.New("not a valid account name")
	}
	if a.Domain != "" && !validDomain.MatchString(a.Domain) {
		return errors.New("not a valid domain")
	}
	if a.Value != "" && !validValue.MatchString(a.Value) {
		return errors.New("not a valid value")
	}
	if a.Email != "" && !validEmail.MatchString(a.Email) {
		return errors.New("not a valid email address")
	}
	if a.Password != "" && (len(a.Password) < 10 || len(a.Password) > 128 || strings.ContainsAny(a.Password, "\r\n\x00") || strings.HasPrefix(a.Password, "-")) {
		return errors.New("not a usable password")
	}
	switch a.Action {
	case "suspend", "unsuspend", "delete":
	case "plan", "php":
		if a.Value == "" {
			return errors.New("nothing to change to")
		}
	case "create":
		if a.Domain == "" {
			return errors.New("a domain is needed")
		}
	default:
		return errors.New("unknown action")
	}
	return nil
}

// Act changes one account and returns a short line saying what happened.
func (h *Host) Act(ctx context.Context, a ActArgs) (string, error) {
	if err := a.check(); err != nil {
		return "", err
	}
	kind := h.Kind()
	if kind == "" {
		return "", ErrNoPanel
	}
	need := func(user, domain bool) error {
		if user && a.User == "" {
			return errors.New("the account name is missing")
		}
		if domain && a.Domain == "" {
			return errors.New("the domain is missing")
		}
		return nil
	}
	switch kind {
	case "cpanel":
		return h.actCpanel(ctx, a, need)
	case "plesk":
		return h.actPlesk(ctx, a, need)
	case "directadmin":
		return h.actDirectAdmin(ctx, a, need)
	case "hestia":
		return h.actHestia(ctx, a, need)
	case "cyberpanel":
		return h.actCyberPanel(ctx, a, need)
	case "virtualmin":
		return h.actVirtualmin(ctx, a, need)
	}
	return "", ErrUnsupported
}

type needFn func(user, domain bool) error

// --- cPanel ------------------------------------------------------------------

func (h *Host) actCpanel(ctx context.Context, a ActArgs, need needFn) (string, error) {
	switch a.Action {
	case "suspend":
		if err := need(true, false); err != nil {
			return "", err
		}
		reason := a.Value
		if reason == "" {
			reason = "Suspended from the fleet console"
		}
		return "suspended", h.whm(ctx, "suspendacct", nil, "user="+a.User, "reason="+reason)
	case "unsuspend":
		if err := need(true, false); err != nil {
			return "", err
		}
		return "unsuspended", h.whm(ctx, "unsuspendacct", nil, "user="+a.User)
	case "plan":
		if err := need(true, false); err != nil {
			return "", err
		}
		return "plan changed to " + a.Value, h.whm(ctx, "changepackage", nil, "user="+a.User, "pkg="+a.Value)
	case "php":
		if err := need(false, true); err != nil {
			return "", err
		}
		return "PHP set to " + a.Value, h.whm(ctx, "php_set_vhost_versions", nil, "version="+a.Value, "vhost="+a.Domain)
	case "create":
		if err := need(true, true); err != nil {
			return "", err
		}
		if a.Password == "" {
			return "", errors.New("a password is needed")
		}
		args := []string{"username=" + a.User, "domain=" + a.Domain, "password=" + a.Password}
		if a.Value != "" {
			args = append(args, "plan="+a.Value)
		}
		if a.Email != "" {
			args = append(args, "contactemail="+a.Email)
		}
		return "account created", h.whm(ctx, "createacct", nil, args...)
	case "delete":
		if err := need(true, false); err != nil {
			return "", err
		}
		return "account removed", h.whm(ctx, "removeacct", nil, "user="+a.User)
	}
	return "", ErrUnsupported
}

func (h *Host) optionsCpanel(ctx context.Context) (*Options, error) {
	o := &Options{Plans: []string{}, PHP: []Choice{}}
	var pk struct {
		Pkg []struct {
			Name string `json:"name"`
		} `json:"pkg"`
	}
	if err := h.whm(ctx, "listpkgs", &pk); err != nil {
		return nil, err
	}
	for _, p := range pk.Pkg {
		o.Plans = append(o.Plans, p.Name)
	}
	var pv struct {
		Versions []string `json:"versions"`
	}
	if err := h.whm(ctx, "php_get_installed_versions", &pv); err == nil {
		for _, v := range pv.Versions {
			o.PHP = append(o.PHP, Choice{ID: v, Label: phpLabel(v)})
		}
	}
	return o, nil
}

// --- Plesk -------------------------------------------------------------------

func (h *Host) actPlesk(ctx context.Context, a ActArgs, need needFn) (string, error) {
	if err := need(false, true); err != nil {
		return "", err
	}
	run := func(args ...string) error {
		_, err := h.run(ctx, h.plesk(), append([]string{"bin"}, args...)...)
		return err
	}
	switch a.Action {
	case "suspend":
		return "suspended", run("subscription", "--webspace-off", a.Domain)
	case "unsuspend":
		return "unsuspended", run("subscription", "--webspace-on", a.Domain)
	case "plan":
		return "plan changed to " + a.Value, run("subscription", "--switch-subscription", a.Domain, "-service-plan", a.Value)
	case "php":
		return "PHP set to " + a.Value, run("domain", "-u", a.Domain, "-php_handler_id", a.Value)
	case "create":
		if a.User == "" || a.Password == "" {
			return "", errors.New("a system user and password are needed")
		}
		out, err := h.run(ctx, h.plesk(), "db", "-Ne", "SELECT ip_address FROM IP_Addresses ORDER BY id LIMIT 1")
		ip := firstLine(string(out))
		if err != nil || net.ParseIP(ip) == nil {
			return "", errors.New("could not find the server's IP address in Plesk")
		}
		args := []string{"subscription", "--create", a.Domain, "-owner", "admin", "-ip", ip, "-login", a.User, "-passwd", a.Password}
		if a.Value != "" {
			args = append(args, "-service-plan", a.Value)
		}
		return "subscription created", run(args...)
	case "delete":
		return "subscription removed", run("subscription", "--remove", a.Domain)
	}
	return "", ErrUnsupported
}

var pleskHandlerID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

func (h *Host) optionsPlesk(ctx context.Context) (*Options, error) {
	o := &Options{Plans: []string{}, PHP: []Choice{}}
	out, err := h.run(ctx, h.plesk(), "db", "-Ne", "SELECT DISTINCT name FROM Templates WHERE type = 'domain' ORDER BY name")
	if err != nil {
		return nil, err
	}
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			o.Plans = append(o.Plans, l)
		}
	}
	if out, err := h.run(ctx, h.plesk(), "bin", "php_handler", "--list"); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			f := strings.Fields(l)
			if len(f) < 2 || !pleskHandlerID.MatchString(f[0]) || !strings.Contains(f[0], "php") || !contains(f, "enabled") {
				continue
			}
			label := f[0]
			if v := versionAny.FindString(strings.Join(f[1:], " ")); v != "" {
				label = "PHP " + v + " (" + f[0] + ")"
			}
			o.PHP = append(o.PHP, Choice{ID: f[0], Label: label})
		}
	}
	return o, nil
}

// --- DirectAdmin ---------------------------------------------------------------

const daBin = "/usr/local/directadmin/directadmin"

func (h *Host) loginDirectAdmin(ctx context.Context, user string) (string, error) {
	args := []string{"login-url", "--expiry=10m"}
	if user != "" {
		if c := confMap(h.path("/usr/local/directadmin/data/users/" + user + "/user.conf")); c == nil {
			return "", errors.New("no_such_account")
		}
		args = append(args, "--user="+user)
	}
	out, err := h.run(ctx, h.path(daBin), args...)
	if err != nil {
		// Versions before 1.641 only know the old spelling.
		legacy := []string{"--create-login-url", "expiry=10m"}
		if user != "" {
			legacy = append(legacy, "user="+user)
		}
		var err2 error
		if out, err2 = h.run(ctx, h.path(daBin), legacy...); err2 != nil {
			return "", err
		}
	}
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "URL:"))
		if strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "http://") {
			return l, nil
		}
	}
	return "", errors.New("no_link")
}

func (h *Host) actDirectAdmin(ctx context.Context, a ActArgs, need needFn) (string, error) {
	if err := need(true, false); err != nil {
		return "", err
	}
	switch a.Action {
	case "suspend", "unsuspend":
		args := []string{a.Action + "-user", "--user=" + a.User}
		if a.Action == "suspend" {
			args = append(args, "--reason=other")
		}
		if _, err := h.run(ctx, h.path(daBin), args...); err != nil {
			if _, err2 := h.run(ctx, h.path(daBin), "--"+a.Action+"-user", "user="+a.User); err2 != nil {
				return "", err
			}
		}
		return a.Action + "ed", nil
	case "plan":
		_, err := h.daAPI(ctx, "CMD_API_MODIFY_USER", url.Values{"action": {"package"}, "user": {a.User}, "package": {a.Value}})
		return "plan changed to " + a.Value, err
	case "create":
		if a.Domain == "" || a.Password == "" || a.Email == "" {
			return "", errors.New("a domain, an email address and a password are needed")
		}
		ip := firstLine(readFile(h.path("/usr/local/directadmin/data/admin/ip.list")))
		if net.ParseIP(ip) == nil {
			return "", errors.New("could not find the server's IP address in DirectAdmin")
		}
		form := url.Values{"action": {"create"}, "add": {"Submit"}, "username": {a.User}, "email": {a.Email}, "passwd": {a.Password}, "passwd2": {a.Password},
			"domain": {a.Domain}, "ip": {ip}, "notify": {"no"}}
		if a.Value != "" {
			form.Set("package", a.Value)
		}
		_, err := h.daAPI(ctx, "CMD_API_ACCOUNT_USER", form)
		return "account created", err
	case "delete":
		_, err := h.daAPI(ctx, "CMD_API_SELECT_USERS", url.Values{"confirmed": {"Confirm"}, "delete": {"yes"}, "select0": {a.User}})
		return "account removed", err
	}
	return "", ErrUnsupported
}

func (h *Host) optionsDirectAdmin(_ context.Context) (*Options, error) {
	o := &Options{Plans: []string{}, PHP: []Choice{}}
	for _, l := range strings.Split(readFile(h.path("/usr/local/directadmin/data/users/admin/packages.list")), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			o.Plans = append(o.Plans, l)
		}
	}
	if len(o.Plans) == 0 {
		files, _ := filepath.Glob(h.path("/usr/local/directadmin/data/users/admin/packages/*.pkg"))
		for _, f := range files {
			o.Plans = append(o.Plans, strings.TrimSuffix(filepath.Base(f), ".pkg"))
		}
	}
	sort.Strings(o.Plans)
	return o, nil
}

// daAPI calls DirectAdmin's HTTP API on this machine with a temporary key
// from "da api-url" (made fresh for each call, as DirectAdmin advises).
func (h *Host) daAPI(ctx context.Context, cmd string, form url.Values) (url.Values, error) {
	out, err := h.run(ctx, h.path(daBin), "api-url")
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(firstLine(string(out)))
	if err != nil || u.User == nil || u.Port() == "" {
		return nil, errors.New("DirectAdmin did not make an API key")
	}
	pass, _ := u.User.Password()
	target := u.Scheme + "://" + net.JoinHostPort("127.0.0.1", u.Port()) + "/" + cmd
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(u.User.Username(), pass)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := h.HTTP
	if client == nil {
		// The panel on this same machine, reached on loopback: its certificate
		// is for the host name, so it is not checked here.
		client = &http.Client{Timeout: 120 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // loopback only
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("DirectAdmin API: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DirectAdmin API: HTTP %d", resp.StatusCode)
	}
	v, err := url.ParseQuery(strings.TrimSpace(string(body)))
	if err != nil {
		return nil, errors.New("DirectAdmin API: unreadable answer")
	}
	if v.Get("error") == "1" {
		msg := strings.TrimSpace(v.Get("text") + " " + v.Get("details"))
		return nil, fmt.Errorf("DirectAdmin: %s", strings.ReplaceAll(msg, "<br>", " "))
	}
	return v, nil
}

// --- HestiaCP ------------------------------------------------------------------

func (h *Host) actHestia(ctx context.Context, a ActArgs, need needFn) (string, error) {
	if err := need(true, false); err != nil {
		return "", err
	}
	v := func(cmd string, args ...string) error {
		_, err := h.run(ctx, filepath.Join(h.hestiaBin(), cmd), args...)
		return err
	}
	switch a.Action {
	case "suspend":
		return "suspended", v("v-suspend-user", a.User)
	case "unsuspend":
		return "unsuspended", v("v-unsuspend-user", a.User)
	case "plan":
		return "plan changed to " + a.Value, v("v-change-user-package", a.User, a.Value)
	case "php":
		if err := need(true, true); err != nil {
			return "", err
		}
		return "PHP set to " + a.Value, v("v-change-web-domain-backend-tpl", a.User, a.Domain, a.Value)
	case "create":
		if a.Password == "" || a.Email == "" {
			return "", errors.New("an email address and a password are needed")
		}
		plan := a.Value
		if plan == "" {
			plan = "default"
		}
		if err := v("v-add-user", a.User, a.Password, a.Email, plan); err != nil {
			return "", err
		}
		if err := v("v-add-web-domain", a.User, a.Domain); err != nil {
			return "user created, but the site was not: " + err.Error(), nil
		}
		return "account created", nil
	case "delete":
		return "account removed", v("v-delete-user", a.User)
	}
	return "", ErrUnsupported
}

func (h *Host) optionsHestia(ctx context.Context) (*Options, error) {
	o := &Options{Plans: []string{}, PHP: []Choice{}}
	out, err := h.run(ctx, filepath.Join(h.hestiaBin(), "v-list-user-packages"), "json")
	if err != nil {
		return nil, err
	}
	o.Plans = jsonNames(out)
	if out, err := h.run(ctx, filepath.Join(h.hestiaBin(), "v-list-web-templates-backend"), "json"); err == nil {
		for _, t := range jsonNames(out) {
			label := t
			if m := regexp.MustCompile(`(?i)^php-(\d)_(\d+)$`).FindStringSubmatch(t); m != nil {
				label = "PHP " + m[1] + "." + m[2]
			}
			o.PHP = append(o.PHP, Choice{ID: t, Label: label})
		}
	}
	return o, nil
}

// --- CyberPanel ----------------------------------------------------------------

func (h *Host) actCyberPanel(ctx context.Context, a ActArgs, need needFn) (string, error) {
	if err := need(false, true); err != nil {
		return "", err
	}
	cp := func(args ...string) error {
		out, err := h.run(ctx, h.path(cyberpanelBin), args...)
		if err != nil {
			return err
		}
		// CyberPanel prints {"success": 0, "errorMessage": "..."} on failure, with exit 0.
		if m := regexp.MustCompile(`"success"\s*:\s*0`).Find(out); m != nil {
			msg := "CyberPanel refused it"
			if e := regexp.MustCompile(`"errorMessage"\s*:\s*"([^"]+)"`).FindSubmatch(out); e != nil {
				msg = string(e[1])
			}
			return errors.New(msg)
		}
		return nil
	}
	switch a.Action {
	case "plan":
		return "plan changed to " + a.Value, cp("changePackage", "--domainName", a.Domain, "--packageName", a.Value)
	case "php":
		return "PHP set to " + a.Value, cp("changePHP", "--domainName", a.Domain, "--php", a.Value)
	case "create":
		if a.Email == "" {
			return "", errors.New("an email address is needed")
		}
		plan := a.Value
		if plan == "" {
			plan = "Default"
		}
		return "website created", cp("createWebsite", "--package", plan, "--owner", "admin", "--domainName", a.Domain, "--email", a.Email, "--php", newestLsphp(h))
	case "delete":
		return "website removed", cp("deleteWebsite", "--domainName", a.Domain)
	}
	return "", ErrUnsupported
}

func (h *Host) optionsCyberPanel(ctx context.Context) (*Options, error) {
	o := &Options{Plans: []string{}, PHP: []Choice{}}
	out, err := h.run(ctx, h.path(cyberpanelBin), "listPackagesJson")
	if err != nil {
		return nil, err
	}
	if list, err := decodeLoose(out); err == nil {
		for _, p := range list {
			if n := str(p["packageName"]); n != "" {
				o.Plans = append(o.Plans, n)
			}
		}
	}
	for _, v := range lsphpVersions(h) {
		o.PHP = append(o.PHP, Choice{ID: v, Label: "PHP " + v})
	}
	return o, nil
}

func lsphpVersions(h *Host) []string {
	dirs, _ := filepath.Glob(h.path("/usr/local/lsws/lsphp*"))
	var out []string
	for _, d := range dirs {
		if m := lsphpRe.FindStringSubmatch(filepath.Base(d)); m != nil {
			out = append(out, m[1]+"."+fmt.Sprint(atoi(m[2])))
		}
	}
	sort.Slice(out, func(i, j int) bool { return newer(out[j], out[i]) })
	return out
}

func newestLsphp(h *Host) string {
	if v := lsphpVersions(h); len(v) > 0 {
		return v[len(v)-1]
	}
	return "8.2"
}

// --- Virtualmin ----------------------------------------------------------------

func (h *Host) actVirtualmin(ctx context.Context, a ActArgs, need needFn) (string, error) {
	if err := need(false, true); err != nil {
		return "", err
	}
	vm := func(args ...string) error {
		_, err := h.run(ctx, h.virtualminBin(), args...)
		return err
	}
	switch a.Action {
	case "suspend":
		return "suspended", vm("disable-domain", "--domain", a.Domain)
	case "unsuspend":
		return "unsuspended", vm("enable-domain", "--domain", a.Domain)
	case "plan":
		return "plan changed to " + a.Value, vm("modify-domain", "--domain", a.Domain, "--apply-plan", a.Value)
	case "php":
		return "PHP set to " + a.Value, vm("modify-web", "--domain", a.Domain, "--php-version", a.Value)
	}
	return "", ErrUnsupported
}

func (h *Host) optionsVirtualmin(ctx context.Context) (*Options, error) {
	o := &Options{Plans: []string{}, PHP: []Choice{}}
	out, err := h.run(ctx, h.virtualminBin(), "list-plans", "--name-only")
	if err != nil {
		return nil, err
	}
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			o.Plans = append(o.Plans, l)
		}
	}
	if out, err := h.run(ctx, h.virtualminBin(), "list-php-versions", "--name-only"); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if v := versionAny.FindString(l); v != "" {
				o.PHP = append(o.PHP, Choice{ID: v, Label: "PHP " + v})
			}
		}
	}
	return o, nil
}

// --- shared ------------------------------------------------------------------

// Options lists the plans and PHP versions accounts on this panel can use.
func (h *Host) Options(ctx context.Context) (*Options, error) {
	switch h.Kind() {
	case "cpanel":
		return h.optionsCpanel(ctx)
	case "plesk":
		return h.optionsPlesk(ctx)
	case "directadmin":
		return h.optionsDirectAdmin(ctx)
	case "hestia":
		return h.optionsHestia(ctx)
	case "cyberpanel":
		return h.optionsCyberPanel(ctx)
	case "virtualmin":
		return h.optionsVirtualmin(ctx)
	case "":
		return nil, ErrNoPanel
	}
	return nil, ErrUnsupported
}

// phpLabel: "ea-php82" -> "PHP 8.2 (ea-php82)".
func phpLabel(id string) string {
	if v := phpVersion(id); v != "" {
		return "PHP " + v + " (" + id + ")"
	}
	return id
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// jsonNames: the keys of a JSON object, or the strings of a JSON array, sorted.
func jsonNames(b []byte) []string {
	out := []string{}
	var obj map[string]any
	if err := json.Unmarshal(b, &obj); err == nil {
		for k := range obj {
			out = append(out, k)
		}
	} else {
		var arr []any
		if err := json.Unmarshal(b, &arr); err == nil {
			for _, v := range arr {
				if s := str(v); s != "" {
					out = append(out, s)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}
