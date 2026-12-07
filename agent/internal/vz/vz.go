// Package vz manages VPSes on a Virtualizor master through its Admin API
// (https://127.0.0.1:4085 with the master's own key from universal.php, or
// the URL and key pair in agent.yaml). The key never leaves the server: the
// panel sends typed requests, and every write goes through an allowlist of
// actions and fields. Answers are passed back with anything that looks like a
// secret (passwords, keys, salts) removed.
//
//	vz.info                                    role, kernel, whether the API answers
//	vz.resources                               the lists the create form needs, in one answer
//	vz.list {what, page, reslen, …filters}     servers plans ostemplates ippool ips users storage backup_plans iso vs
//	vz.action {vpsid, action, reason}          start stop restart poweroff suspend unsuspend suspend_net unsuspend_net delete
//	vz.create {params (JSON), rootpass, user_pass, vncpass}
//	vz.manage {vpsid, params (JSON), rootpass}
//	vz.rebuild {vpsid, osid, newpass, sshkey, email}
//	vz.vnc {vpsid}                             host, port, password (the panel deletes it after reading)
//	vz.backups {vpsid}  vz.backup {vpsid}  vz.restore {vpsid, dir, date, file}
//	vz.adduser {email, password, fname, lname}
package vz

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
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	ErrInvalid = errors.New("invalid")
	ErrNoVz    = errors.New("unsupported")
	ErrAPI     = errors.New("api")
)

// VZ is the Virtualizor master the agent runs on.
type VZ struct {
	Root  string // "/" (tests: a fixture tree)
	Key   string // agent.yaml overrides
	Pass  string
	URL   string
	HTTP  func(ctx context.Context, method, raw string, form url.Values) ([]byte, error)
	creds *creds
}

type creds struct {
	key, pass, base, role, kernel string
}

var vzGlobal = regexp.MustCompile(`\$globals\[\s*['"](key|pass|slave|masterip|kernel)['"]\s*\]\s*=\s*['"]?([^'";]*)['"]?\s*;`)

func (v *VZ) root() string {
	if v.Root == "" {
		return "/"
	}
	return v.Root
}

// Available reports whether Virtualizor is installed here.
func (v *VZ) Available() bool {
	_, err := os.Stat(filepath.Join(v.root(), "usr/local/virtualizor/universal.php"))
	return err == nil || v.Key != ""
}

func (v *VZ) load() (*creds, error) {
	b, _ := os.ReadFile(filepath.Join(v.root(), "usr/local/virtualizor/universal.php"))
	g := map[string]string{}
	for _, m := range vzGlobal.FindAllStringSubmatch(string(b), -1) {
		g[m[1]] = strings.TrimSpace(m[2])
	}
	c := &creds{role: "master", kernel: g["kernel"], base: strings.TrimRight(v.URL, "/")}
	if g["slave"] != "" && g["slave"] != "0" {
		c.role = "slave"
	}
	c.key, c.pass = v.Key, v.Pass
	if c.key == "" && c.role == "master" {
		c.key, c.pass = g["key"], g["pass"]
	}
	if c.base == "" {
		c.base = "https://127.0.0.1:4085"
	}
	if c.key == "" || c.pass == "" {
		if c.role == "slave" {
			return c, fmt.Errorf("%w: this is a Virtualizor slave; manage VPSes from the master (or set virtualizor_url/key/pass in agent.yaml)", ErrNoVz)
		}
		return c, fmt.Errorf("%w: no Virtualizor admin API key on this server", ErrNoVz)
	}
	return c, nil
}

func defaultHTTP(ctx context.Context, method, raw string, form url.Values) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("bad Virtualizor API URL")
	}
	host := u.Hostname()
	local := host == "localhost"
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		local = true
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: local}} //nolint:gosec // loopback only
	c := &http.Client{Transport: tr, Timeout: 120 * time.Second}
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, raw, body)
	if err != nil {
		return nil, errors.New("bad Virtualizor API URL")
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach the Virtualizor API on %s", u.Host) // never the query: it holds the key
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Virtualizor API answered HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 32<<20))
}

// call runs one Admin API request and returns the decoded answer.
func (v *VZ) call(ctx context.Context, query url.Values, form url.Values) (map[string]any, error) {
	c, err := v.load()
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	for k, vs := range query {
		q[k] = vs
	}
	q.Set("api", "json")
	q.Set("adminapikey", c.key)
	q.Set("adminapipass", c.pass)
	method := http.MethodGet
	if form != nil {
		method = http.MethodPost
	}
	get := v.HTTP
	if get == nil {
		get = defaultHTTP
	}
	b, err := get(ctx, method, c.base+"/index.php?"+q.Encode(), form)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%w: the Virtualizor API did not answer with JSON (wrong key or URL?)", ErrAPI)
	}
	if msg := apiError(out["error"]); msg != "" {
		return nil, fmt.Errorf("%w: %s", ErrAPI, msg)
	}
	return out, nil
}

func apiError(e any) string {
	switch t := e.(type) {
	case string:
		return t
	case []any:
		var s []string
		for _, x := range t {
			s = append(s, fmt.Sprint(x))
		}
		return strings.Join(s, "; ")
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var s []string
		for _, k := range keys {
			s = append(s, fmt.Sprint(t[k]))
		}
		return strings.Join(s, "; ")
	}
	return ""
}

var secretKey = regexp.MustCompile(`(?i)(pass|passwd|password|secret|salt|apikey|api_key|apipass|token|private|key$)`)

// Redact removes fields that look like secrets, at any depth.
func Redact(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			if secretKey.MatchString(k) && !strings.HasSuffix(strings.ToLower(k), "_uuid") && k != "st_uuid" {
				continue
			}
			out[k] = Redact(x)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = Redact(x)
		}
		return out
	}
	return v
}

// Info is what the panel shows about this master.
type Info struct {
	Role   string `json:"role"`
	Kernel string `json:"kernel,omitempty"`
	API    bool   `json:"api"`
	Error  string `json:"error,omitempty"`
}

func (v *VZ) Info(ctx context.Context) Info {
	c, err := v.load()
	in := Info{Role: c.role, Kernel: c.kernel}
	if err != nil {
		in.Error = err.Error()
		return in
	}
	if _, err := v.call(ctx, url.Values{"act": {"servers"}}, nil); err != nil {
		in.Error = err.Error()
		return in
	}
	in.API = true
	return in
}

// Lists the panel may read, and the filters each takes.
var lists = map[string][]string{
	"servers": {}, "plans": {"planname", "ptype"}, "ostemplates": {}, "ippool": {"poolname"}, "ips": {"ippid", "ipsearch", "servers_search", "lockedsearch"},
	"users": {"uid", "email"}, "storage": {}, "backup_plans": {}, "iso": {}, "vs": {"vpsid", "vpsname", "vpsip", "vpshostname", "user", "vserid", "plid", "search"},
}

var reFilter = regexp.MustCompile(`^[A-Za-z0-9@._: -]{0,120}$`)

// List reads one of the lists (redacted).
func (v *VZ) List(ctx context.Context, what string, page, reslen int, filters map[string]string) (any, error) {
	allowed, ok := lists[what]
	if !ok {
		return nil, fmt.Errorf("%w: unknown list", ErrInvalid)
	}
	q := url.Values{"act": {what}}
	if page > 0 {
		q.Set("page", strconv.Itoa(page))
	}
	if reslen > 0 {
		q.Set("reslen", strconv.Itoa(min(reslen, 1000)))
	}
	for _, k := range allowed {
		if f := filters[k]; f != "" {
			if !reFilter.MatchString(f) {
				return nil, fmt.Errorf("%w: filter %s", ErrInvalid, k)
			}
			q.Set(k, f)
		}
	}
	out, err := v.call(ctx, q, nil)
	if err != nil {
		return nil, err
	}
	// Keep the payload keys, drop the page chrome.
	keep := map[string]bool{"servs": true, "servers": true, "plans": true, "oses": true, "ostemplates": true, "oslist": true, "ippools": true, "ips": true, "users": true,
		"storage": true, "storages": true, "backup_plans": true, "isos": true, "vs": true, "page": true, "num_res": true}
	trim := map[string]any{}
	for k, x := range out {
		if keep[k] {
			trim[k] = x
		}
	}
	if what == "vs" && len(trim) == 0 {
		// act=vs with a filter can answer with the rows at the top level.
		trim["vs"] = out
	}
	return Redact(trim), nil
}

var reVPS = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)

func vpsID(s string) (string, error) {
	if !reVPS.MatchString(s) {
		return "", fmt.Errorf("%w: VPS id", ErrInvalid)
	}
	return s, nil
}

// Action powers, suspends or deletes a VPS.
func (v *VZ) Action(ctx context.Context, id, action, reason string) (string, error) {
	id, err := vpsID(id)
	if err != nil {
		return "", err
	}
	q := url.Values{"act": {"vs"}}
	var form url.Values
	switch action {
	case "start", "stop", "restart", "poweroff":
		q.Set("action", action)
		q.Set("vpsid", id)
	case "suspend", "unsuspend", "suspend_net", "unsuspend_net":
		q.Set(action, id)
		if action == "suspend" && reason != "" {
			if len(reason) > 300 || strings.ContainsAny(reason, "\x00\r\n") {
				return "", fmt.Errorf("%w: the reason is one line", ErrInvalid)
			}
			form = url.Values{"suspend_reason": {reason}}
		}
	case "delete":
		q.Set("delete", id)
	default:
		return "", fmt.Errorf("%w: unknown action", ErrInvalid)
	}
	out, err := v.call(ctx, q, form)
	if err != nil {
		return "", err
	}
	if !done(out["done"]) {
		return "", fmt.Errorf("%w: Virtualizor didn't confirm the %s", ErrAPI, action)
	}
	return doneMsg(out), nil
}

func done(x any) bool {
	switch t := x.(type) {
	case bool:
		return t
	case float64:
		return t != 0
	case string:
		return t != "" && t != "0" && t != "false"
	case map[string]any:
		return len(t) > 0
	}
	return false
}

func doneMsg(out map[string]any) string {
	if s, ok := out["done_msg"].(string); ok {
		return s
	}
	if m, ok := out["done"].(map[string]any); ok {
		if s, ok := m["msg"].(string); ok {
			return s
		}
	}
	return "Done."
}

// Fields a create or manage request may set, with their kind.
var createFields = map[string]string{
	"virt": "word", "node_select": "int", "slave_server": "int", "server_group": "int", "uid": "int", "user_email": "email", "fname": "text", "lname": "text",
	"plid": "int", "osid": "int", "iso": "text", "hostname": "host", "ips": "ips", "ips6": "ips", "num_ips": "int", "num_ips6": "int", "num_ips6_subnet": "int",
	"stid": "int", "space": "space", "ram": "int", "swapram": "int", "bandwidth": "int", "network_speed": "int", "upload_speed": "int", "cpu": "int", "cores": "int",
	"cpu_percent": "int", "vnc": "bool", "sshkey": "text", "admin_managed": "bool", "osreinstall_limit": "int", "bpid": "int", "recipe": "int", "band_suspend": "bool",
	"virtio": "bool", "disable_nw_config": "bool",
}

var manageFields = map[string]string{
	"hostname": "host", "ram": "int", "swapram": "int", "space": "space", "cores": "int", "cpu": "int", "cpu_percent": "int", "bandwidth": "int", "network_speed": "int",
	"upload_speed": "int", "ips": "ips", "ips6": "ips", "vnc": "bool", "plid": "int", "bpid": "int", "osreinstall_limit": "int", "admin_managed": "bool", "uid": "int",
}

var (
	reWord  = regexp.MustCompile(`^[a-z][a-z0-9]{1,15}$`)
	reHost  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252}[A-Za-z0-9])?$`)
	reEmail = regexp.MustCompile(`^[^@\s]{1,64}@[^@\s]{1,190}$`)
	reIP    = regexp.MustCompile(`^[0-9a-fA-F:.]{2,45}$`)
	reUUID  = regexp.MustCompile(`^[a-z0-9]{8,32}$`)
)

// form turns the panel's params into POST fields, refusing anything off the list.
func form(params map[string]any, allowed map[string]string) (url.Values, error) {
	f := url.Values{}
	for k, raw := range params {
		kind, ok := allowed[k]
		if !ok {
			return nil, fmt.Errorf("%w: field %s isn't allowed", ErrInvalid, k)
		}
		bad := fmt.Errorf("%w: field %s", ErrInvalid, k)
		switch kind {
		case "int":
			n, ok := num(raw)
			if !ok || n < 0 || n > 1<<40 {
				return nil, bad
			}
			f.Set(k, strconv.FormatInt(n, 10))
		case "bool":
			b, ok := raw.(bool)
			if !ok {
				return nil, bad
			}
			f.Set(k, map[bool]string{true: "1", false: "0"}[b])
		case "word", "host", "email", "text":
			s, ok := raw.(string)
			re := map[string]*regexp.Regexp{"word": reWord, "host": reHost, "email": reEmail}[kind]
			if !ok || len(s) > 8000 || strings.ContainsRune(s, 0) || (re != nil && !re.MatchString(s)) || (kind != "text" && strings.ContainsAny(s, "\r\n")) {
				return nil, bad
			}
			f.Set(k, s)
		case "ips":
			list, ok := raw.([]any)
			if !ok || len(list) > 64 {
				return nil, bad
			}
			for _, x := range list {
				s, ok := x.(string)
				if !ok || !reIP.MatchString(s) {
					return nil, bad
				}
				f.Add(k+"[]", s)
			}
		case "space":
			switch t := raw.(type) {
			case float64:
				if t < 1 || t > 1<<20 {
					return nil, bad
				}
				f.Set(k, strconv.FormatInt(int64(t), 10))
			case []any:
				if len(t) == 0 || len(t) > 16 {
					return nil, bad
				}
				for i, x := range t {
					d, ok := x.(map[string]any)
					size, okSize := num(d["size"])
					if !ok || !okSize || size < 1 || size > 1<<20 {
						return nil, bad
					}
					f.Set(fmt.Sprintf("%s[%d][size]", k, i), strconv.FormatInt(size, 10))
					if u, ok := d["st_uuid"].(string); ok && u != "" {
						if !reUUID.MatchString(u) {
							return nil, bad
						}
						f.Set(fmt.Sprintf("%s[%d][st_uuid]", k, i), u)
					}
				}
			default:
				return nil, bad
			}
		}
	}
	return f, nil
}

func num(x any) (int64, bool) {
	switch t := x.(type) {
	case float64:
		return int64(t), t == float64(int64(t))
	case int:
		return int64(t), true
	case string:
		n, err := strconv.ParseInt(t, 10, 64)
		return n, err == nil
	}
	return 0, false
}

func secret(s, what string, min int) error {
	if s == "" {
		return nil
	}
	if len(s) < min || len(s) > 128 || strings.ContainsAny(s, "\x00\r\n") {
		return fmt.Errorf("%w: %s is %d to 128 characters", ErrInvalid, what, min)
	}
	return nil
}

// Created is what a new VPS reports.
type Created struct {
	VPSID    string   `json:"vpsid"`
	Name     string   `json:"vps_name,omitempty"`
	Hostname string   `json:"hostname,omitempty"`
	IPs      []string `json:"ips,omitempty"`
	Message  string   `json:"message,omitempty"`
}

// Create adds a VPS.
func (v *VZ) Create(ctx context.Context, params map[string]any, rootpass, userPass, vncPass string) (*Created, error) {
	f, err := form(params, createFields)
	if err != nil {
		return nil, err
	}
	if f.Get("hostname") == "" || f.Get("virt") == "" || (f.Get("osid") == "" && f.Get("iso") == "") {
		return nil, fmt.Errorf("%w: hostname, virtualization and OS are needed", ErrInvalid)
	}
	if f.Get("uid") == "" && f.Get("user_email") == "" {
		return nil, fmt.Errorf("%w: pick the user the VPS belongs to", ErrInvalid)
	}
	if err := secret(rootpass, "the root password", 8); err != nil {
		return nil, err
	}
	if rootpass == "" {
		return nil, fmt.Errorf("%w: a root password is needed", ErrInvalid)
	}
	if err := secret(userPass, "the user password", 8); err != nil {
		return nil, err
	}
	if err := secret(vncPass, "the VNC password", 6); err != nil {
		return nil, err
	}
	f.Set("rootpass", rootpass)
	if userPass != "" {
		f.Set("user_pass", userPass)
	}
	if vncPass != "" {
		f.Set("vncpass", vncPass)
	}
	f.Set("addvps", "1")
	out, err := v.call(ctx, url.Values{"act": {"addvs"}}, f)
	if err != nil {
		return nil, err
	}
	info, _ := out["vs_info"].(map[string]any)
	if info == nil {
		info, _ = out["vpsinfo"].(map[string]any)
	}
	if info == nil {
		if nv, ok := out["newvs"].(map[string]any); ok {
			info = nv
		}
	}
	if info == nil {
		return nil, fmt.Errorf("%w: Virtualizor didn't return the new VPS", ErrAPI)
	}
	c := &Created{VPSID: str(info["vpsid"]), Name: str(info["vps_name"]), Hostname: str(info["hostname"]), Message: doneMsg(out)}
	switch ips := info["ips"].(type) {
	case []any:
		for _, x := range ips {
			c.IPs = append(c.IPs, str(x))
		}
	case map[string]any:
		for _, x := range ips {
			c.IPs = append(c.IPs, str(x))
		}
	}
	sort.Strings(c.IPs)
	if c.VPSID == "" {
		return nil, fmt.Errorf("%w: Virtualizor didn't return the new VPS id", ErrAPI)
	}
	return c, nil
}

func str(x any) string {
	switch t := x.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case nil:
		return ""
	}
	return fmt.Sprint(x)
}

// Manage changes a VPS (resize, IPs, plan, hostname, root password).
func (v *VZ) Manage(ctx context.Context, id string, params map[string]any, rootpass string) (string, error) {
	id, err := vpsID(id)
	if err != nil {
		return "", err
	}
	f, err := form(params, manageFields)
	if err != nil {
		return "", err
	}
	if err := secret(rootpass, "the root password", 8); err != nil {
		return "", err
	}
	if rootpass != "" {
		f.Set("rootpass", rootpass)
	}
	f.Set("editvps", "1")
	out, err := v.call(ctx, url.Values{"act": {"managevps"}, "vpsid": {id}}, f)
	if err != nil {
		return "", err
	}
	if !done(out["done"]) {
		return "", fmt.Errorf("%w: Virtualizor didn't confirm the change", ErrAPI)
	}
	return doneMsg(out), nil
}

// Rebuild reinstalls a VPS with a new OS (its disk is wiped).
func (v *VZ) Rebuild(ctx context.Context, id, osid, newpass, sshkey string, email bool) (string, error) {
	id, err := vpsID(id)
	if err != nil {
		return "", err
	}
	if !reVPS.MatchString(osid) {
		return "", fmt.Errorf("%w: OS template", ErrInvalid)
	}
	if err := secret(newpass, "the root password", 8); err != nil {
		return "", err
	}
	if newpass == "" {
		return "", fmt.Errorf("%w: a new root password is needed", ErrInvalid)
	}
	f := url.Values{"vpsid": {id}, "osid": {osid}, "newpass": {newpass}, "conf": {newpass}, "reos": {"1"}}
	if sshkey != "" {
		if len(sshkey) > 8000 || strings.ContainsAny(sshkey, "\x00") {
			return "", fmt.Errorf("%w: SSH key", ErrInvalid)
		}
		f.Set("sshkey", sshkey)
	}
	if email {
		f.Set("eu_send_rebuild_email", "1")
	}
	out, err := v.call(ctx, url.Values{"act": {"rebuild"}}, f)
	if err != nil {
		return "", err
	}
	if !done(out["done"]) {
		return "", fmt.Errorf("%w: Virtualizor didn't confirm the rebuild", ErrAPI)
	}
	return doneMsg(out), nil
}

// VNC returns how to reach a VPS's console (the panel deletes the password after reading it).
func (v *VZ) VNC(ctx context.Context, id string) (map[string]any, error) {
	id, err := vpsID(id)
	if err != nil {
		return nil, err
	}
	out, err := v.call(ctx, url.Values{"act": {"vnc"}}, url.Values{"novnc": {id}})
	if err != nil {
		return nil, err
	}
	info, _ := out["info"].(map[string]any)
	if info == nil {
		return nil, fmt.Errorf("%w: no VNC details (is VNC on for this VPS?)", ErrAPI)
	}
	keep := map[string]any{}
	for _, k := range []string{"ip", "port", "password", "vncpass", "novnc", "novnc_port", "host", "virt", "token", "websockify_port"} {
		if x, ok := info[k]; ok {
			keep[k] = x
		}
	}
	return keep, nil
}

// Backups lists a VPS's backups.
func (v *VZ) Backups(ctx context.Context, id string) (map[string]any, error) {
	id, err := vpsID(id)
	if err != nil {
		return nil, err
	}
	out, err := v.call(ctx, url.Values{"act": {"vpsrestore"}, "op": {"get_vps"}}, url.Values{"vpsid": {id}})
	if err != nil {
		return nil, err
	}
	keep := map[string]any{}
	for _, k := range []string{"directories", "backup_list", "vps_backup_server", "vps_backup_dir"} {
		if x, ok := out[k]; ok {
			keep[k] = x
		}
	}
	return Redact(keep).(map[string]any), nil
}

// Backup starts a backup of one VPS (Virtualizor 3.0.8.2+).
func (v *VZ) Backup(ctx context.Context, id string) (string, error) {
	id, err := vpsID(id)
	if err != nil {
		return "", err
	}
	out, err := v.call(ctx, url.Values{"act": {"managevps"}, "cbackup": {"1"}, "vpsid": {id}}, url.Values{"cbackup": {"1"}})
	if err != nil {
		return "", err
	}
	if !done(out["done"]) {
		return "", fmt.Errorf("%w: Virtualizor didn't start the backup (does the VPS have a backup plan?)", ErrAPI)
	}
	return doneMsg(out), nil
}

var (
	reDir  = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,250}$`)
	reDate = regexp.MustCompile(`^\d{8}$`)
	reFile = regexp.MustCompile(`^[A-Za-z0-9._-]{1,200}$`)
)

// Restore puts a backup back onto its VPS (what's on the VPS now is replaced).
func (v *VZ) Restore(ctx context.Context, id, dir, date, file string) (string, error) {
	id, err := vpsID(id)
	if err != nil {
		return "", err
	}
	if !reDir.MatchString(dir) || strings.Contains(dir, "..") || !reDate.MatchString(date) || (file != "" && !reFile.MatchString(file)) {
		return "", fmt.Errorf("%w: backup", ErrInvalid)
	}
	f := url.Values{"vpsid": {id}, "dir": {dir}, "date": {date}, "restore": {"1"}}
	if file != "" {
		f.Set("file", file)
	}
	out, err := v.call(ctx, url.Values{"act": {"vpsrestore"}}, f)
	if err != nil {
		return "", err
	}
	if !done(out["restore_done"]) && !done(out["done"]) {
		return "", fmt.Errorf("%w: Virtualizor didn't start the restore", ErrAPI)
	}
	return "Restore started.", nil
}

// AddUser creates a normal (end) user and returns its id.
func (v *VZ) AddUser(ctx context.Context, email, password, fname, lname string) (string, error) {
	if !reEmail.MatchString(email) {
		return "", fmt.Errorf("%w: email", ErrInvalid)
	}
	if err := secret(password, "the password", 8); err != nil || password == "" {
		return "", fmt.Errorf("%w: the password is 8 to 128 characters", ErrInvalid)
	}
	for _, n := range []string{fname, lname} {
		if len(n) > 100 || strings.ContainsAny(n, "\x00\r\n") {
			return "", fmt.Errorf("%w: name", ErrInvalid)
		}
	}
	f := url.Values{"adduser": {"1"}, "priority": {"0"}, "newemail": {email}, "newpass": {password}, "fname": {fname}, "lname": {lname}}
	out, err := v.call(ctx, url.Values{"act": {"adduser"}}, f)
	if err != nil {
		return "", err
	}
	uid := str(out["done"])
	if !reVPS.MatchString(uid) {
		return "", fmt.Errorf("%w: Virtualizor didn't return the new user", ErrAPI)
	}
	return uid, nil
}

// Resources gathers what the create form needs in one go: servers, plans, OS
// templates, IP pools, storage, users and backup plans. A list that fails is
// left empty with its error, so one missing permission doesn't blank the form.
func (v *VZ) Resources(ctx context.Context) (map[string]any, error) {
	out := map[string]any{}
	errs := map[string]string{}
	for _, what := range []string{"servers", "plans", "ostemplates", "ippool", "storage", "users", "backup_plans"} {
		r, err := v.List(ctx, what, 0, 1000, nil)
		if err != nil {
			if errors.Is(err, ErrNoVz) || what == "servers" {
				return nil, err
			}
			errs[what] = err.Error()
			continue
		}
		out[what] = r
	}
	if len(errs) > 0 {
		out["errors"] = errs
	}
	return out, nil
}
