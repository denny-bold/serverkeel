// Package platform installs whole products that bring their own installer
// and many containers: Mailcow, BigBlueButton, Supabase and Appwrite. Each is
// set up the way its project documents, at a version pinned here, with the
// secrets the panel generated; the web ones sit behind the web stack's front
// server on 127.0.0.1 ports. BigBlueButton takes over a dedicated server.
package platform

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/stack"
)

// Pinned upstream versions. Changing one is a code change, reviewed like any other.
const (
	MailcowRef   = "2026-11b"
	SupabaseRef  = "self-hosted/v0.8.5"
	AppwriteTag  = "2.7.4"
	BBBVersion   = "noble-410"
	BBBCommit    = "d53c94b74fba3f23ae406977f38a52e864f47d86"
	BBBScriptSHA = "670410abb8a53f27c81db674e82d1ce26a0701d1aec5321cebcb280073656155"
)

var (
	domainRe = regexp.MustCompile(`^(?i)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	emailRe  = regexp.MustCompile(`^[^@\s,]{1,64}@([a-z0-9-]+\.)+[a-z]{2,63}$`)
	passRe   = regexp.MustCompile(`^[A-Za-z0-9_.@#-]{16,128}$`)
	tzRe     = regexp.MustCompile(`^[A-Za-z]+(/[A-Za-z0-9_+-]+){0,2}$|^UTC$`)

	ErrUnknown   = errors.New("unknown_platform")
	ErrNotFound  = errors.New("not_installed")
	ErrPreflight = errors.New("preflight_failed")
)

// Front is the web stack (any of its servers) that puts a domain in front
// of a 127.0.0.1 port.
type Front interface {
	Web() string
	ProxyDomain(ctx context.Context, name, domain string, port int, authHash string, out io.Writer) error
	RemoveDomain(ctx context.Context, name string, out io.Writer) error
}

type Manager struct {
	Dir   string // /opt/fleet-platforms
	Root  string // "/" (tests: a temp dir for /proc, /etc)
	Run   stack.Runner
	Front Front
	HTTP  *http.Client
	mu    sync.Mutex
	busy  map[string]bool
	probe func(context.Context) Host // tests
}

// Info describes what can be installed.
type Info struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	MinRAMGB  int    `json:"min_ram_gb"`
	MinDisk   int    `json:"min_disk_gb"`
	MinCPUs   int    `json:"min_cpus"`
	Docker    bool   `json:"docker"`    // needs Docker already
	Web       bool   `json:"web"`       // needs the web stack in front
	Dedicated bool   `json:"dedicated"` // takes over the whole server
	Note      string `json:"note"`
}

var Catalog = []Info{
	{ID: "mailcow", Name: "Mailcow", Version: MailcowRef, MinRAMGB: 6, MinDisk: 20, MinCPUs: 1, Docker: true, Web: true,
		Note: "Full mail server (Postfix, Dovecot, SOGo webmail, Rspamd). Needs ports 25, 465, 587, 143, 993, 110, 995 and 4190, a hostname like mail.example.com, and reverse DNS for that hostname."},
	{ID: "supabase", Name: "Supabase", Version: SupabaseRef, MinRAMGB: 4, MinDisk: 15, MinCPUs: 2, Docker: true, Web: true,
		Note: "Postgres with auth, REST, realtime, storage, edge functions and the Studio dashboard. The database and pooler stay on 127.0.0.1."},
	{ID: "appwrite", Name: "Appwrite", Version: AppwriteTag, MinRAMGB: 4, MinDisk: 15, MinCPUs: 2, Docker: true, Web: true,
		Note: "Backend server: auth, databases, storage, functions, messaging. Only the admin email given here can create console accounts."},
	{ID: "bigbluebutton", Name: "BigBlueButton", Version: BBBVersion, MinRAMGB: 4, MinDisk: 50, MinCPUs: 4, Dedicated: true,
		Note: "Video meetings with Greenlight. Takes over a fresh Ubuntu 24.04 server: its own Nginx and HAProxy on 80/443, TURN, and a UFW firewall. Nothing else may run there."},
}

func info(id string) (Info, bool) {
	for _, i := range Catalog {
		if i.ID == id {
			return i, true
		}
	}
	return Info{}, false
}

// State is what an installed platform keeps in <dir>/<id>/fleet.json.
type State struct {
	ID        string `json:"id"`
	Version   string `json:"version"`
	Domain    string `json:"domain"`
	Port      int    `json:"port,omitempty"`
	Port2     int    `json:"port2,omitempty"`
	Email     string `json:"email,omitempty"`
	Installed int64  `json:"installed"`
}

func (m *Manager) run() stack.Runner {
	if m.Run == nil {
		return stack.ExecRunner{}
	}
	return m.Run
}

func (m *Manager) path(p string) string {
	if m.Root == "" || m.Root == "/" {
		return p
	}
	return filepath.Join(m.Root, p)
}

func (m *Manager) dir(id string) string { return filepath.Join(m.Dir, id) }

func (m *Manager) sh(ctx context.Context, dir string, out io.Writer, name string, args ...string) error {
	return m.run().Run(ctx, stack.Cmd{Name: name, Args: args, Dir: dir}, out)
}

func (m *Manager) quiet(ctx context.Context, dir, name string, args ...string) (string, error) {
	var b bytes.Buffer
	err := m.run().Run(ctx, stack.Cmd{Name: name, Args: args, Dir: dir}, &b)
	return b.String(), err
}

func step(out io.Writer, f string, a ...any) { fmt.Fprintf(out, "→ "+f+"\n", a...) }

func (m *Manager) lock(id string) (func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.busy == nil {
		m.busy = map[string]bool{}
	}
	if m.busy[id] {
		return nil, fmt.Errorf("%s is busy with another job", id)
	}
	m.busy[id] = true
	return func() { m.mu.Lock(); delete(m.busy, id); m.mu.Unlock() }, nil
}

func (m *Manager) state(id string) (*State, error) {
	b, err := os.ReadFile(filepath.Join(m.dir(id), "fleet.json"))
	if err != nil {
		return nil, ErrNotFound
	}
	var st State
	return &st, json.Unmarshal(b, &st)
}

func (m *Manager) saveState(st *State) error {
	b, _ := json.MarshalIndent(st, "", "  ")
	return os.WriteFile(filepath.Join(m.dir(st.ID), "fleet.json"), b, 0o600)
}

// Installed lists installed platforms.
func (m *Manager) Installed() []State {
	out := []State{}
	for _, i := range Catalog {
		if st, err := m.state(i.ID); err == nil {
			out = append(out, *st)
		}
	}
	return out
}

// ---------------------------------------------------------------- preflight

// Host is what preflight looks at.
type Host struct {
	OS     string  `json:"os"` // "ubuntu 24.04"
	CPUs   int     `json:"cpus"`
	RAMGB  float64 `json:"ram_gb"`
	DiskGB float64 `json:"disk_free_gb"` // where platforms are installed
	IPv6   bool    `json:"ipv6"`
	Docker bool    `json:"docker"`
	Web    string  `json:"web"` // web stack front server
	Arch   string  `json:"arch"`
}

func (m *Manager) host(ctx context.Context) Host {
	if m.probe != nil {
		return m.probe(ctx)
	}
	h := Host{CPUs: runtime.NumCPU(), Arch: runtime.GOARCH}
	if b, err := os.ReadFile(m.path("/etc/os-release")); err == nil {
		id, ver := "", ""
		for _, l := range strings.Split(string(b), "\n") {
			k, v, _ := strings.Cut(l, "=")
			v = strings.Trim(v, `"`)
			if k == "ID" {
				id = v
			} else if k == "VERSION_ID" {
				ver = v
			}
		}
		h.OS = strings.TrimSpace(id + " " + ver)
	}
	if b, err := os.ReadFile(m.path("/proc/meminfo")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) >= 2 && f[0] == "MemTotal:" {
				kb, _ := strconv.ParseFloat(f[1], 64)
				h.RAMGB = kb / 1024 / 1024
			}
		}
	}
	d := m.Dir
	for d != "/" && d != "." {
		if _, err := os.Stat(d); err == nil {
			break
		}
		d = filepath.Dir(d)
	}
	var fs syscall.Statfs_t
	if syscall.Statfs(d, &fs) == nil {
		h.DiskGB = float64(fs.Bavail) * float64(fs.Bsize) / (1 << 30)
	}
	h.IPv6 = exists(m.path("/proc/net/if_inet6"))
	_, err := m.quiet(ctx, "/", "docker", "compose", "version", "--short")
	h.Docker = err == nil
	if m.Front != nil {
		h.Web = m.Front.Web()
	}
	return h
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// Problem is one thing that stops (or should worry) an install.
type Problem struct {
	Text  string `json:"text"`
	Fatal bool   `json:"fatal"`
}

// Check lists what stands in the way of installing id on this server.
func (m *Manager) Check(ctx context.Context, id, domain string) (Host, []Problem, error) {
	in, ok := info(id)
	if !ok {
		return Host{}, nil, ErrUnknown
	}
	h := m.host(ctx)
	var p []Problem
	bad := func(fatal bool, f string, a ...any) { p = append(p, Problem{Text: fmt.Sprintf(f, a...), Fatal: fatal}) }
	if _, err := m.state(id); err == nil {
		bad(true, "%s is already installed", in.Name)
	}
	if h.Arch != "amd64" && id != "supabase" {
		bad(true, "%s needs an x86-64 server (this is %s)", in.Name, h.Arch)
	}
	if h.CPUs < in.MinCPUs {
		bad(true, "%s needs at least %d CPU cores (this server has %d)", in.Name, in.MinCPUs, h.CPUs)
	}
	if h.RAMGB+0.15 < float64(in.MinRAMGB) {
		bad(id == "bigbluebutton" || h.RAMGB < float64(in.MinRAMGB)-2, "%s needs %d GB of memory (this server has %.1f GB)", in.Name, in.MinRAMGB, h.RAMGB)
	}
	if h.DiskGB < float64(in.MinDisk) {
		bad(h.DiskGB < float64(in.MinDisk)/2, "%s needs about %d GB of free disk (%.0f GB free)", in.Name, in.MinDisk, h.DiskGB)
	}
	if in.Docker && !h.Docker {
		bad(true, "Docker with the compose plugin is needed first (Apps → install Docker)")
	}
	if in.Web && h.Web == "" {
		bad(true, "Install the web stack first: %s goes behind its web server", in.Name)
	}
	if domain != "" && !domainRe.MatchString(domain) {
		bad(true, "%q is not a domain name", domain)
	}
	switch id {
	case "mailcow":
		if strings.Count(domain, ".") < 2 {
			bad(true, "Use a mail server hostname such as mail.example.com, not the bare mail domain")
		}
		for _, port := range []int{25, 465, 587, 143, 993, 110, 995, 4190} {
			if who := m.portOwner(ctx, port); who != "" {
				bad(true, "Port %d is used by %s; Mailcow needs it", port, who)
			}
		}
	case "bigbluebutton":
		if h.OS != "ubuntu 24.04" {
			bad(true, "BigBlueButton %s runs on Ubuntu 24.04 only (this is %s)", BBBVersion, orUnknown(h.OS))
		}
		if !h.IPv6 {
			bad(true, "BigBlueButton needs IPv6 enabled on the server")
		}
		if h.Web != "" {
			bad(true, "This server runs the Fleet web stack; BigBlueButton needs a server of its own")
		}
		for _, port := range []int{80, 443} {
			if who := m.portOwner(ctx, port); who != "" {
				bad(true, "Port %d is used by %s; BigBlueButton needs a server where nothing else serves the web", port, who)
			}
		}
		if out, _ := m.quiet(ctx, "/", "sshd", "-T"); strings.Contains(out, "\nport ") && !regexp.MustCompile(`(?m)^port 22$`).MatchString(out) {
			bad(true, "SSH listens on a port other than 22; the BigBlueButton firewall only allows 22")
		}
	}
	return h, p, nil
}

func orUnknown(s string) string {
	if s == "" {
		return "an unknown system"
	}
	return s
}

func fatal(p []Problem) []string {
	var out []string
	for _, x := range p {
		if x.Fatal {
			out = append(out, x.Text)
		}
	}
	return out
}

func (m *Manager) portOwner(ctx context.Context, port int) string {
	out, err := m.quiet(ctx, "/", "ss", "-Hltnp", fmt.Sprintf("sport = :%d", port))
	if err != nil || strings.TrimSpace(out) == "" {
		return ""
	}
	if mm := regexp.MustCompile(`users:\(\("([^"]+)"`).FindStringSubmatch(out); mm != nil {
		return mm[1]
	}
	return "another program"
}

// freePorts finds n free 127.0.0.1 ports in 18000-18999.
func freePorts(n int) ([]int, error) {
	var out []int
	for p := 18000; p < 19000 && len(out) < n; p++ {
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			continue
		}
		l.Close()
		out = append(out, p)
	}
	if len(out) < n {
		return nil, errors.New("no free local ports in 18000-18999")
	}
	return out, nil
}

// ---------------------------------------------------------------- install

type InstallArgs struct {
	ID, Domain, Email, Password string
	Timezone                    string // Mailcow
	SkipClamAV                  bool   // Mailcow
}

// Result carries what the panel keeps in its vault.
type Result struct {
	URL    string            `json:"url"`
	Logins map[string]string `json:"logins"`
	Note   string            `json:"note,omitempty"`
}

func (m *Manager) Install(ctx context.Context, a InstallArgs, out io.Writer) (res *Result, err error) {
	in, ok := info(a.ID)
	if !ok {
		return nil, ErrUnknown
	}
	a.Domain = strings.ToLower(strings.TrimSpace(a.Domain))
	if !domainRe.MatchString(a.Domain) {
		return nil, fmt.Errorf("bad domain %q", a.Domain)
	}
	if !emailRe.MatchString(a.Email) {
		return nil, errors.New("an admin email address is needed")
	}
	if a.ID != "appwrite" && !passRe.MatchString(a.Password) {
		return nil, errors.New("bad admin password")
	}
	unlock, err := m.lock(a.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	step(out, "Checking the server for %s %s", in.Name, in.Version)
	_, probs, _ := m.Check(ctx, a.ID, a.Domain)
	for _, p := range probs {
		if !p.Fatal {
			fmt.Fprintln(out, "  warning:", p.Text)
		}
	}
	if f := fatal(probs); len(f) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrPreflight, strings.Join(f, "; "))
	}
	dir := m.dir(a.ID)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	st := &State{ID: a.ID, Version: in.Version, Domain: a.Domain, Email: a.Email, Installed: time.Now().Unix()}
	defer func() {
		if err != nil && a.ID != "bigbluebutton" {
			step(out, "Install failed; removing what was set up")
			m.teardown(context.WithoutCancel(ctx), st, false, io.Discard)
		}
	}()
	switch a.ID {
	case "mailcow":
		res, err = m.mailcow(ctx, st, a, out)
	case "supabase":
		res, err = m.supabase(ctx, st, a, out)
	case "appwrite":
		res, err = m.appwrite(ctx, st, a, out)
	case "bigbluebutton":
		res, err = m.bbb(ctx, st, a, out)
	}
	if err != nil {
		return nil, err
	}
	if err = m.saveState(st); err != nil {
		return nil, err
	}
	step(out, "%s is installed at %s", in.Name, res.URL)
	return res, nil
}

func (m *Manager) proxy(ctx context.Context, st *State, out io.Writer) error {
	if m.Front == nil {
		return errors.New("no web stack to put the domain on")
	}
	return m.Front.ProxyDomain(ctx, "platform-"+st.ID, st.Domain, st.Port, "", out)
}

// compose runs docker compose in a platform's folder.
func (m *Manager) compose(ctx context.Context, dir string, out io.Writer, args ...string) error {
	return m.sh(ctx, dir, out, "docker", append([]string{"compose"}, args...)...)
}

// setEnv rewrites KEY=value lines of an env-style file (adding missing keys).
func setEnv(path string, kv map[string]string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := strings.Split(string(b), "\n")
	done := map[string]bool{}
	for i, l := range lines {
		k, _, ok := strings.Cut(l, "=")
		if v, want := kv[strings.TrimSpace(k)]; ok && want && !strings.HasPrefix(strings.TrimSpace(l), "#") {
			lines[i] = strings.TrimSpace(k) + "=" + v
			done[strings.TrimSpace(k)] = true
		}
	}
	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !done[k] {
			lines = append(lines, k+"="+kv[k])
		}
	}
	return os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600)
}

func readEnv(path string) map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return out
}

// ---------------------------------------------------------------- Mailcow

func (m *Manager) mailcow(ctx context.Context, st *State, a InstallArgs, out io.Writer) (*Result, error) {
	tz := a.Timezone
	if tz == "" {
		tz = "UTC"
	}
	if !tzRe.MatchString(tz) {
		return nil, fmt.Errorf("bad timezone %q", tz)
	}
	ports, err := freePorts(2)
	if err != nil {
		return nil, err
	}
	st.Port, st.Port2 = ports[0], ports[1]
	src := filepath.Join(m.dir("mailcow"), "mailcow-dockerized")
	step(out, "Getting mailcow-dockerized %s", MailcowRef)
	if err := m.sh(ctx, m.dir("mailcow"), out, "git", "clone", "--quiet", "--filter=blob:none", "--branch", "master", "https://github.com/mailcow/mailcow-dockerized.git", src); err != nil {
		return nil, fmt.Errorf("git clone: %w", err)
	}
	// Local master at the pinned release, still tracking origin/master so
	// Mailcow's own update.sh works later.
	if err := m.sh(ctx, src, out, "git", "-c", "advice.detachedHead=false", "checkout", "--quiet", "-B", "master", MailcowRef); err != nil {
		return nil, fmt.Errorf("release %s: %w", MailcowRef, err)
	}
	_ = m.sh(ctx, src, io.Discard, "git", "branch", "--quiet", "--set-upstream-to=origin/master", "master")
	step(out, "Writing mailcow.conf for %s", st.Domain)
	clam := "n"
	if a.SkipClamAV {
		clam = "y"
	}
	gen := stack.Cmd{Name: "bash", Args: []string{"./generate_config.sh"}, Dir: src, Stdin: []byte("y\n"),
		Env: []string{"MAILCOW_HOSTNAME=" + st.Domain, "MAILCOW_TZ=" + tz, "SKIP_CLAMD=" + clam, "SKIP_BRANCH=y"}}
	if err := m.run().Run(ctx, gen, out); err != nil {
		return nil, fmt.Errorf("generate_config.sh: %w", err)
	}
	conf := filepath.Join(src, "mailcow.conf")
	kv := map[string]string{
		"HTTP_PORT": strconv.Itoa(st.Port), "HTTP_BIND": "127.0.0.1",
		"HTTPS_PORT": strconv.Itoa(st.Port2), "HTTPS_BIND": "127.0.0.1",
		"HTTP_REDIRECT": "n",
	}
	for k, v := range mailcowAPIConf(readEnv(conf)) { // imports add mailboxes through the API
		kv[k] = v
	}
	if err := setEnv(conf, kv); err != nil {
		return nil, err
	}
	step(out, "Pulling Mailcow images (this takes a while)")
	if err := m.compose(ctx, src, out, "pull", "--quiet"); err != nil {
		return nil, fmt.Errorf("pull: %w", err)
	}
	step(out, "Starting Mailcow")
	if err := m.compose(ctx, src, out, "up", "-d", "--quiet-pull"); err != nil {
		return nil, fmt.Errorf("start: %w", err)
	}
	if err := m.proxy(ctx, st, out); err != nil {
		return nil, err
	}
	step(out, "Setting the admin password (waits for the database to be ready)")
	if err := m.mailcowAdmin(ctx, src, a.Password); err != nil {
		return nil, err
	}
	return &Result{URL: "https://" + st.Domain, Logins: map[string]string{"Admin user": "admin", "Admin password": a.Password},
		Note: "Add your mail domains in the admin UI, then publish the DNS records it lists (MX, SPF, DKIM, DMARC) and set reverse DNS for " + st.Domain + " at your host."}, nil
}

// ssha256 is Dovecot's {SSHA256} scheme, which Mailcow stores admin passwords in.
func ssha256(pw string) string {
	salt := make([]byte, 8)
	_, _ = rand.Read(salt)
	h := sha256.Sum256(append([]byte(pw), salt...))
	return "{SSHA256}" + base64.StdEncoding.EncodeToString(append(h[:], salt...))
}

func (m *Manager) mailcowAdmin(ctx context.Context, src, pw string) error {
	env := readEnv(filepath.Join(src, "mailcow.conf"))
	db, user, pass := env["DBNAME"], env["DBUSER"], env["DBPASS"]
	if db == "" || user == "" || pass == "" {
		return errors.New("mailcow.conf has no database settings")
	}
	sql := fmt.Sprintf("DELETE FROM admin WHERE username='admin';\nDELETE FROM domain_admins WHERE username='admin';\n"+
		"INSERT INTO admin (username, password, superadmin, active) VALUES ('admin', '%s', 1, 1);\nDELETE FROM tfa WHERE username='admin';\n", ssha256(pw))
	deadline := time.Now().Add(15 * time.Minute)
	var last string
	for time.Now().Before(deadline) {
		// The admin table appears once the PHP container has run its migrations.
		chk := stack.Cmd{Name: "docker", Args: []string{"compose", "exec", "-T", "mysql-mailcow", "mysql", "-u" + user, "-p" + pass, db, "-N", "-e", "SELECT COUNT(*) FROM admin"}, Dir: src}
		var b bytes.Buffer
		if err := m.run().Run(ctx, chk, &b); err == nil {
			set := stack.Cmd{Name: "docker", Args: []string{"compose", "exec", "-T", "mysql-mailcow", "mysql", "-u" + user, "-p" + pass, db}, Dir: src, Stdin: []byte(sql)}
			var o bytes.Buffer
			if err := m.run().Run(ctx, set, &o); err != nil {
				return fmt.Errorf("set admin password: %s", strings.TrimSpace(o.String()))
			}
			return nil
		}
		last = strings.TrimSpace(b.String())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(m.poll()):
		}
	}
	return fmt.Errorf("the Mailcow database did not come up in 15 minutes: %s", last)
}

func (m *Manager) poll() time.Duration {
	if m.Root != "" && m.Root != "/" {
		return time.Millisecond
	}
	return 10 * time.Second
}

// ---------------------------------------------------------------- Supabase

func (m *Manager) supabase(ctx context.Context, st *State, a InstallArgs, out io.Writer) (*Result, error) {
	ports, err := freePorts(1)
	if err != nil {
		return nil, err
	}
	st.Port = ports[0]
	base := m.dir("supabase")
	src := filepath.Join(base, ".src")
	proj := filepath.Join(base, "supabase")
	step(out, "Getting Supabase's Docker setup (%s)", SupabaseRef)
	_ = os.RemoveAll(src)
	if err := m.sh(ctx, base, out, "git", "clone", "--quiet", "--depth", "1", "--filter=blob:none", "--sparse", "--branch", SupabaseRef, "https://github.com/supabase/supabase.git", src); err != nil {
		return nil, fmt.Errorf("git clone: %w", err)
	}
	if err := m.sh(ctx, src, out, "git", "sparse-checkout", "set", "docker"); err != nil {
		return nil, err
	}
	if err := m.sh(ctx, base, out, "cp", "-a", filepath.Join(src, "docker"), proj); err != nil {
		return nil, err
	}
	_ = os.RemoveAll(src)
	_ = os.WriteFile(filepath.Join(proj, ".supabase-version"), []byte(SupabaseRef+"\n"), 0o644)
	if err := m.sh(ctx, proj, out, "cp", ".env.example", ".env"); err != nil {
		return nil, err
	}
	url := "https://" + st.Domain
	if err := setEnv(filepath.Join(proj, ".env"), map[string]string{
		"SUPABASE_PUBLIC_URL": url, "API_EXTERNAL_URL": url + "/auth/v1", "SITE_URL": url, "PROXY_DOMAIN": st.Domain, "CERTBOT_EMAIL": a.Email,
	}); err != nil {
		return nil, err
	}
	step(out, "Generating secrets and API keys with Supabase's own scripts")
	if err := m.sh(ctx, proj, out, "sh", "utils/generate-keys.sh", "--update-env"); err != nil {
		return nil, fmt.Errorf("generate-keys.sh: %w", err)
	}
	if err := m.sh(ctx, proj, out, "sh", "utils/add-new-auth-keys.sh", "--update-env"); err != nil {
		return nil, fmt.Errorf("add-new-auth-keys.sh: %w", err)
	}
	if err := setEnv(filepath.Join(proj, ".env"), map[string]string{"DASHBOARD_PASSWORD": a.Password}); err != nil {
		return nil, err
	}
	// Only the API gateway is published, on 127.0.0.1; the database and the
	// pooler are not reachable from outside.
	override := fmt.Sprintf("# Written by Fleet Console: publish only the gateway, on 127.0.0.1.\nservices:\n  api-gw:\n    ports: !override\n      - \"127.0.0.1:%d:8000/tcp\"\n  supavisor:\n    ports: !override\n      - \"127.0.0.1:${POSTGRES_PORT}:5432\"\n      - \"127.0.0.1:${POOLER_PROXY_PORT_TRANSACTION}:6543\"\n", st.Port)
	if err := os.WriteFile(filepath.Join(proj, "docker-compose.override.yml"), []byte(override), 0o644); err != nil {
		return nil, err
	}
	step(out, "Pulling Supabase images (this takes a while)")
	if err := m.compose(ctx, proj, out, "pull", "--quiet"); err != nil {
		return nil, fmt.Errorf("pull: %w", err)
	}
	step(out, "Starting Supabase")
	if err := m.compose(ctx, proj, out, "up", "-d", "--quiet-pull"); err != nil {
		return nil, fmt.Errorf("start: %w", err)
	}
	if err := m.proxy(ctx, st, out); err != nil {
		return nil, err
	}
	env := readEnv(filepath.Join(proj, ".env"))
	logins := map[string]string{"Studio user": env["DASHBOARD_USERNAME"], "Studio password": env["DASHBOARD_PASSWORD"],
		"Postgres password": env["POSTGRES_PASSWORD"], "JWT secret": env["JWT_SECRET"], "Anon key": env["ANON_KEY"], "Service role key": env["SERVICE_ROLE_KEY"]}
	logins["Publishable key"], logins["Secret key"] = env["SUPABASE_PUBLISHABLE_KEY"], env["SUPABASE_SECRET_KEY"]
	for k, v := range logins {
		if v == "" {
			delete(logins, k)
		}
	}
	return &Result{URL: url, Logins: logins, Note: "Studio is behind the Studio user and password. Keep the service role key and secret key out of browsers."}, nil
}

// ---------------------------------------------------------------- Appwrite

func (m *Manager) appwrite(ctx context.Context, st *State, a InstallArgs, out io.Writer) (*Result, error) {
	ports, err := freePorts(2)
	if err != nil {
		return nil, err
	}
	st.Port, st.Port2 = ports[0], ports[1]
	proj := filepath.Join(m.dir("appwrite"), "appwrite")
	if err := os.MkdirAll(proj, 0o750); err != nil {
		return nil, err
	}
	step(out, "Running Appwrite %s's installer", AppwriteTag)
	img := "appwrite/appwrite:" + AppwriteTag
	if err := m.sh(ctx, m.dir("appwrite"), out, "docker", "pull", "--quiet", img); err != nil {
		return nil, fmt.Errorf("pull installer: %w", err)
	}
	args := []string{"run", "--rm", "--volume", "/var/run/docker.sock:/var/run/docker.sock", "--volume", proj + ":/usr/src/code/appwrite:rw",
		"--entrypoint=install", img,
		fmt.Sprintf("--http-port=127.0.0.1:%d", st.Port), fmt.Sprintf("--https-port=127.0.0.1:%d", st.Port2),
		"--interactive=N", "--no-start=true", "--domain=" + st.Domain}
	if err := m.sh(ctx, proj, out, "docker", args...); err != nil {
		return nil, fmt.Errorf("Appwrite installer: %w", err)
	}
	envPath := filepath.Join(proj, ".env")
	if !exists(envPath) {
		return nil, errors.New("the Appwrite installer wrote no .env")
	}
	// TLS ends at the web stack; only the admin's email may create console accounts.
	if err := setEnv(envPath, map[string]string{
		"_APP_DOMAIN": st.Domain, "_APP_DOMAIN_TARGET": st.Domain, "_APP_OPTIONS_FORCE_HTTPS": "disabled",
		"_APP_CONSOLE_WHITELIST_EMAILS": a.Email, "_APP_SYSTEM_SECURITY_EMAIL_ADDRESS": a.Email,
	}); err != nil {
		return nil, err
	}
	step(out, "Starting Appwrite (this takes a while)")
	if err := m.compose(ctx, proj, out, "up", "-d", "--quiet-pull", "--remove-orphans"); err != nil {
		return nil, fmt.Errorf("start: %w", err)
	}
	if err := m.proxy(ctx, st, out); err != nil {
		return nil, err
	}
	return &Result{URL: "https://" + st.Domain, Logins: map[string]string{"Console sign-up email": a.Email},
		Note: "Open the console now and sign up with " + a.Email + " to own it; other emails cannot create console accounts."}, nil
}

// ---------------------------------------------------------------- BigBlueButton

func (m *Manager) bbb(ctx context.Context, st *State, a InstallArgs, out io.Writer) (*Result, error) {
	script := filepath.Join(m.dir("bigbluebutton"), "bbb-install.sh")
	u := "https://raw.githubusercontent.com/bigbluebutton/bbb-install/" + BBBCommit + "/bbb-install.sh"
	step(out, "Downloading bbb-install.sh (pinned to %s)", BBBCommit[:10])
	if err := m.download(ctx, u, script, BBBScriptSHA); err != nil {
		return nil, err
	}
	step(out, "Running bbb-install.sh -v %s -s %s -e %s -g (20 to 40 minutes)", BBBVersion, st.Domain, a.Email)
	if err := m.sh(ctx, m.dir("bigbluebutton"), out, "bash", script, "-v", BBBVersion, "-s", st.Domain, "-e", a.Email, "-g"); err != nil {
		return nil, fmt.Errorf("bbb-install.sh failed (its output above says why): %w", err)
	}
	step(out, "Creating the Greenlight administrator")
	var b bytes.Buffer
	err := m.run().Run(ctx, stack.Cmd{Name: "docker", Args: []string{"exec", "greenlight-v3", "bundle", "exec", "rake",
		"admin:create[Administrator," + a.Email + "," + a.Password + "]"}}, &b)
	if err != nil {
		return nil, fmt.Errorf("Greenlight admin: %s", strings.TrimSpace(b.String()))
	}
	return &Result{URL: "https://" + st.Domain, Logins: map[string]string{"Greenlight admin": a.Email, "Greenlight password": a.Password},
		Note: "BigBlueButton manages its own certificates, firewall and updates (re-run bbb-install.sh with the same version to upgrade)."}, nil
}

func (m *Manager) download(ctx context.Context, u, path, sum string) error {
	c := m.HTTP
	if c == nil {
		c = &http.Client{Timeout: 2 * time.Minute}
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("%s: HTTP %d", u, res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return err
	}
	h := sha256.Sum256(b)
	if got := hex.EncodeToString(h[:]); got != sum {
		return fmt.Errorf("bbb-install.sh does not match the pinned checksum (got %s); not running it", got[:12])
	}
	return os.WriteFile(path, b, 0o700)
}

// ---------------------------------------------------------------- manage

func (m *Manager) projectDir(id string) string {
	switch id {
	case "mailcow":
		return filepath.Join(m.dir(id), "mailcow-dockerized")
	case "supabase":
		return filepath.Join(m.dir(id), "supabase")
	case "appwrite":
		return filepath.Join(m.dir(id), "appwrite")
	}
	return m.dir(id)
}

// Action starts, stops or restarts a platform.
func (m *Manager) Action(ctx context.Context, id, action string, out io.Writer) error {
	st, err := m.state(id)
	if err != nil {
		return err
	}
	if action != "start" && action != "stop" && action != "restart" {
		return errors.New("action must be start, stop or restart")
	}
	unlock, err := m.lock(id)
	if err != nil {
		return err
	}
	defer unlock()
	if st.ID == "bigbluebutton" {
		return m.sh(ctx, "/", out, "bbb-conf", "--"+action)
	}
	switch action {
	case "start":
		return m.compose(ctx, m.projectDir(id), out, "up", "-d")
	case "stop":
		return m.compose(ctx, m.projectDir(id), out, "stop")
	}
	return m.compose(ctx, m.projectDir(id), out, "restart")
}

// Status reports each container of a platform (docker compose ps).
func (m *Manager) Status(ctx context.Context, id string) (string, error) {
	if _, err := m.state(id); err != nil {
		return "", err
	}
	if id == "bigbluebutton" {
		return m.quiet(ctx, "/", "bbb-conf", "--status")
	}
	return m.quiet(ctx, m.projectDir(id), "docker", "compose", "ps", "--format", "table {{.Service}}\t{{.State}}\t{{.Status}}")
}

// Remove stops a platform and takes its domain down. keepData moves the
// folder (data included) to <dir>/.removed/; otherwise volumes are deleted
// too. BigBlueButton cannot be removed this way: it owns the server.
func (m *Manager) Remove(ctx context.Context, id string, keepData bool, out io.Writer) (string, error) {
	st, err := m.state(id)
	if err != nil {
		return "", err
	}
	if id == "bigbluebutton" {
		return "", errors.New("BigBlueButton took over this server; reinstall the server to remove it")
	}
	unlock, err := m.lock(id)
	if err != nil {
		return "", err
	}
	defer unlock()
	return m.teardown(ctx, st, keepData, out), nil
}

func (m *Manager) teardown(ctx context.Context, st *State, keepData bool, out io.Writer) string {
	if m.Front != nil {
		_ = m.Front.RemoveDomain(ctx, "platform-"+st.ID, out)
	}
	proj := m.projectDir(st.ID)
	if exists(filepath.Join(proj, "docker-compose.yml")) {
		step(out, "Stopping containers")
		args := []string{"down", "--remove-orphans"}
		if !keepData {
			args = append(args, "--volumes")
		}
		if err := m.compose(ctx, proj, out, args...); err != nil {
			fmt.Fprintln(out, "docker compose down:", err)
		}
	}
	if keepData {
		dst := filepath.Join(m.Dir, ".removed", fmt.Sprintf("%s-%s", st.ID, time.Now().UTC().Format("20060102T150405Z")))
		_ = os.MkdirAll(filepath.Dir(dst), 0o750)
		if err := os.Rename(m.dir(st.ID), dst); err == nil {
			step(out, "Kept the files in %s", dst)
			return dst
		}
	}
	_ = os.RemoveAll(m.dir(st.ID))
	return ""
}
