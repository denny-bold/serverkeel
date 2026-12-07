// Package apps installs and runs App Store apps from signed recipes.
//
// Each instance lives in <dir>/<instance>/: the recipe's compose file, a .env
// with its values (0600), the signed recipe it came from, and the app's data
// in relative folders, so one folder is one app and one backup. Docker
// Compose runs it as project fleet-<instance>; web apps listen on a free
// 127.0.0.1 port and the host's Caddy serves them on their domain through a
// fleet.d fragment. Nothing here runs a shell: every command is an argv list,
// and values reach containers only through the .env file.
package apps

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/caddy"
	"github.com/denny-bold/fleet-console/protocol/catalog"
)

const (
	ResticImage = "restic/restic:0.18.1"
	PortMin     = 20000
	PortMax     = 29999
)

var (
	instanceRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)
	domainRe   = regexp.MustCompile(`^(?i)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	snapshotRe = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

	ErrExists   = errors.New("instance_exists")
	ErrNotFound = errors.New("instance_not_found")
)

// Runner runs a program and streams its combined output. Tests replace it.
type Runner interface {
	Run(ctx context.Context, dir string, out io.Writer, name string, args ...string) error
}

type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, dir string, out io.Writer, name string, args ...string) error {
	c := exec.CommandContext(ctx, name, args...)
	c.Dir = dir
	c.Stdout, c.Stderr = out, out
	c.Env = append(os.Environ(), "COMPOSE_ANSI=never", "DOCKER_CLI_HINTS=false")
	c.WaitDelay = 10 * time.Second
	return c.Run()
}

type Manager struct {
	Dir      string                          // /opt/fleet-apps
	Pub      ed25519.PublicKey               // vendor key
	Dev      bool                            // dev_mode: unsigned recipes allowed when Pub is nil
	Caddy    *caddy.Monitor                  // finds the host Caddy for domains
	Front    Front                           // the web stack's server when it is not Caddy
	Run      Runner                          // nil = ExecRunner
	Docker   string                          // "docker"
	HTTP     *http.Client                    // health checks
	Now      func() time.Time                // tests
	Wait     time.Duration                   // how long to wait for a web app to answer; 0 = 4 minutes
	DevDir   string                          // tests; "" = /dev/dri
	PullWait func(attempt int) time.Duration // tests; nil = 30s, 60s, 120s
	mu       sync.Mutex
	locks    map[string]*sync.Mutex
}

// State is what the agent remembers about an instance (state.json).
type State struct {
	Instance  string `json:"instance"`
	App       string `json:"app"`
	Version   string `json:"version"`
	Domain    string `json:"domain,omitempty"`
	Port      int    `json:"port,omitempty"`
	Web       bool   `json:"web"`
	Health    string `json:"health,omitempty"`
	Installed int64  `json:"installed"`
	Updated   int64  `json:"updated,omitempty"`
	GPU       bool   `json:"gpu,omitempty"` // compose.gpu.yml gives the recipe's gpu services /dev/dri
}

func (m *Manager) runner() Runner {
	if m.Run == nil {
		return ExecRunner{}
	}
	return m.Run
}

func (m *Manager) docker() string {
	if m.Docker == "" {
		return "docker"
	}
	return m.Docker
}

// verify checks a recipe's signature. Without a vendor key only dev_mode
// agents accept recipes at all.
func (m *Manager) verify(recipe []byte, sig string) (*catalog.Recipe, error) {
	if m.Pub == nil && !m.Dev {
		return nil, errors.New("this agent has no vendor key, so it cannot check recipes")
	}
	return catalog.VerifyRecipe(m.Pub, recipe, sig)
}

func (m *Manager) now() time.Time {
	if m.Now == nil {
		return time.Now()
	}
	return m.Now()
}

func (m *Manager) lock(instance string) func() {
	m.mu.Lock()
	if m.locks == nil {
		m.locks = map[string]*sync.Mutex{}
	}
	l := m.locks[instance]
	if l == nil {
		l = &sync.Mutex{}
		m.locks[instance] = l
	}
	m.mu.Unlock()
	l.Lock()
	return l.Unlock
}

func (m *Manager) dir(instance string) string { return filepath.Join(m.Dir, instance) }

func (m *Manager) compose(ctx context.Context, instance string, out io.Writer, args ...string) error {
	a := []string{"compose", "-p", "fleet-" + instance, "--project-directory", m.dir(instance), "-f", filepath.Join(m.dir(instance), "compose.yml")}
	if _, err := os.Stat(filepath.Join(m.dir(instance), gpuFile)); err == nil {
		a = append(a, "-f", filepath.Join(m.dir(instance), gpuFile))
	}
	a = append(a, args...)
	return m.runner().Run(ctx, m.dir(instance), out, m.docker(), a...)
}

// tee keeps the tail of what a command printed, to explain its failure.
type tee struct {
	w   io.Writer
	buf []byte
}

func (t *tee) Write(p []byte) (int, error) {
	t.buf = append(t.buf, p...)
	if len(t.buf) > 8192 {
		t.buf = t.buf[len(t.buf)-8192:]
	}
	return t.w.Write(p)
}

// ErrRateLimited: the registry (usually Docker Hub) refused more pulls for now.
var ErrRateLimited = errors.New("the image registry is limiting downloads from this server's address (Docker Hub allows about 100 pulls per 6 hours without an account); try again later, or sign in on the server with `docker login`")

// pull downloads the app's images, waiting and retrying when the registry rate-limits.
func (m *Manager) pull(ctx context.Context, instance string, out io.Writer) error {
	err := m.retryPull(ctx, out, func(w io.Writer) error { return m.compose(ctx, instance, w, "pull", "--quiet") })
	if errors.Is(err, ErrRateLimited) && m.haveImages(ctx, instance) {
		// The registry said no, but every image is already here (an earlier
		// install, or loaded by hand): carry on with those.
		step(out, "Using the images already on this server")
		return nil
	}
	return err
}

func (m *Manager) haveImages(ctx context.Context, instance string) bool {
	var b bytes.Buffer
	if m.compose(ctx, instance, &b, "config", "--images") != nil {
		return false
	}
	n := 0
	for _, img := range strings.Fields(b.String()) {
		if m.runner().Run(ctx, "/", io.Discard, m.docker(), "image", "inspect", "--format", "{{.Id}}", img) != nil {
			return false
		}
		n++
	}
	return n > 0
}

// pullImage makes sure one helper image (restic) is here before it is run.
func (m *Manager) pullImage(ctx context.Context, image string, out io.Writer) error {
	var b bytes.Buffer
	if m.runner().Run(ctx, "/", &b, m.docker(), "image", "inspect", "--format", "{{.Id}}", image) == nil {
		return nil
	}
	return m.retryPull(ctx, out, func(w io.Writer) error { return m.runner().Run(ctx, "/", w, m.docker(), "pull", "--quiet", image) })
}

func (m *Manager) retryPull(ctx context.Context, out io.Writer, run func(io.Writer) error) error {
	var err error
	for attempt := 0; attempt < 4; attempt++ {
		t := &tee{w: out}
		if err = run(t); err == nil {
			return nil
		}
		low := strings.ToLower(string(t.buf))
		if !strings.Contains(low, "429") && !strings.Contains(low, "toomanyrequests") && !strings.Contains(low, "rate limit") {
			return err
		}
		if attempt == 3 {
			return ErrRateLimited
		}
		wait := m.pullWait(attempt)
		step(out, "The registry is rate-limiting pulls; trying again in %s", wait)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	return err
}

func (m *Manager) pullWait(attempt int) time.Duration {
	if m.PullWait != nil {
		return m.PullWait(attempt)
	}
	return time.Duration(30<<attempt) * time.Second // 30s, 60s, 120s
}

func step(out io.Writer, f string, a ...any) { fmt.Fprintf(out, "→ "+f+"\n", a...) }

// ---------------------------------------------------------------- install

type InstallArgs struct {
	Instance string
	Recipe   []byte
	Sig      string
	Env      map[string]string // inputs, secrets, derived values from the panel
	Domain   string
	PublicIP string
	Elevated bool // the admin accepted the recipe's extra access (recipe.Elevated)
	GPU      bool // give the recipe's gpu services the server's /dev/dri
}

// Front puts app domains on the web stack's front server (Nginx, Apache or
// OpenLiteSpeed); with Caddy the app writes its own Caddy fragment.
type Front interface {
	FrontReady() bool
	ProxyDomain(ctx context.Context, name, domain string, port int, authHash string, out io.Writer) error
	RemoveDomain(ctx context.Context, name string, out io.Writer) error
}

func (m *Manager) front() Front {
	if m.Front != nil && m.Front.FrontReady() {
		return m.Front
	}
	return nil
}

// ErrNeedsConsent: the recipe asks for access beyond the sandbox and the
// admin has not accepted it.
var ErrNeedsConsent = errors.New("this app needs extra access (shown in the console) that was not accepted")

// Install sets the app up and starts it. A failed install removes what it
// created (containers, fragment, folder) so it can be tried again.
func (m *Manager) Install(ctx context.Context, a InstallArgs, out io.Writer) (st *State, err error) {
	if !instanceRe.MatchString(a.Instance) {
		return nil, fmt.Errorf("bad instance name %q", a.Instance)
	}
	if a.Domain != "" && !domainRe.MatchString(a.Domain) {
		return nil, fmt.Errorf("bad domain %q", a.Domain)
	}
	r, err := m.verify(a.Recipe, a.Sig)
	if err == nil && len(r.Elevated) > 0 && !a.Elevated {
		return nil, ErrNeedsConsent
	}
	if err != nil {
		return nil, fmt.Errorf("recipe: %w", err)
	}
	if r.RequiresDomain && a.Domain == "" {
		return nil, fmt.Errorf("%s needs a domain", r.Name)
	}
	if r.Web == nil && a.Domain != "" {
		return nil, fmt.Errorf("%s has no web interface to put on a domain", r.Name)
	}
	if a.GPU && len(r.GPU) == 0 {
		return nil, fmt.Errorf("%s can't use a GPU", r.Name)
	}
	unlock := m.lock(a.Instance)
	defer unlock()

	if err := m.dockerReady(ctx); err != nil {
		return nil, err
	}
	var hc *caddy.Server
	fr := m.front()
	if a.Domain != "" && fr == nil {
		if m.Caddy != nil {
			hc = m.Caddy.HostCaddy()
		}
		if hc == nil {
			return nil, fmt.Errorf("%w: a domain needs Caddy running on this server itself (install the web stack first, or install without a domain)", caddy.ErrNoHostCaddy)
		}
	}
	dir := m.dir(a.Instance)
	if _, err := os.Stat(dir); err == nil {
		return nil, ErrExists
	}
	port := 0
	// Web apps get the port Caddy proxies to; databases and other local
	// services publish ${APP_PORT} on 127.0.0.1 too.
	if r.Web != nil || strings.Contains(r.Compose, "${APP_PORT}") {
		if port, err = m.freePort(); err != nil {
			return nil, err
		}
	}
	env, err := m.env(r, a, port)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(m.Dir, 0o755); err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, 0o750); err != nil {
		return nil, err
	}
	created := true
	defer func() {
		if err != nil && created {
			step(out, "Install failed; cleaning up")
			_ = m.compose(context.WithoutCancel(ctx), a.Instance, io.Discard, "down", "--remove-orphans", "--timeout", "10")
			if hc != nil {
				_, _ = hc.RemoveFragment(context.WithoutCancel(ctx), "app-"+a.Instance)
			}
			if fr != nil && a.Domain != "" {
				_ = fr.RemoveDomain(context.WithoutCancel(ctx), "app-"+a.Instance, io.Discard)
			}
			_ = os.RemoveAll(dir)
		}
	}()

	step(out, "Writing %s files", r.Name)
	if err = m.writeFiles(r, dir, env, a.Recipe, a.Sig); err != nil {
		return nil, err
	}
	if a.GPU {
		if err = m.writeGPU(r, dir, out); err != nil {
			return nil, err
		}
	}
	st = &State{Instance: a.Instance, App: r.ID, Version: r.Version, Domain: a.Domain, Port: port, Web: r.Web != nil, Installed: m.now().Unix(), GPU: a.GPU}
	if r.Web != nil {
		st.Health = r.Web.Health
	}
	if err = writeJSON(filepath.Join(dir, "state.json"), st); err != nil {
		return nil, err
	}

	step(out, "Pulling images: %s", strings.Join(r.Images, ", "))
	if err = m.pull(ctx, a.Instance, out); err != nil {
		return nil, fmt.Errorf("pull images: %w", err)
	}
	for _, h := range r.Hooks.BeforeUp {
		if err = m.hook(ctx, a.Instance, h, env, true, out); err != nil {
			return nil, err
		}
	}
	step(out, "Starting containers")
	if err = m.compose(ctx, a.Instance, out, "up", "-d", "--remove-orphans", "--quiet-pull"); err != nil {
		return nil, fmt.Errorf("start: %w", err)
	}
	for _, h := range r.Hooks.AfterUp {
		if err = m.hook(ctx, a.Instance, h, env, false, out); err != nil {
			// A setup step usually fails because a container never came up:
			// say which one and show why before cleaning up.
			if bad := m.crashing(ctx, a.Instance); bad != "" {
				step(out, "Last log lines:")
				_ = m.compose(ctx, a.Instance, out, "logs", "--no-color", "--tail", "25")
				err = fmt.Errorf("%s does not start: %s", r.Name, bad)
			}
			return nil, err
		}
	}
	if hc != nil {
		step(out, "Serving %s through Caddy", a.Domain)
		if msg, ferr := hc.PutFragment(ctx, "app-"+a.Instance, fragment(a.Domain, port, env["BASIC_AUTH_HASH"], hc.Version)); ferr != nil {
			err = fmt.Errorf("caddy: %v %s", ferr, msg)
			return nil, err
		}
		go m.Caddy.Rescan(context.WithoutCancel(ctx))
	}
	if fr != nil && a.Domain != "" {
		if err = fr.ProxyDomain(ctx, "app-"+a.Instance, a.Domain, port, env["BASIC_AUTH_HASH"], out); err != nil {
			return nil, err
		}
	}
	if r.Web != nil {
		step(out, "Waiting for %s to answer", r.Name)
		if m.waitHealthy(ctx, port, st.Health, m.wait()) {
			step(out, "%s is up", r.Name)
		} else if bad := m.crashing(ctx, a.Instance); bad != "" {
			step(out, "Last log lines:")
			_ = m.compose(ctx, a.Instance, out, "logs", "--no-color", "--tail", "25")
			err = fmt.Errorf("%s does not start: %s", r.Name, bad)
			return nil, err
		} else {
			step(out, "%s is still starting; it keeps going in the background", r.Name)
		}
	}
	return st, nil
}

func (m *Manager) dockerReady(ctx context.Context) error {
	var b bytes.Buffer
	if err := m.runner().Run(ctx, "/", &b, m.docker(), "compose", "version", "--short"); err != nil {
		return errors.New("docker_missing: Docker with the compose plugin is needed for apps on this server")
	}
	return nil
}

// env builds the .env values: recipe values from the panel plus system ones.
func (m *Manager) env(r *catalog.Recipe, a InstallArgs, port int) (map[string]string, error) {
	env := map[string]string{}
	allowed := r.Declared()
	for k, v := range a.Env {
		if !allowed[k] {
			return nil, fmt.Errorf("unexpected value %s", k)
		}
		env[k] = v
	}
	for _, s := range r.Secrets {
		if env[s.Key] == "" {
			return nil, fmt.Errorf("missing secret %s", s.Key)
		}
	}
	for _, d := range r.Derived {
		if env[d.Key] == "" {
			return nil, fmt.Errorf("missing value %s", d.Key)
		}
	}
	if r.Web != nil && r.Web.BasicAuth && (env["BASIC_AUTH_PASSWORD"] == "" || env["BASIC_AUTH_HASH"] == "") {
		return nil, errors.New("missing basic auth values")
	}
	for _, in := range r.Inputs {
		if _, ok := env[in.Key]; !ok {
			env[in.Key] = in.Default
		}
		if in.Required && env[in.Key] == "" {
			return nil, fmt.Errorf("%s is required", in.Label)
		}
		if in.Type == "select" && env[in.Key] != "" && !contains(in.Options, env[in.Key]) {
			return nil, fmt.Errorf("%s: not one of the options", in.Label)
		}
	}
	scheme, domain, url := "http", "127.0.0.1", fmt.Sprintf("http://127.0.0.1:%d", port)
	if a.Domain != "" {
		scheme, domain, url = "https", strings.ToLower(a.Domain), "https://"+strings.ToLower(a.Domain)
	}
	ip := a.PublicIP
	if net.ParseIP(ip) == nil {
		ip = "127.0.0.1"
	}
	env["APP_NAME"], env["APP_DOMAIN"], env["APP_URL"], env["APP_SCHEME"] = a.Instance, domain, url, scheme
	env["APP_PORT"], env["APP_TZ"], env["APP_PUBLIC_IP"] = strconv.Itoa(port), timezone(), ip
	for k, v := range env {
		if len(v) > 4096 || strings.ContainsAny(v, "\n\r\x00'") {
			return nil, fmt.Errorf("value for %s has characters that are not allowed", k)
		}
	}
	return env, nil
}

func (m *Manager) writeFiles(r *catalog.Recipe, dir string, env map[string]string, recipe []byte, sig string) error {
	if err := os.WriteFile(filepath.Join(dir, "compose.yml"), []byte(r.Compose), 0o640); err != nil {
		return err
	}
	if err := writeEnv(filepath.Join(dir, ".env"), env); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "recipe.json"), recipe, 0o640); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "recipe.sig"), []byte(sig), 0o640); err != nil {
		return err
	}
	for _, d := range r.Dirs {
		p, err := inside(dir, d.Path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(p, 0o755); err != nil {
			return err
		}
		if d.UID != 0 || d.GID != 0 {
			if err := os.Chown(p, d.UID, d.GID); err != nil {
				return err
			}
		}
	}
	for _, f := range r.Files {
		p, err := inside(dir, f.Path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		content := f.Content
		if f.Template {
			content = fill(content, env)
		}
		mode := os.FileMode(0o644)
		if f.Mode != "" {
			v, _ := strconv.ParseUint(f.Mode, 8, 32)
			mode = os.FileMode(v)
		}
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			return err
		}
		if err := os.Chmod(p, mode); err != nil {
			return err
		}
		if f.UID != 0 || f.GID != 0 {
			if err := os.Chown(p, f.UID, f.GID); err != nil {
				return err
			}
		}
	}
	return nil
}

// hook runs one recipe step: a one-off container (run) or a command in a
// running one (exec). Values go in as separate argv entries, never a shell.
func (m *Manager) hook(ctx context.Context, instance string, h catalog.Hook, env map[string]string, before bool, out io.Writer) error {
	args := []string{h.Via}
	if h.Via == "run" {
		args = append(args, "--rm", "-T")
		if before {
			args = append(args, "--no-deps")
		}
	} else {
		args = append(args, "-T")
	}
	if h.User != "" {
		args = append(args, "--user", fill(h.User, env))
	}
	for _, a := range h.Run {
		args = append(args, fill(a, env))
	}
	step(out, "Setting up %s (%s)", h.Run[0], h.Run[1])
	tries := max(1, h.Retries)
	var last bytes.Buffer
	for i := 0; i < tries; i++ {
		last.Reset()
		err := m.compose(ctx, instance, &last, args...)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if i < tries-1 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(max(1, h.DelayS)) * time.Second):
			}
		}
	}
	tail := strings.TrimSpace(last.String())
	if len(tail) > 1500 {
		tail = tail[len(tail)-1500:]
	}
	fmt.Fprintln(out, redact(tail, env))
	return fmt.Errorf("setup step %s %s failed", h.Run[0], h.Run[1])
}

// redact hides secret values if a failing tool echoes them back.
func redact(s string, env map[string]string) string {
	for k, v := range env {
		if len(v) >= 8 && !strings.HasPrefix(k, "APP_") {
			s = strings.ReplaceAll(s, v, "••••")
		}
	}
	return s
}

func fragment(domain string, port int, basicHash, caddyVersion string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# Fleet Console app. Changes here are replaced on the next update.\n%s {\n", domain)
	if basicHash != "" {
		directive := "basic_auth"
		if old(caddyVersion) {
			directive = "basicauth"
		}
		fmt.Fprintf(&b, "\t%s {\n\t\tfleet %s\n\t}\n", directive, basicHash)
	}
	fmt.Fprintf(&b, "\treverse_proxy 127.0.0.1:%d\n}\n", port)
	return []byte(b.String())
}

// old reports Caddy versions before 2.8, which spell it "basicauth".
func old(v string) bool {
	m := regexp.MustCompile(`v?2\.(\d+)`).FindStringSubmatch(v)
	if m == nil {
		return false
	}
	n, _ := strconv.Atoi(m[1])
	return n < 8
}

func (m *Manager) wait() time.Duration {
	if m.Wait == 0 {
		return 4 * time.Minute
	}
	return m.Wait
}

func (m *Manager) waitHealthy(ctx context.Context, port int, path string, limit time.Duration) bool {
	c := m.HTTP
	if c == nil {
		c = &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if path == "" {
		path = "/"
	}
	deadline := time.Now().Add(limit)
	for first := true; first || time.Now().Before(deadline); first = false {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", port, path), nil)
		if res, err := c.Do(req); err == nil {
			res.Body.Close()
			if res.StatusCode < 500 {
				return true
			}
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(min(3*time.Second, limit)):
		}
	}
	return false
}

func (m *Manager) freePort() (int, error) {
	used := map[int]bool{}
	for _, s := range m.states() {
		used[s.Port] = true
	}
	for p := PortMin; p <= PortMax; p++ {
		if used[p] {
			continue
		}
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			continue
		}
		l.Close()
		return p, nil
	}
	return 0, errors.New("no free local port")
}

func (m *Manager) states() []State {
	var out []State
	entries, _ := os.ReadDir(m.Dir)
	for _, e := range entries {
		if !e.IsDir() || !instanceRe.MatchString(e.Name()) {
			continue
		}
		var s State
		if b, err := os.ReadFile(filepath.Join(m.Dir, e.Name(), "state.json")); err == nil && json.Unmarshal(b, &s) == nil {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Instance < out[j].Instance })
	return out
}

func (m *Manager) state(instance string) (*State, error) {
	if !instanceRe.MatchString(instance) {
		return nil, ErrNotFound
	}
	var s State
	b, err := os.ReadFile(filepath.Join(m.dir(instance), "state.json"))
	if err != nil {
		return nil, ErrNotFound
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// ---------------------------------------------------------------- status

type Container struct {
	Service string `json:"service"`
	State   string `json:"state"`
	Health  string `json:"health,omitempty"`
	Status  string `json:"status"`
}

type Status struct {
	State
	Status     string      `json:"status"` // running | partial | stopped | unknown
	Containers []Container `json:"containers"`
	DiskBytes  int64       `json:"disk_bytes"`
}

func (m *Manager) Status(ctx context.Context, only string) ([]Status, error) {
	var out []Status
	for _, s := range m.states() {
		if only != "" && s.Instance != only {
			continue
		}
		st := Status{State: s, Status: "unknown", Containers: []Container{}}
		var b bytes.Buffer
		if err := m.compose(ctx, s.Instance, &b, "ps", "-a", "--format", "json"); err == nil {
			st.Containers = parsePS(b.Bytes())
			up, total := 0, 0
			for _, c := range st.Containers {
				total++
				if c.State == "running" {
					up++
				}
			}
			switch {
			case total == 0 || up == 0:
				st.Status = "stopped"
			case up == total:
				st.Status = "running"
			default:
				st.Status = "partial"
			}
		}
		st.DiskBytes = dirSize(m.dir(s.Instance), 2*time.Second)
		out = append(out, st)
	}
	return out, nil
}

// crashing names containers that keep restarting or stopped with an error
// ("" when none). One-shot services that exit 0 are fine.
func (m *Manager) crashing(ctx context.Context, instance string) string {
	var b bytes.Buffer
	if err := m.compose(ctx, instance, &b, "ps", "-a", "--format", "json"); err != nil {
		return ""
	}
	var bad []string
	for _, c := range parsePS(b.Bytes()) {
		if c.State == "restarting" || c.State == "dead" || (c.State == "exited" && !strings.HasPrefix(c.Status, "Exited (0)")) {
			bad = append(bad, fmt.Sprintf("%s is %s", c.Service, strings.ToLower(c.Status)))
		}
	}
	return strings.Join(bad, ", ")
}

// parsePS reads `docker compose ps --format json`: one object per line on
// current Compose, a JSON array on older ones.
func parsePS(b []byte) []Container {
	type row struct {
		Service, State, Health, Status string
	}
	var rows []row
	t := bytes.TrimSpace(b)
	if bytes.HasPrefix(t, []byte("[")) {
		_ = json.Unmarshal(t, &rows)
	} else {
		for _, l := range bytes.Split(t, []byte("\n")) {
			var r row
			if json.Unmarshal(l, &r) == nil && r.Service != "" {
				rows = append(rows, r)
			}
		}
	}
	out := []Container{}
	for _, r := range rows {
		out = append(out, Container{Service: r.Service, State: r.State, Health: r.Health, Status: r.Status})
	}
	return out
}

func dirSize(dir string, budget time.Duration) int64 {
	var n int64
	stop := time.Now().Add(budget)
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if time.Now().After(stop) {
			return fs.SkipAll
		}
		if !d.IsDir() {
			if i, err := d.Info(); err == nil {
				n += i.Size()
			}
		}
		return nil
	})
	return n
}

// ---------------------------------------------------------------- control

func (m *Manager) Control(ctx context.Context, instance, action string, out io.Writer) error {
	if _, err := m.state(instance); err != nil {
		return err
	}
	unlock := m.lock(instance)
	defer unlock()
	switch action {
	case "start":
		return m.compose(ctx, instance, out, "up", "-d", "--remove-orphans", "--quiet-pull")
	case "stop":
		return m.compose(ctx, instance, out, "stop", "--timeout", "30")
	case "restart":
		return m.compose(ctx, instance, out, "restart", "--timeout", "30")
	}
	return fmt.Errorf("unknown action %q", action)
}

func (m *Manager) Logs(ctx context.Context, instance string, tail int, out io.Writer) error {
	if _, err := m.state(instance); err != nil {
		return err
	}
	if tail <= 0 || tail > 2000 {
		tail = 300
	}
	return m.compose(ctx, instance, out, "logs", "--no-color", "--timestamps", "--tail", strconv.Itoa(tail))
}

// Update moves an instance to a newer signed recipe of the same app. Values
// already in .env stay; values the new recipe needs come from the panel.
func (m *Manager) Update(ctx context.Context, instance string, recipe []byte, sig string, newEnv map[string]string, elevated bool, out io.Writer) (*State, error) {
	st, err := m.state(instance)
	if err != nil {
		return nil, err
	}
	r, err := m.verify(recipe, sig)
	if err == nil && len(r.Elevated) > 0 && !elevated {
		return nil, ErrNeedsConsent
	}
	if err != nil {
		return nil, fmt.Errorf("recipe: %w", err)
	}
	if r.ID != st.App {
		return nil, fmt.Errorf("this instance runs %s, not %s", st.App, r.ID)
	}
	unlock := m.lock(instance)
	defer unlock()
	dir := m.dir(instance)
	env, err := readEnv(filepath.Join(dir, ".env"))
	if err != nil {
		return nil, err
	}
	allowed := r.Declared()
	for k, v := range newEnv {
		if !allowed[k] {
			return nil, fmt.Errorf("unexpected value %s", k)
		}
		if _, ok := env[k]; !ok {
			if strings.ContainsAny(v, "\n\r\x00'") || len(v) > 4096 {
				return nil, fmt.Errorf("value for %s has characters that are not allowed", k)
			}
			env[k] = v
		}
	}
	for _, s := range r.Secrets {
		if env[s.Key] == "" {
			return nil, fmt.Errorf("missing secret %s", s.Key)
		}
	}
	prev, _ := os.ReadFile(filepath.Join(dir, "compose.yml"))
	step(out, "Writing %s %s", r.Name, r.Version)
	if err := m.writeFiles(r, dir, env, recipe, sig); err != nil {
		return nil, err
	}
	if st.GPU && len(r.GPU) > 0 {
		if err := m.writeGPU(r, dir, out); err != nil {
			return nil, err
		}
	} else if st.GPU {
		_ = os.Remove(filepath.Join(dir, gpuFile))
		st.GPU = false
	}
	step(out, "Pulling images: %s", strings.Join(r.Images, ", "))
	if err := m.pull(ctx, instance, out); err != nil {
		_ = os.WriteFile(filepath.Join(dir, "compose.yml"), prev, 0o640)
		return nil, fmt.Errorf("pull images: %w", err)
	}
	step(out, "Restarting on the new version")
	if err := m.compose(ctx, instance, out, "up", "-d", "--remove-orphans", "--quiet-pull"); err != nil {
		return nil, fmt.Errorf("start: %w", err)
	}
	st.Version, st.Updated = r.Version, m.now().Unix()
	if r.Web != nil {
		st.Health = r.Web.Health
	}
	if err := writeJSON(filepath.Join(dir, "state.json"), st); err != nil {
		return nil, err
	}
	if st.Web && st.Port > 0 && m.waitHealthy(ctx, st.Port, st.Health, m.wait()) {
		step(out, "%s is up", r.Name)
	}
	return st, nil
}

// Uninstall stops and removes an instance. keepData moves the folder to
// <dir>/.removed/<instance>-<time> instead of deleting it.
func (m *Manager) Uninstall(ctx context.Context, instance string, keepData bool, out io.Writer) (string, error) {
	st, err := m.state(instance)
	if err != nil {
		return "", err
	}
	unlock := m.lock(instance)
	defer unlock()
	step(out, "Stopping and removing containers")
	if err := m.compose(ctx, instance, out, "down", "--remove-orphans", "--timeout", "30"); err != nil {
		return "", fmt.Errorf("stop: %w", err)
	}
	if fr := m.front(); st.Domain != "" && fr != nil {
		step(out, "Removing %s from the web server", st.Domain)
		if err := fr.RemoveDomain(ctx, "app-"+instance, out); err != nil {
			fmt.Fprintln(out, "web server:", err)
		}
	} else if st.Domain != "" && m.Caddy != nil {
		if hc := m.Caddy.HostCaddy(); hc != nil {
			step(out, "Removing %s from Caddy", st.Domain)
			if msg, err := hc.RemoveFragment(ctx, "app-"+instance); err != nil {
				fmt.Fprintln(out, "Caddy:", err, msg)
			}
			go m.Caddy.Rescan(context.WithoutCancel(ctx))
		}
	}
	dir := m.dir(instance)
	if keepData {
		dst := filepath.Join(m.Dir, ".removed", fmt.Sprintf("%s-%s", instance, m.now().UTC().Format("20060102T150405Z")))
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return "", err
		}
		step(out, "Keeping the data in %s", dst)
		return dst, os.Rename(dir, dst)
	}
	step(out, "Deleting %s", dir)
	return "", os.RemoveAll(dir)
}

// ---------------------------------------------------------------- backups

func (m *Manager) repo() (repo, pass string) {
	return filepath.Join(m.Dir, ".backups", "restic"), filepath.Join(m.Dir, ".backups", "restic.pass")
}

// RepoPassword creates the backup repository password on first use and
// returns it (the panel keeps a copy in the vault).
func (m *Manager) RepoPassword() (string, bool, error) {
	_, pass := m.repo()
	if b, err := os.ReadFile(pass); err == nil {
		return strings.TrimSpace(string(b)), false, nil
	}
	if err := os.MkdirAll(filepath.Dir(pass), 0o700); err != nil {
		return "", false, err
	}
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	p := base64.RawURLEncoding.EncodeToString(raw)
	return p, true, os.WriteFile(pass, []byte(p+"\n"), 0o600)
}

func (m *Manager) restic(ctx context.Context, out io.Writer, extra []string, args ...string) error {
	// Pull output stays out of `out`: some callers parse it as JSON.
	if err := m.pullImage(ctx, ResticImage, io.Discard); err != nil {
		return fmt.Errorf("backup tool: %w", err)
	}
	repo, pass := m.repo()
	a := []string{"run", "--rm", "-v", repo + ":/repo", "-v", pass + ":/pass:ro"}
	a = append(a, extra...)
	a = append(a, ResticImage, "-r", "/repo", "--password-file", "/pass")
	a = append(a, args...)
	return m.runner().Run(ctx, "/", out, m.docker(), a...)
}

func (m *Manager) ensureRepo(ctx context.Context, out io.Writer) (created bool, err error) {
	repo, _ := m.repo()
	if _, _, err := m.RepoPassword(); err != nil {
		return false, err
	}
	if _, err := os.Stat(filepath.Join(repo, "config")); err == nil {
		return false, nil
	}
	if err := os.MkdirAll(repo, 0o700); err != nil {
		return false, err
	}
	step(out, "Creating the backup repository")
	return true, m.restic(ctx, out, nil, "init")
}

type Snapshot struct {
	ID    string   `json:"id"`
	Short string   `json:"short_id"`
	Time  string   `json:"time"`
	Tags  []string `json:"tags"`
	Bytes int64    `json:"bytes,omitempty"`
}

// Backup stops the app for the moment it takes to snapshot its folder.
func (m *Manager) Backup(ctx context.Context, instance string, out io.Writer) (*Snapshot, bool, error) {
	if _, err := m.state(instance); err != nil {
		return nil, false, err
	}
	unlock := m.lock(instance)
	defer unlock()
	created, err := m.ensureRepo(ctx, out)
	if err != nil {
		return nil, false, err
	}
	step(out, "Stopping the app for the snapshot")
	if err := m.compose(ctx, instance, out, "stop", "--timeout", "30"); err != nil {
		return nil, created, err
	}
	defer func() {
		step(out, "Starting the app again")
		_ = m.compose(context.WithoutCancel(ctx), instance, out, "start")
	}()
	step(out, "Taking the snapshot")
	var js bytes.Buffer
	err = m.restic(ctx, io.MultiWriter(&js), []string{"-v", m.dir(instance) + ":/data/" + instance + ":ro"},
		"backup", "/data/"+instance, "--tag", instance, "--host", "fleet", "--json")
	if err != nil {
		fmt.Fprintln(out, lastLines(js.String(), 10))
		return nil, created, fmt.Errorf("backup: %w", err)
	}
	snap := &Snapshot{Tags: []string{instance}, Time: m.now().UTC().Format(time.RFC3339)}
	for _, l := range strings.Split(js.String(), "\n") {
		var v struct {
			MessageType     string `json:"message_type"`
			SnapshotID      string `json:"snapshot_id"`
			TotalBytes      int64  `json:"total_bytes_processed"`
			DataAddedPacked int64  `json:"data_added_packed"`
		}
		if json.Unmarshal([]byte(l), &v) == nil && v.MessageType == "summary" {
			snap.ID, snap.Bytes = v.SnapshotID, v.TotalBytes
		}
	}
	if snap.ID == "" {
		return nil, created, errors.New("backup finished without a snapshot id")
	}
	snap.Short = snap.ID[:min(8, len(snap.ID))]
	step(out, "Snapshot %s saved", snap.Short)
	return snap, created, nil
}

func (m *Manager) Snapshots(ctx context.Context, instance string) ([]Snapshot, error) {
	if !instanceRe.MatchString(instance) {
		return nil, ErrNotFound
	}
	repo, _ := m.repo()
	if _, err := os.Stat(filepath.Join(repo, "config")); err != nil {
		return []Snapshot{}, nil
	}
	var b bytes.Buffer
	if err := m.restic(ctx, &b, nil, "snapshots", "--tag", instance, "--json"); err != nil {
		return nil, fmt.Errorf("list snapshots: %s", lastLines(b.String(), 3))
	}
	var snaps []Snapshot
	if err := json.Unmarshal(bytes.TrimSpace(lastJSON(b.Bytes())), &snaps); err != nil {
		return nil, err
	}
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].Time > snaps[j].Time })
	return snaps, nil
}

// Restore puts a snapshot back. The folder it replaces is kept as
// <instance>.pre-restore until the next restore.
func (m *Manager) Restore(ctx context.Context, instance, snapshot string, out io.Writer) error {
	st, err := m.state(instance)
	if err != nil {
		return err
	}
	if !snapshotRe.MatchString(snapshot) {
		return errors.New("bad snapshot id")
	}
	unlock := m.lock(instance)
	defer unlock()
	tmp := filepath.Join(m.Dir, ".restore-"+instance)
	_ = os.RemoveAll(tmp)
	if err := os.MkdirAll(tmp, 0o750); err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	step(out, "Reading snapshot %s", snapshot[:min(8, len(snapshot))])
	if err := m.restic(ctx, out, []string{"-v", tmp + ":/restore"}, "restore", snapshot, "--target", "/restore", "--include", "/data/"+instance); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	src := filepath.Join(tmp, "data", instance)
	if _, err := os.Stat(filepath.Join(src, "compose.yml")); err != nil {
		return errors.New("the snapshot does not hold this app")
	}
	step(out, "Stopping the app")
	if err := m.compose(ctx, instance, out, "down", "--remove-orphans", "--timeout", "30"); err != nil {
		return err
	}
	dir := m.dir(instance)
	prev := filepath.Join(m.Dir, ".pre-restore", instance)
	_ = os.RemoveAll(prev)
	_ = os.MkdirAll(filepath.Dir(prev), 0o750)
	if err := os.Rename(dir, prev); err != nil {
		return err
	}
	if err := os.Rename(src, dir); err != nil {
		_ = os.Rename(prev, dir)
		return err
	}
	// The port and domain stay what they are now, not what they were then.
	_ = writeJSON(filepath.Join(dir, "state.json"), st)
	step(out, "Starting the restored app")
	return m.compose(ctx, instance, out, "up", "-d", "--remove-orphans", "--quiet-pull")
}

// ---------------------------------------------------------------- helpers

func inside(dir, rel string) (string, error) {
	p := filepath.Join(dir, rel)
	if !strings.HasPrefix(p, dir+string(os.PathSeparator)) {
		return "", fmt.Errorf("path %q leaves the app folder", rel)
	}
	return p, nil
}

func fill(s string, env map[string]string) string {
	return regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`).ReplaceAllStringFunc(s, func(v string) string {
		return env[v[2:len(v)-1]]
	})
}

func writeEnv(path string, env map[string]string) error {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("# Written by Fleet Console. Values are single-quoted so Compose takes them literally.\n")
	for _, k := range keys {
		fmt.Fprintf(&b, "%s='%s'\n", k, env[k])
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

func readEnv(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	env := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if ok {
			env[k] = strings.TrimSuffix(strings.TrimPrefix(v, "'"), "'")
		}
	}
	return env, nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o640)
}

func timezone() string {
	if b, err := os.ReadFile("/etc/timezone"); err == nil && strings.TrimSpace(string(b)) != "" {
		return strings.TrimSpace(string(b))
	}
	if l, err := os.Readlink("/etc/localtime"); err == nil {
		if i := strings.Index(l, "zoneinfo/"); i >= 0 {
			return l[i+len("zoneinfo/"):]
		}
	}
	return "UTC"
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func lastLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, "\n")
}

// lastJSON skips anything printed before the JSON (image pull progress).
func lastJSON(b []byte) []byte {
	if i := bytes.IndexAny(b, "[{"); i >= 0 {
		return b[i:]
	}
	return b
}
