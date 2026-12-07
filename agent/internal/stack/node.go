package stack

// Node.js sites: the official Node.js build for each major version lives in
// /opt/fleet-stack/node/<major> (checked against nodejs.org's SHASUMS256);
// each site's code sits in /var/www/<user>/app, runs as the site user under
// a systemd unit (fleet-node-<user>) on a 127.0.0.1 port, and the front
// server proxies its domain to that port.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	nodeRe    = regexp.MustCompile(`^(18|20|22|24|26)$`)
	branchRe  = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,100}$`)
	envKeyRe  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	tokenRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{8,255}$`)
	templates = []string{"payload", "strapi"}
)

const nodePorts, nodePortsEnd = 30000, 30999

// NodeApp is what a Node.js site runs.
type NodeApp struct {
	Version  string `json:"version"` // major
	Repo     string `json:"repo,omitempty"`
	Branch   string `json:"branch,omitempty"`
	Template string `json:"template,omitempty"` // payload | strapi
	Install  string `json:"install,omitempty"`  // commands; empty picks from the lockfile
	Build    string `json:"build,omitempty"`
	Start    string `json:"start,omitempty"`
	Port     int    `json:"port"`
	Commit   string `json:"commit,omitempty"`
	Deployed int64  `json:"deployed,omitempty"`
}

// NodeArgs is what site.create gets for a Node.js site.
type NodeArgs struct {
	Version, Repo, Branch, Token, Template string
	Install, Build, Start                  string
	Env                                    string // KEY=value lines
}

func (s *Stack) nodeDir() string {
	if s.NodeDir != "" {
		return s.NodeDir
	}
	return s.path("/opt/fleet-stack/node")
}

func (s *Stack) nodeMajors() []string {
	m, _ := filepath.Glob(filepath.Join(s.nodeDir(), "*", "bin", "node"))
	out := []string{}
	for _, p := range m {
		v := filepath.Base(filepath.Dir(filepath.Dir(p)))
		if nodeRe.MatchString(v) {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { a, _ := strconv.Atoi(out[i]); b, _ := strconv.Atoi(out[j]); return a < b })
	return out
}

func nodeArch() string {
	if runtime.GOARCH == "arm64" {
		return "arm64"
	}
	return "x64"
}

// installNode puts the newest release of a Node.js major in place, verified
// against the checksum list published next to it.
func (s *Stack) installNode(ctx context.Context, major string, out io.Writer) error {
	base := "https://nodejs.org/dist/latest-v" + major + ".x/"
	sums, err := s.fetch(ctx, base+"SHASUMS256.txt", 1<<20)
	if err != nil {
		return fmt.Errorf("Node.js %s: %w", major, err)
	}
	name, sum := "", ""
	re := regexp.MustCompile(`^([0-9a-f]{64})\s+(node-v[0-9.]+-linux-` + nodeArch() + `\.tar\.xz)$`)
	for _, l := range strings.Split(string(sums), "\n") {
		if m := re.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			sum, name = m[1], m[2]
		}
	}
	if name == "" {
		return fmt.Errorf("Node.js %s has no Linux %s build", major, nodeArch())
	}
	version := strings.TrimSuffix(strings.TrimPrefix(name, "node-"), "-linux-"+nodeArch()+".tar.xz")
	dst := filepath.Join(s.nodeDir(), major)
	if b, err := os.ReadFile(filepath.Join(dst, ".fleet-version")); err == nil && strings.TrimSpace(string(b)) == version {
		step(out, "Node.js %s is up to date", version)
		return nil
	}
	step(out, "Installing Node.js %s", version)
	if err := os.MkdirAll(s.nodeDir(), 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(s.nodeDir(), ".dl-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	tarball := filepath.Join(tmp, name)
	if err := s.download(ctx, base+name, tarball, sum); err != nil {
		return fmt.Errorf("Node.js %s: %w", version, err)
	}
	ex := filepath.Join(tmp, "x")
	_ = os.MkdirAll(ex, 0o755)
	if err := s.sh(ctx, out, "tar", "-xJf", tarball, "-C", ex, "--strip-components=1", "--no-same-owner"); err != nil {
		return fmt.Errorf("unpack Node.js: %w", err)
	}
	_ = os.WriteFile(filepath.Join(ex, ".fleet-version"), []byte(version+"\n"), 0o644)
	old := dst + ".old"
	_ = os.RemoveAll(old)
	if exists(dst) {
		if err := os.Rename(dst, old); err != nil {
			return err
		}
	}
	if err := os.Rename(ex, dst); err != nil {
		_ = os.Rename(old, dst)
		return err
	}
	_ = os.RemoveAll(old)
	// Sites that run this major pick the new release up on restart.
	for _, st := range s.sites() {
		if st.Kind == "node" && st.Node != nil && st.Node.Version == major {
			_ = s.sh(ctx, io.Discard, "systemctl", "try-restart", nodeUnit(st.User))
		}
	}
	return nil
}

func (s *Stack) client(timeout time.Duration) *http.Client {
	if s.HTTP != nil {
		return s.HTTP
	}
	return &http.Client{Timeout: timeout}
}

func (s *Stack) fetch(ctx context.Context, u string, limit int64) ([]byte, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	res, err := s.client(60 * time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("%s: HTTP %d", u, res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, limit))
}

// download saves u to path and checks its SHA-256.
func (s *Stack) download(ctx context.Context, u, path, sum string) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	res, err := s.client(15 * time.Minute).Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("%s: HTTP %d", u, res.StatusCode)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), io.LimitReader(res.Body, 512<<20))
	f.Close()
	if err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != sum {
		return fmt.Errorf("checksum mismatch for %s (got %s)", filepath.Base(path), got[:12])
	}
	return nil
}

// ---------------------------------------------------------------- sites

func nodeUnit(user string) string { return "fleet-node-" + user }

// cmdLine accepts one line of shell for install, build and start commands.
func cmdLine(c string) error {
	if len(c) > 500 || strings.ContainsAny(c, "\n\r\x00") {
		return errors.New("commands are one line, at most 500 characters")
	}
	return nil
}

func (s *Stack) checkNodeArgs(a *SiteArgs) error {
	n := &a.Node
	if !nodeRe.MatchString(n.Version) || !contains(s.nodeMajors(), n.Version) {
		return fmt.Errorf("Node.js %s is not installed here; add it with Install web stack", n.Version)
	}
	switch {
	case n.Repo != "" && n.Template != "":
		return errors.New("a Node.js site comes from a Git repository or a template, not both")
	case n.Repo != "":
		u, err := url.Parse(n.Repo)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.ContainsAny(n.Repo, " \n") {
			return errors.New("the repository must be an https:// Git URL without a password in it (give a token instead)")
		}
		if n.Branch != "" && (!branchRe.MatchString(n.Branch) || strings.HasPrefix(n.Branch, "-")) {
			return fmt.Errorf("bad branch %q", n.Branch)
		}
		if n.Token != "" && !tokenRe.MatchString(n.Token) {
			return errors.New("bad access token")
		}
	case n.Template != "":
		if !contains(templates, n.Template) {
			return fmt.Errorf("template must be one of %s", strings.Join(templates, ", "))
		}
	default:
		return errors.New("a Node.js site needs a Git repository or a template")
	}
	for _, c := range []string{n.Install, n.Build, n.Start} {
		if err := cmdLine(c); err != nil {
			return err
		}
	}
	if _, err := parseEnv(n.Env); err != nil {
		return err
	}
	return nil
}

// parseEnv reads KEY=value lines (blank lines and # comments skipped).
func parseEnv(s string) ([][2]string, error) {
	var out [][2]string
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(strings.TrimSuffix(l, "\r"))
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		k = strings.TrimSpace(strings.TrimPrefix(k, "export "))
		if !ok || !envKeyRe.MatchString(k) {
			return nil, fmt.Errorf("bad environment line %q (use KEY=value)", trunc(l, 40))
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		if strings.ContainsAny(v, "\x00") {
			return nil, fmt.Errorf("bad value for %s", k)
		}
		out = append(out, [2]string{k, v})
	}
	return out, nil
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func (s *Stack) envPath(st *Site) string { return filepath.Join(st.Root, ".fleet", "node.env") }

// writeEnv stores the site's environment for systemd (root:site 0640). The
// port and bind address always come last so they cannot be overridden.
func (s *Stack) writeEnv(ctx context.Context, st *Site, env string) error {
	kv, err := parseEnv(env)
	if err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("# Environment for the Node.js site " + st.User + " (Fleet Console)\nNODE_ENV=production\n")
	for _, p := range kv {
		if p[0] == "PORT" || p[0] == "HOST" || p[0] == "HOSTNAME" {
			continue
		}
		fmt.Fprintf(&b, "%s=%s\n", p[0], systemdEnvQuote(p[1]))
	}
	fmt.Fprintf(&b, "PORT=%d\nHOST=127.0.0.1\nHOSTNAME=127.0.0.1\n", st.Node.Port)
	p := s.envPath(st)
	_ = os.MkdirAll(filepath.Dir(p), 0o750)
	if err := os.WriteFile(p, []byte(b.String()), 0o640); err != nil {
		return err
	}
	_ = s.sh(ctx, io.Discard, "chown", "root:"+st.User, p, filepath.Dir(p))
	_ = os.Chmod(filepath.Dir(p), 0o750)
	return nil
}

// systemdEnvQuote quotes a value for an EnvironmentFile line.
func systemdEnvQuote(v string) string {
	if v != "" && !strings.ContainsAny(v, " \t\"'\\$`#\n") {
		return v
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return `"` + r.Replace(v) + `"`
}

// readEnv returns the user-set lines of the env file (for the panel).
func (s *Stack) readEnv(st *Site) map[string]string {
	out := map[string]string{}
	f, err := os.Open(s.envPath(st))
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok && envKeyRe.MatchString(k) {
			out[k] = strings.Trim(v, `"`)
		}
	}
	return out
}

func (s *Stack) freeNodePort(ctx context.Context) (int, error) {
	used := map[int]bool{}
	for _, st := range s.sites() {
		if st.Node != nil {
			used[st.Node.Port] = true
		}
	}
	for p := nodePorts; p <= nodePortsEnd; p++ {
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
	return 0, errors.New("no free port left for Node.js sites (30000-30999)")
}

// asUser runs argv as the site user in dir, with the site's Node on PATH.
func (s *Stack) asUser(ctx context.Context, st *Site, dir string, env []string, out io.Writer, argv ...string) error {
	nodeBin := filepath.Join(s.nodeDir(), st.Node.Version, "bin")
	base := []string{
		"PATH=" + nodeBin + ":/usr/local/bin:/usr/bin:/bin",
		"HOME=" + filepath.Join(st.Root, "tmp"),
		"npm_config_cache=" + filepath.Join(st.Root, "tmp", ".npm"),
		"npm_config_update_notifier=false",
		"COREPACK_HOME=" + filepath.Join(st.Root, "tmp", ".cache", "corepack"),
		"COREPACK_ENABLE_DOWNLOAD_PROMPT=0",
		"CI=1",
		"GIT_TERMINAL_PROMPT=0",
	}
	args := append([]string{"-u", st.User, "--"}, argv...)
	return s.run().Run(ctx, Cmd{Name: "runuser", Args: args, Env: append(base, env...), Dir: dir}, out)
}

func (s *Stack) appDir(st *Site) string { return filepath.Join(st.Root, "app") }

// gitAuth is the per-command header a token rides in; it is never written
// into the repository's config.
func gitAuth(token string) []string {
	if token == "" {
		return nil
	}
	h := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	return []string{"-c", "http.extraHeader=Authorization: Basic " + h}
}

// setupNode gets the code, builds it and starts the service.
func (s *Stack) setupNode(ctx context.Context, st *Site, a SiteArgs, out io.Writer) error {
	n := a.Node
	port, err := s.freeNodePort(ctx)
	if err != nil {
		return err
	}
	st.Node = &NodeApp{Version: n.Version, Repo: n.Repo, Branch: n.Branch, Template: n.Template, Install: n.Install, Build: n.Build, Start: n.Start, Port: port}
	app := s.appDir(st)
	switch {
	case n.Repo != "":
		if err := os.MkdirAll(app, 0o755); err != nil {
			return err
		}
		_ = s.sh(ctx, io.Discard, "chown", st.User+":"+st.User, app)
		step(out, "Cloning %s%s", n.Repo, map[bool]string{true: " (" + n.Branch + ")", false: ""}[n.Branch != ""])
		argv := append([]string{"git"}, gitAuth(n.Token)...)
		argv = append(argv, "clone", "--depth", "1")
		if n.Branch != "" {
			argv = append(argv, "--branch", n.Branch)
		}
		argv = append(argv, "--", n.Repo, ".")
		if err := s.asUser(ctx, st, app, nil, out, argv...); err != nil {
			return fmt.Errorf("git clone failed (check the URL, branch and token): %w", err)
		}
	default:
		if err := s.fromTemplate(ctx, st, a, out); err != nil {
			return err
		}
	}
	if !exists(filepath.Join(app, "package.json")) {
		return errors.New("the code has no package.json at its top level")
	}
	st.Node.Commit = s.headCommit(ctx, st)
	if err := s.writeEnv(ctx, st, n.Env); err != nil {
		return err
	}
	if err := s.buildNode(ctx, st, out); err != nil {
		return err
	}
	if err := s.writeNodeUnit(ctx, st); err != nil {
		return err
	}
	step(out, "Starting %s on 127.0.0.1:%d", nodeUnit(st.User), port)
	if err := s.sh(ctx, out, "systemctl", "enable", "--now", nodeUnit(st.User)); err != nil {
		return err
	}
	st.Node.Deployed = time.Now().Unix()
	if !s.waitPort(ctx, port, 90*time.Second) {
		step(out, "The app does not answer on port %d yet; recent output:", port)
		s.tailLog(st, out, 20)
	}
	return nil
}

func (s *Stack) headCommit(ctx context.Context, st *Site) string {
	if !exists(filepath.Join(s.appDir(st), ".git")) {
		return ""
	}
	var b bytes.Buffer
	if err := s.asUser(ctx, st, s.appDir(st), nil, &b, "git", "rev-parse", "HEAD"); err != nil {
		return ""
	}
	return strings.TrimSpace(lastLine(b.String()))
}

// fromTemplate creates a new project with the template's own generator, in
// the site's tmp folder (the site root belongs to root), then moves it to app/.
func (s *Stack) fromTemplate(ctx context.Context, st *Site, a SiteArgs, out io.Writer) error {
	work := filepath.Join(st.Root, "tmp", "new")
	_ = os.RemoveAll(work)
	if err := os.MkdirAll(work, 0o700); err != nil {
		return err
	}
	_ = s.sh(ctx, io.Discard, "chown", st.User+":"+st.User, work)
	var argv []string
	switch a.Node.Template {
	case "payload":
		db, conn := "sqlite", "file:./payload.db"
		if a.DBEngine == "postgresql" {
			db, conn = "postgres", fmt.Sprintf("postgres://%s:%s@127.0.0.1:5432/%s", a.DBUser, a.DBPassword, a.DBName)
		}
		step(out, "Creating a Payload project (%s database)", db)
		argv = []string{"npx", "--yes", "create-payload-app@3", "-n", "app", "-t", "blank", "--db", db, "--db-connection-string", conn, "--use-npm"}
		if st.Node.Start == "" {
			st.Node.Start = "npm run start"
		}
	case "strapi":
		step(out, "Creating a Strapi project")
		argv = []string{"npx", "--yes", "create-strapi@5", "app", "--non-interactive", "--skip-cloud", "--no-run", "--use-npm", "--no-example", "--typescript", "--no-git-init"}
		switch a.DBEngine {
		case "postgresql":
			argv = append(argv, "--dbclient=postgres", "--dbhost=127.0.0.1", "--dbport=5432")
		case "mariadb":
			argv = append(argv, "--dbclient=mysql", "--dbhost=127.0.0.1", "--dbport=3306")
		}
		if a.DBEngine != "" {
			argv = append(argv, "--dbname="+a.DBName, "--dbusername="+a.DBUser, "--dbpassword="+a.DBPassword)
		}
		if st.Node.Start == "" {
			st.Node.Start = "npm run start"
		}
	}
	if err := s.asUser(ctx, st, work, nil, out, argv...); err != nil {
		return fmt.Errorf("%s project generator failed: %w", a.Node.Template, err)
	}
	if err := os.Rename(filepath.Join(work, "app"), s.appDir(st)); err != nil {
		return fmt.Errorf("the generator left no project: %w", err)
	}
	_ = os.RemoveAll(work)
	return nil
}

// buildNode installs dependencies and runs the build.
func (s *Stack) buildNode(ctx context.Context, st *Site, out io.Writer) error {
	app := s.appDir(st)
	env := s.envList(st)
	install := st.Node.Install
	if install == "" {
		switch {
		case exists(filepath.Join(app, "pnpm-lock.yaml")):
			install = "corepack pnpm install --frozen-lockfile"
		case exists(filepath.Join(app, "yarn.lock")):
			install = "corepack yarn install --immutable || corepack yarn install --frozen-lockfile"
		case exists(filepath.Join(app, "bun.lockb")), exists(filepath.Join(app, "bun.lock")):
			return errors.New("this project uses Bun; set an install command that works with npm, or add a package-lock.json")
		case exists(filepath.Join(app, "package-lock.json")):
			install = "npm ci --include=dev"
		default:
			install = "npm install --include=dev"
		}
	}
	step(out, "Installing dependencies: %s", install)
	// Dependencies install without NODE_ENV=production so build tools come along.
	instEnv := []string{}
	for _, e := range env {
		if !strings.HasPrefix(e, "NODE_ENV=") {
			instEnv = append(instEnv, e)
		}
	}
	if err := s.asUser(ctx, st, app, instEnv, out, "/bin/sh", "-c", install); err != nil {
		return fmt.Errorf("install failed: %w", err)
	}
	build := st.Node.Build
	if build == "" && hasScript(filepath.Join(app, "package.json"), "build") {
		build = "npm run build"
	}
	if build != "" {
		step(out, "Building: %s", build)
		if err := s.asUser(ctx, st, app, env, out, "/bin/sh", "-c", build); err != nil {
			return fmt.Errorf("build failed: %w", err)
		}
	}
	return nil
}

func (s *Stack) envList(st *Site) []string {
	var env []string
	for k, v := range s.readEnv(st) {
		env = append(env, k+"="+strings.ReplaceAll(v, `\"`, `"`))
	}
	sort.Strings(env)
	return env
}

func hasScript(pkg, name string) bool {
	b, err := os.ReadFile(pkg)
	if err != nil {
		return false
	}
	var p struct {
		Scripts map[string]string `json:"scripts"`
	}
	return json.Unmarshal(b, &p) == nil && p.Scripts[name] != ""
}

// systemdQuote makes one shell line safe inside ExecStart's double quotes.
func systemdQuote(c string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`, `$`, `$$`)
	return `"` + r.Replace(c) + `"`
}

func (s *Stack) writeNodeUnit(ctx context.Context, st *Site) error {
	start := st.Node.Start
	if start == "" {
		start = "npm start"
	}
	nodeBin := filepath.Join(s.nodeDir(), st.Node.Version, "bin")
	unit := fmt.Sprintf(`# Written by Fleet Console for the Node.js site %[1]s.
[Unit]
Description=Fleet Console Node.js site %[1]s
After=network-online.target mariadb.service postgresql.service
Wants=network-online.target

[Service]
User=%[1]s
Group=%[1]s
WorkingDirectory=%[2]s/app
EnvironmentFile=%[2]s/.fleet/node.env
Environment=PATH=%[3]s:/usr/local/bin:/usr/bin:/bin
Environment=HOME=%[2]s/tmp
ExecStart=/bin/sh -c %[4]s
Restart=always
RestartSec=3
KillMode=mixed
TimeoutStopSec=20
StandardOutput=append:%[2]s/logs/node.log
StandardError=append:%[2]s/logs/node.log
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=%[2]s
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes

[Install]
WantedBy=multi-user.target
`, st.User, st.Root, nodeBin, systemdQuote(start))
	p := s.path("/etc/systemd/system/" + nodeUnit(st.User) + ".service")
	if err := os.WriteFile(p, []byte(unit), 0o644); err != nil {
		return err
	}
	return s.sh(ctx, io.Discard, "systemctl", "daemon-reload")
}

func (s *Stack) dropNodeService(ctx context.Context, st *Site, out io.Writer) {
	_ = s.sh(ctx, io.Discard, "systemctl", "disable", "--now", nodeUnit(st.User))
	_ = os.Remove(s.path("/etc/systemd/system/" + nodeUnit(st.User) + ".service"))
	_ = s.sh(ctx, io.Discard, "systemctl", "daemon-reload")
}

func (s *Stack) waitPort(ctx context.Context, port int, limit time.Duration) bool {
	if s.Root != "" && s.Root != "/" {
		return true // tests
	}
	end := time.Now().Add(limit)
	for time.Now().Before(end) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err == nil {
			c.Close()
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
	return false
}

func (s *Stack) tailLog(st *Site, out io.Writer, n int) {
	b, err := os.ReadFile(filepath.Join(st.Root, "logs", "node.log"))
	if err != nil {
		return
	}
	l := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	fmt.Fprintln(out, strings.Join(l, "\n"))
}

// Deploy pulls the branch again, rebuilds and restarts. A failed build puts
// the previous commit back and leaves the running app alone. Template sites
// (no repository) just rebuild.
func (s *Stack) Deploy(ctx context.Context, user, token string, out io.Writer) (*Site, error) {
	st, err := s.site(user)
	if err != nil {
		return nil, err
	}
	if st.Kind != "node" || st.Node == nil {
		return nil, errors.New("only Node.js sites deploy")
	}
	if token != "" && !tokenRe.MatchString(token) {
		return nil, errors.New("bad access token")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	app := s.appDir(st)
	prev := s.headCommit(ctx, st)
	if st.Node.Repo != "" {
		ref := st.Node.Branch
		if ref == "" {
			ref = "HEAD"
		}
		step(out, "Fetching %s", ref)
		argv := append(append([]string{"git"}, gitAuth(token)...), "fetch", "--depth", "1", "origin", ref)
		if err := s.asUser(ctx, st, app, nil, out, argv...); err != nil {
			return nil, fmt.Errorf("git fetch failed (check the token): %w", err)
		}
		if err := s.asUser(ctx, st, app, nil, out, "git", "reset", "--hard", "FETCH_HEAD"); err != nil {
			return nil, err
		}
		next := s.headCommit(ctx, st)
		if next == prev && prev != "" {
			step(out, "Already at %s; rebuilding anyway", short(next))
		} else {
			step(out, "Now at %s (was %s)", short(next), short(prev))
		}
	}
	if err := s.buildNode(ctx, st, out); err != nil {
		if st.Node.Repo != "" && prev != "" {
			step(out, "Going back to %s; the running app was not restarted", short(prev))
			_ = s.asUser(context.WithoutCancel(ctx), st, app, nil, io.Discard, "git", "reset", "--hard", prev)
		}
		return nil, err
	}
	step(out, "Restarting %s", nodeUnit(user))
	if err := s.sh(ctx, out, "systemctl", "restart", nodeUnit(user)); err != nil {
		return nil, err
	}
	st.Node.Commit, st.Node.Deployed = s.headCommit(ctx, st), time.Now().Unix()
	if !s.waitPort(ctx, st.Node.Port, 90*time.Second) {
		step(out, "The app does not answer on port %d yet; recent output:", st.Node.Port)
		s.tailLog(st, out, 20)
	}
	return st, s.saveSite(st)
}

func short(c string) string {
	if c == "" {
		return "nothing"
	}
	return c[:min(8, len(c))]
}

// SetEnv replaces a Node.js site's environment and restarts it.
func (s *Stack) SetEnv(ctx context.Context, user, env string, out io.Writer) error {
	st, err := s.site(user)
	if err != nil {
		return err
	}
	if st.Kind != "node" || st.Node == nil {
		return errors.New("only Node.js sites have an environment here")
	}
	if err := s.writeEnv(ctx, st, env); err != nil {
		return err
	}
	step(out, "Environment saved; restarting %s", nodeUnit(user))
	return s.sh(ctx, out, "systemctl", "restart", nodeUnit(user))
}

// NodeAction restarts, stops or starts a Node.js site.
func (s *Stack) NodeAction(ctx context.Context, user, action string, out io.Writer) error {
	st, err := s.site(user)
	if err != nil {
		return err
	}
	if st.Kind != "node" {
		return errors.New("not a Node.js site")
	}
	if action != "restart" && action != "stop" && action != "start" {
		return errors.New("action must be start, stop or restart")
	}
	return s.sh(ctx, out, "systemctl", action, nodeUnit(user))
}
