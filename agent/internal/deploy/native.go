package deploy

// Native deploys: no Docker. Each app gets a Linux user, runtimes from mise
// (pinned per app, installed into the app's own home), its code in
// /srv/apps/<app>/releases/<id> with `current` pointing at the live one, and
// one sandboxed systemd unit per process. Web processes are templated by
// port: a new release starts next to the old one, is health-checked, the
// domain switches, then the old one stops. PHP runs in a PHP-FPM pool of
// its own; PHP and static sites switch by moving `current` and reloading.
//
// Layout (root-owned unless noted):
//
//	/srv/apps/<app>/env.sh        the app's env, root:<user> 0640
//	/srv/apps/<app>/bin/*.sh      process launchers
//	/srv/apps/<app>/current       -> releases/<id>
//	/srv/apps/<app>/releases/     owned by the app user
//	/srv/apps/<app>/shared/       owned by the app user (storage, uploads, SQLite)
//	/srv/apps/<app>/home/         the user's HOME: mise tools, package caches

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/stack"
)

// NativeSpec says how to build and run an app natively.
type NativeSpec struct {
	Runtime   string            `json:"runtime"` // node bun deno python go rust java ruby elixir php static
	Version   string            `json:"version"`
	Install   string            `json:"install"` // replaces the runtime's default install step
	Build     string            `json:"build"`   // go: the package to build
	Start     string            `json:"start"`   // rust: the binary name
	Docroot   string            `json:"docroot"` // php
	Output    string            `json:"output"`  // static
	SPA       bool              `json:"spa"`
	Assets    bool              `json:"assets"` // php: build frontend assets with Node
	Worker    string            `json:"worker"`
	Scheduler string            `json:"scheduler"`
	DB        string            `json:"db"`     // postgresql | mariadb | sqlite | ""
	Cache     string            `json:"cache"`  // valkey | redis | ""
	Shared    []string          `json:"shared"` // paths kept across releases (storage, uploads)
	Env       map[string]string `json:"env"`    // defaults; ${VAR} is taken from the app's env; the app's env wins
	Memory    string            `json:"memory"` // systemd MemoryMax, e.g. 512M
}

// NativeHost is the server side: packages, PHP pools, databases, Caddy (stack.Stack).
type NativeHost interface {
	EnsureNative(ctx context.Context, n stack.NativeNeeds, out io.Writer) error
	NativePool(ctx context.Context, user, version, root string, out io.Writer) (string, error)
	ReloadPHP(ctx context.Context, version string, out io.Writer) error
	RemoveNativePool(ctx context.Context, user, version string, out io.Writer)
	NativeDB(ctx context.Context, engine, name, user, password string, out io.Writer) error
	DropNativeDB(ctx context.Context, engine, name, user string, out io.Writer) error
	NativeCaddy(ctx context.Context, name string, body []byte) error
	RemoveNativeCaddy(ctx context.Context, name string)
}

// The mise release the agent installs, with its published SHA-256 per architecture.
const MiseVersion = "v2026.11.14"

var miseSums = map[string]string{
	"x64":   "6fa596291e9758106f761fea4f8e7fac6c3e7ff4714d5c0b9a76e16068db14f6",
	"arm64": "7bd3b2d5ffff077a7662ba186c09600e5b40c1eee9df0c264ed67642ce0a8698",
	"armv7": "f549f3ee51f967a13070cf2f606325edb96e3ed7bb1ce690567a563abbef35be",
}

var (
	reRuntime   = regexp.MustCompile(`^(node|bun|deno|python|go|rust|java|ruby|elixir|php|static)$`)
	reVersion   = regexp.MustCompile(`^[0-9a-z][0-9a-z.\-]{0,23}$`)
	reRelPath   = regexp.MustCompile(`^[A-Za-z0-9._/-]{0,120}$`)
	reEnvKey    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	reMemMax    = regexp.MustCompile(`^\d{2,6}[MG]$`)
	reBinary    = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	rePHP       = regexp.MustCompile(`^8\.[0-5]$`)
	reRelease   = regexp.MustCompile(`^\d{8}-\d{6}-[0-9a-f]{7,12}$`)
	nodeInstall = `if [ -f pnpm-lock.yaml ]; then corepack enable --install-directory "$HOME/bin" && pnpm install --frozen-lockfile; elif [ -f yarn.lock ]; then corepack enable --install-directory "$HOME/bin" && yarn install --frozen-lockfile; elif [ -f package-lock.json ]; then npm ci; elif [ -f package.json ]; then npm install; fi`
)

func (n *NativeSpec) validate() error {
	bad := func(m string) error { return fmt.Errorf("%w: %s", ErrInvalid, m) }
	if !reRuntime.MatchString(n.Runtime) {
		return bad("native runtime")
	}
	if n.Runtime == "php" && !rePHP.MatchString(n.Version) {
		return bad("PHP version")
	}
	if n.Version != "" && !reVersion.MatchString(n.Version) {
		return bad("runtime version")
	}
	for _, c := range []string{n.Install, n.Build, n.Start, n.Worker, n.Scheduler} {
		if len(c) > 500 || strings.ContainsAny(c, "\x00\n\r") {
			return bad("commands are one line")
		}
	}
	if n.Runtime == "rust" && n.Start != "" && !reBinary.MatchString(n.Start) {
		return bad("the Rust binary name")
	}
	for _, p := range append([]string{n.Docroot, n.Output}, n.Shared...) {
		if !reRelPath.MatchString(p) || strings.Contains(p, "..") || strings.HasPrefix(p, "/") {
			return bad("folders are relative to the repository")
		}
	}
	for _, p := range n.Shared {
		if strings.Trim(p, "/") == "" {
			return bad("a shared folder can't be the whole release")
		}
	}
	for k := range n.Env {
		if !reEnvKey.MatchString(k) {
			return bad("env names")
		}
	}
	switch n.DB {
	case "", "postgresql", "mariadb", "sqlite":
	default:
		return bad("native databases are PostgreSQL, MariaDB or SQLite")
	}
	switch n.Cache {
	case "", "valkey", "redis":
	default:
		return bad("cache")
	}
	if n.Memory != "" && !reMemMax.MatchString(n.Memory) {
		return bad("memory limit like 512M")
	}
	return nil
}

func (d *Deployer) appsRoot() string {
	if d.AppsRoot == "" {
		return "/srv/apps"
	}
	return d.AppsRoot
}

func (d *Deployer) unitDir() string {
	if d.UnitDir == "" {
		return "/etc/systemd/system"
	}
	return d.UnitDir
}

func (d *Deployer) miseBin() string {
	if d.MiseBin == "" {
		return "/usr/local/bin/mise"
	}
	return d.MiseBin
}

// nativeUser is the app's Linux account (32 characters at most).
func nativeUser(app string) string {
	u := "fa-" + app
	if len(u) > 32 {
		u = strings.TrimRight(u[:32], "-")
	}
	return u
}

func nativeDBName(app string) string {
	n := "fa_" + strings.ReplaceAll(app, "-", "_")
	if len(n) > 31 {
		n = strings.TrimRight(n[:31], "_")
	}
	return n
}

// shq quotes a string for sh.
func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// tools are the mise tools a runtime uses.
func (n *NativeSpec) tools() []string {
	v := n.Version
	switch n.Runtime {
	case "node", "bun", "deno", "python", "go", "ruby":
		return []string{n.Runtime + "@" + v}
	case "rust":
		if v == "" || v == "1" {
			v = "stable"
		}
		return []string{"rust@" + v}
	case "java":
		return []string{"java@temurin-" + v}
	case "elixir":
		return []string{"erlang@27", "elixir@" + v}
	case "php":
		if n.Assets {
			return []string{"node@22"}
		}
	case "static":
		if n.Build != "" {
			return []string{"node@22"}
		}
	}
	return nil
}

// steps are the install and build commands, in order (empty ones skipped).
func (n *NativeSpec) steps() []string {
	install, build := n.Install, n.Build
	var out []string
	add := func(c ...string) {
		for _, x := range c {
			if strings.TrimSpace(x) != "" {
				out = append(out, x)
			}
		}
	}
	switch n.Runtime {
	case "node":
		add(or(install, nodeInstall), build)
	case "bun":
		add(or(install, "bun install --frozen-lockfile || bun install"), build)
	case "deno":
		add(or(install, "deno install || true"), build)
	case "python":
		add("python -m venv .venv", or(install, "if [ -f requirements.txt ]; then .venv/bin/pip install -q -r requirements.txt; elif [ -f pyproject.toml ]; then .venv/bin/pip install -q .; fi"))
		if m := regexp.MustCompile(`^(gunicorn|uvicorn)\b`).FindStringSubmatch(n.start()); m != nil {
			add(".venv/bin/pip show -q " + m[1] + " >/dev/null 2>&1 || .venv/bin/pip install -q " + m[1])
		}
		add(build)
	case "go":
		add(or(install, "go mod download"), "CGO_ENABLED=0 go build -trimpath -o app "+or(build, "."))
	case "rust":
		add(or(install, "cargo fetch"), "cargo build --release")
	case "java":
		add(or(build, "if [ -f mvnw ]; then chmod +x mvnw && ./mvnw -q -B -DskipTests package; elif [ -f gradlew ]; then chmod +x gradlew && (./gradlew --no-daemon -q bootJar || ./gradlew --no-daemon -q build -x test); else echo 'Add the Maven (mvnw) or Gradle (gradlew) wrapper to the repository' && exit 1; fi"),
			`cp "$(find target build/libs -maxdepth 1 -name '*.jar' ! -name '*-plain.jar' ! -name '*-sources.jar' ! -name '*-javadoc.jar' 2>/dev/null | head -1)" app.jar`)
	case "ruby":
		add("bundle config set --local path vendor/bundle && bundle config set --local without 'development test'", or(install, "bundle install"), build)
	case "elixir":
		add("mix local.hex --force && mix local.rebar --force", or(install, "MIX_ENV=prod mix deps.get --only prod"), "MIX_ENV=prod mix compile", build, "MIX_ENV=prod mix release --overwrite")
	case "php":
		add(or(install, "if [ -f composer.json ]; then composer install --no-dev --prefer-dist --no-interaction --no-progress --optimize-autoloader; fi"))
		if n.Assets {
			add(nodeInstall, or(build, "npm run build"), "rm -rf node_modules")
		} else {
			add(build)
		}
	case "static":
		if build != "" {
			add(or(install, nodeInstall), build)
		}
	}
	return out
}

func or(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

// start is the web process command ("" for PHP and static sites).
func (n *NativeSpec) start() string {
	switch n.Runtime {
	case "node":
		return or(n.Start, "npm start")
	case "bun":
		return or(n.Start, "bun run start")
	case "deno":
		return or(n.Start, "deno task start")
	case "python":
		return or(n.Start, `gunicorn --bind 127.0.0.1:$PORT app:app`)
	case "go":
		return "./app"
	case "rust":
		return "./target/release/" + or(n.Start, "app")
	case "java":
		return or(n.Start, "java $JAVA_OPTS -jar app.jar")
	case "ruby":
		return or(n.Start, `bundle exec puma -b tcp://127.0.0.1:$PORT`)
	case "elixir":
		return or(n.Start, `n=$(ls _build/prod/rel | head -1); exec _build/prod/rel/$n/bin/$n start`)
	}
	return ""
}

// serves reports whether the server's Caddy serves the files (PHP, static) instead of a process.
func (n *NativeSpec) serves() bool { return n.Runtime == "php" || n.Runtime == "static" }

type nativeApp struct {
	spec Spec
	n    *NativeSpec
	user string
	root string
}

func (a *nativeApp) path(p ...string) string { return filepath.Join(append([]string{a.root}, p...)...) }

func (d *Deployer) nativeApp(spec Spec) *nativeApp {
	return &nativeApp{spec: spec, n: spec.Native, user: nativeUser(spec.App), root: filepath.Join(d.appsRoot(), spec.App)}
}

// prelude sets up a shell for the app user: its env, HOME and mise.
func (a *nativeApp) prelude() string {
	b := &strings.Builder{}
	fmt.Fprintf(b, "set -e\nset -a\n. %s\nset +a\n", shq(a.path("env.sh")))
	fmt.Fprintf(b, "export HOME=%s MISE_DATA_DIR=%s MISE_CACHE_DIR=%s MISE_STATE_DIR=%s MISE_CONFIG_DIR=%s MISE_YES=1 MISE_TRUSTED_CONFIG_PATHS=%s\n",
		shq(a.path("home")), shq(a.path("home", ".mise")), shq(a.path("home", ".cache", "mise")), shq(a.path("home", ".local", "state", "mise")), shq(a.path("home", ".config", "mise")), shq(a.root))
	fmt.Fprintf(b, "export PATH=\"$HOME/bin:$PATH\" BUNDLE_PATH=vendor/bundle MIX_HOME=\"$HOME/.mix\" HEX_HOME=\"$HOME/.hex\" CARGO_TARGET_DIR=target\n")
	return b.String()
}

// wrap runs cmd with the app's mise tools.
func (a *nativeApp) wrap(mise, cmd string) string {
	if t := a.n.tools(); len(t) > 0 {
		return mise + " exec " + strings.Join(t, " ") + " -- sh -c " + shq(cmd)
	}
	return "sh -c " + shq(cmd)
}

// asUser runs a script as the app user.
func (d *Deployer) asUser(ctx context.Context, a *nativeApp, dir, script string, out io.Writer) error {
	full := a.prelude() + "cd " + shq(dir) + "\n" + script
	return d.run(ctx, "", nil, out, "runuser", "-u", a.user, "--", "/bin/sh", "-c", full)
}

func (d *Deployer) ensureMise(ctx context.Context, out io.Writer) error {
	if _, err := os.Stat(d.miseBin()); err == nil {
		return nil
	}
	if d.InstallMise != nil {
		return d.InstallMise(ctx, d.miseBin())
	}
	arch := map[string]string{"amd64": "x64", "arm64": "arm64", "arm": "armv7"}[runtime.GOARCH]
	sum := miseSums[arch]
	if sum == "" {
		return fmt.Errorf("mise has no build for %s", runtime.GOARCH)
	}
	name := "mise-" + MiseVersion + "-linux-" + arch
	step(out, "Installing mise %s", MiseVersion)
	client := &http.Client{Timeout: 5 * time.Minute}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://github.com/jdx/mise/releases/download/"+MiseVersion+"/"+name, nil)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download mise: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download mise: HTTP %d", resp.StatusCode)
	}
	tmp := d.miseBin() + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 200<<20)); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	f.Close()
	if got := hex.EncodeToString(h.Sum(nil)); got != sum {
		os.Remove(tmp)
		return fmt.Errorf("mise checksum mismatch (got %s)", got)
	}
	return os.Rename(tmp, d.miseBin())
}

// parseEnv reads KEY=VALUE lines (export and surrounding quotes allowed).
func parseEnv(b []byte) [][2]string {
	var out [][2]string
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		if !ok || !reEnvKey.MatchString(k) {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		out = append(out, [2]string{k, v})
	}
	return out
}

// envScript is the defaults (expanded from the app's env) then the app's env, as sh.
// envPairs is the app's env: the stack's defaults (with ${VAR} filled from
// the user's values) that the user didn't set, then the user's own lines.
func envPairs(defaults map[string]string, env []byte) [][2]string {
	user := parseEnv(env)
	have := map[string]string{}
	for _, kv := range user {
		have[kv[0]] = kv[1]
	}
	keys := make([]string, 0, len(defaults))
	for k := range defaults {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := [][2]string{}
	for _, k := range keys {
		if _, ok := have[k]; ok {
			continue
		}
		out = append(out, [2]string{k, os.Expand(defaults[k], func(n string) string { return have[n] })})
	}
	return append(out, user...)
}

func envScript(defaults map[string]string, env []byte) []byte {
	b := &strings.Builder{}
	b.WriteString("# Written by ServerKeel on every deploy.\n")
	for _, kv := range envPairs(defaults, env) {
		fmt.Fprintf(b, "%s=%s\n", kv[0], shq(kv[1]))
	}
	return []byte(b.String())
}

// dotEnv is the same env as a .env file, which PHP frameworks (Laravel,
// Symfony) read: PHP-FPM passes no environment to the app. Single quotes keep
// a value literal; a value with a single quote gets double quotes, escaped.
func dotEnv(defaults map[string]string, env []byte) []byte {
	b := &strings.Builder{}
	b.WriteString("# Written by ServerKeel on every deploy (edit the app's env in the console).\n")
	for _, kv := range envPairs(defaults, env) {
		v := kv[1]
		if !strings.ContainsAny(v, "'\n\r") {
			fmt.Fprintf(b, "%s='%s'\n", kv[0], v)
			continue
		}
		r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "\n", `\n`, "\r", `\r`)
		fmt.Fprintf(b, "%s=\"%s\"\n", kv[0], r.Replace(v))
	}
	return []byte(b.String())
}

// writeRootFile replaces a file without following a symlink planted in its place.
func writeRootFile(p string, b []byte, mode os.FileMode) error {
	_ = os.Remove(p)
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func (d *Deployer) setupNative(ctx context.Context, a *nativeApp, env []byte, out io.Writer) error {
	n := a.n
	needs := stack.NativeNeeds{Caddy: n.serves(), Composer: n.Runtime == "php", BuildDeps: n.Runtime == "ruby" || n.Runtime == "elixir" || n.Runtime == "rust" || n.Runtime == "python"}
	if n.Runtime == "php" {
		needs.PHP = n.Version
	}
	if n.DB != "sqlite" {
		needs.DB = n.DB
	}
	needs.Cache = n.Cache
	if d.Native == nil {
		return fmt.Errorf("%w: native deploys aren't available on this agent", ErrInvalid)
	}
	if err := d.Native.EnsureNative(ctx, needs, out); err != nil {
		return err
	}
	if len(n.tools()) > 0 {
		if err := d.ensureMise(ctx, out); err != nil {
			return err
		}
	}
	if err := d.run(ctx, "", nil, io.Discard, "id", "-u", a.user); err != nil {
		step(out, "Creating the Linux user %s", a.user)
		if err := d.run(ctx, "", nil, out, "useradd", "--system", "--user-group", "--home-dir", a.path("home"), "--no-create-home", "--shell", "/usr/sbin/nologin", a.user); err != nil {
			return err
		}
	}
	// The apps root only needs to be passable: each app's own user must reach
	// its folder (which is 0750, group of that app), without listing the others.
	if err := os.MkdirAll(d.appsRoot(), 0o711); err != nil {
		return err
	}
	_ = os.Chmod(d.appsRoot(), 0o711) // folders made by agents before 1.27.4 were 0750
	if err := os.MkdirAll(a.root, 0o750); err != nil {
		return err
	}
	_ = d.run(ctx, "", nil, io.Discard, "chown", "root:"+a.user, a.root)
	_ = os.Chmod(a.root, 0o750)
	if err := os.MkdirAll(a.path("bin"), 0o755); err != nil {
		return err
	}
	for _, dir := range []string{"releases", "shared", "home"} {
		p := a.path(dir)
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			if err := os.Mkdir(p, 0o750); err != nil {
				return err
			}
			if err := d.run(ctx, "", nil, io.Discard, "chown", a.user+":"+a.user, p); err != nil {
				return err
			}
		}
	}
	defaults := map[string]string{}
	for k, v := range n.Env {
		defaults[k] = v
	}
	if n.DB == "sqlite" {
		defaults["DB_DATABASE"] = a.path("shared", "data", "app.db")
		defaults["DATABASE_URL"] = "sqlite:///" + a.path("shared", "data", "app.db")
	}
	if err := writeRootFile(a.path("env.sh"), envScript(defaults, env), 0o640); err != nil {
		return err
	}
	_ = d.run(ctx, "", nil, io.Discard, "chown", "root:"+a.user, a.path("env.sh"))
	if n.Runtime == "php" {
		if err := writeRootFile(a.path(".env"), dotEnv(defaults, env), 0o640); err != nil {
			return err
		}
		_ = d.run(ctx, "", nil, io.Discard, "chown", "root:"+a.user, a.path(".env"))
	}
	if n.DB == "postgresql" || n.DB == "mariadb" {
		pw := ""
		for _, kv := range parseEnv(env) {
			if kv[0] == "DB_PASSWORD" {
				pw = kv[1]
			}
		}
		if pw == "" {
			return fmt.Errorf("%w: DB_PASSWORD is missing from the app's env", ErrInvalid)
		}
		step(out, "Database %s (%s)", nativeDBName(a.spec.App), n.DB)
		if err := d.Native.NativeDB(ctx, n.DB, nativeDBName(a.spec.App), nativeDBName(a.spec.App), pw, out); err != nil {
			return err
		}
	}
	if t := n.tools(); len(t) > 0 {
		step(out, "Runtimes: %s", strings.Join(t, ", "))
		if err := d.asUser(ctx, a, a.path("home"), d.miseBin()+" install "+strings.Join(t, " "), out); err != nil {
			return fmt.Errorf("installing %s failed: %w", strings.Join(t, ", "), err)
		}
	}
	return nil
}

func releaseID(sha string) string {
	return time.Now().UTC().Format("20060102-150405") + "-" + short(sha)
}

func (d *Deployer) releases(a *nativeApp) []string {
	entries, _ := os.ReadDir(a.path("releases"))
	var ids []string
	for _, e := range entries {
		if e.IsDir() && reRelease.MatchString(e.Name()) {
			ids = append(ids, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(ids)))
	return ids
}

func (d *Deployer) currentRelease(a *nativeApp) string {
	t, err := os.Readlink(a.path("current"))
	if err != nil {
		return ""
	}
	return filepath.Base(t)
}

// switchTo points `current` at a release atomically.
func (d *Deployer) switchTo(a *nativeApp, id string) error {
	tmp := a.path("current.tmp")
	_ = os.Remove(tmp)
	if err := os.Symlink(filepath.Join("releases", id), tmp); err != nil {
		return err
	}
	return os.Rename(tmp, a.path("current"))
}

func (d *Deployer) unitName(a *nativeApp, proc string) string {
	return "fleet-app-" + a.spec.App + "-" + proc
}

func (d *Deployer) launcher(a *nativeApp, cmd string) string {
	b := &strings.Builder{}
	fmt.Fprintf(b, "#!/bin/sh\n# Written by ServerKeel for %s on every deploy.\n", a.spec.App)
	b.WriteString(a.prelude())
	fmt.Fprintf(b, "cd %s\n", shq(a.path("current")))
	b.WriteString("[ -n \"$FLEET_PORT\" ] && export PORT=\"$FLEET_PORT\"\nexport HOST=127.0.0.1\n")
	switch a.n.Runtime {
	case "node", "bun":
		b.WriteString("export NODE_ENV=\"${NODE_ENV:-production}\" HOSTNAME=127.0.0.1\n")
	case "python":
		b.WriteString("export PATH=\"$PWD/.venv/bin:$PATH\" PYTHONUNBUFFERED=1\n")
	case "java":
		b.WriteString("export JAVA_OPTS=\"${JAVA_OPTS:--XX:MaxRAMPercentage=75}\" SERVER_PORT=\"$PORT\" SERVER_ADDRESS=127.0.0.1\n")
	case "ruby":
		b.WriteString("export RAILS_ENV=\"${RAILS_ENV:-production}\" RACK_ENV=\"${RACK_ENV:-production}\" RAILS_LOG_TO_STDOUT=1 RAILS_SERVE_STATIC_FILES=1\n")
	case "elixir":
		b.WriteString("export PHX_SERVER=true MIX_ENV=prod\n")
	}
	b.WriteString("exec " + a.wrap(d.miseBin(), cmd) + "\n")
	return b.String()
}

func (d *Deployer) unit(a *nativeApp, proc, desc string, templated bool) string {
	b := &strings.Builder{}
	fmt.Fprintf(b, "# Written by ServerKeel for %s.\n[Unit]\nDescription=%s %s (ServerKeel)\nAfter=network-online.target postgresql.service mariadb.service valkey-server.service redis-server.service\nWants=network-online.target\n\n[Service]\nType=simple\nUser=%s\nGroup=%s\n",
		a.spec.App, a.spec.App, desc, a.user, a.user)
	if templated {
		b.WriteString("Environment=FLEET_PORT=%i\n")
	}
	fmt.Fprintf(b, "ExecStart=/bin/sh %s\nRestart=always\nRestartSec=3\nKillMode=mixed\nTimeoutStopSec=30\n", a.path("bin", proc+".sh"))
	fmt.Fprintf(b, "NoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=strict\nProtectHome=yes\nReadWritePaths=%s %s %s\nProtectKernelTunables=yes\nProtectKernelModules=yes\nProtectControlGroups=yes\nRestrictSUIDSGID=yes\nLockPersonality=yes\n",
		a.path("releases"), a.path("shared"), a.path("home"))
	if a.n.Memory != "" {
		fmt.Fprintf(b, "MemoryMax=%s\n", a.n.Memory)
	}
	fmt.Fprintf(b, "SyslogIdentifier=%s\n\n[Install]\nWantedBy=multi-user.target\n", d.unitName(a, proc))
	return b.String()
}

// writeUnits writes the launchers and units for every process; returns the background units.
func (d *Deployer) writeUnits(ctx context.Context, a *nativeApp) ([]string, error) {
	var bg []string
	write := func(name, body string, mode os.FileMode) error { return os.WriteFile(name, []byte(body), mode) }
	if start := a.n.start(); start != "" {
		if err := write(a.path("bin", "web.sh"), d.launcher(a, start), 0o755); err != nil {
			return nil, err
		}
		if err := write(filepath.Join(d.unitDir(), d.unitName(a, "web")+"@.service"), d.unit(a, "web", "web on port %i", true), 0o644); err != nil {
			return nil, err
		}
	}
	for _, p := range [][2]string{{"worker", a.n.Worker}, {"scheduler", a.n.Scheduler}} {
		unitFile := filepath.Join(d.unitDir(), d.unitName(a, p[0])+".service")
		if p[1] == "" {
			if _, err := os.Stat(unitFile); err == nil {
				_ = d.run(ctx, "", nil, io.Discard, "systemctl", "disable", "--now", d.unitName(a, p[0]))
				_ = os.Remove(unitFile)
			}
			continue
		}
		if err := write(a.path("bin", p[0]+".sh"), d.launcher(a, p[1]), 0o755); err != nil {
			return nil, err
		}
		if err := write(unitFile, d.unit(a, p[0], p[0], false), 0o644); err != nil {
			return nil, err
		}
		bg = append(bg, d.unitName(a, p[0]))
	}
	return bg, d.run(ctx, "", nil, io.Discard, "systemctl", "daemon-reload")
}

// linkShared keeps the shared paths outside the release.
func (d *Deployer) linkShared(ctx context.Context, a *nativeApp, rel string, out io.Writer) error {
	if a.n.Runtime == "php" { // the app's .env (see dotEnv), in place of any the repository has
		if err := d.asUser(ctx, a, rel, fmt.Sprintf("rm -f .env && ln -s %s .env", shq(a.path(".env"))), io.Discard); err != nil {
			return err
		}
	}
	paths := append([]string{}, a.n.Shared...)
	if a.n.DB == "sqlite" {
		if err := d.asUser(ctx, a, a.path("shared"), "mkdir -p data", io.Discard); err != nil {
			return err
		}
	}
	if len(paths) == 0 {
		return nil
	}
	b := &strings.Builder{}
	for _, p := range paths {
		p = strings.Trim(p, "/")
		fmt.Fprintf(b, "if [ ! -e %[2]s ]; then mkdir -p \"$(dirname %[2]s)\"; if [ -e %[1]s ]; then mv %[1]s %[2]s; else mkdir -p %[2]s; fi; fi\nrm -rf %[1]s\nmkdir -p \"$(dirname %[1]s)\"\nln -sfn %[2]s %[1]s\n",
			shq(filepath.Join(rel, p)), shq(a.path("shared", p)))
	}
	return d.asUser(ctx, a, rel, b.String(), out)
}

func (d *Deployer) nativeDeploy(ctx context.Context, spec Spec, env []byte, token string, out io.Writer) (*State, error) {
	a := d.nativeApp(spec)
	n := a.n
	if err := d.setupNative(ctx, a, env, out); err != nil {
		return nil, err
	}
	prev, _ := d.state(spec.App)
	oldRel := d.currentRelease(a)

	// The release: reuse one already built for this commit (rollback), or build.
	var id, sha, msg string
	if spec.Sha != "" {
		for _, r := range d.releases(a) {
			if strings.HasSuffix(r, "-"+short(spec.Sha)) {
				id, sha = r, spec.Sha
			}
		}
	}
	if id != "" {
		step(out, "Using the release already built for %s", short(sha))
		if prev != nil {
			for _, r := range prev.Releases {
				if strings.HasPrefix(r.Sha, spec.Sha) {
					sha, msg = r.Sha, r.Message
				}
			}
		}
	} else {
		ref := spec.Ref
		if spec.Sha != "" {
			ref = spec.Sha
		}
		var err error
		if sha, msg, err = d.fetch(ctx, spec, ref, token, out); err != nil {
			return nil, err
		}
		id = releaseID(sha)
		rel := a.path("releases", id)
		tree := sha
		if spec.Path != "" {
			tree = sha + ":" + spec.Path
		}
		step(out, "Unpacking %s into releases/%s", short(sha), id)
		src := filepath.Join(d.appDir(spec.App), "src")
		unpack := fmt.Sprintf("runuser -u %[1]s -- mkdir -p %[2]s && git -C %[3]s archive --format=tar %[4]s | runuser -u %[1]s -- tar -x -C %[2]s", shq(a.user), shq(rel), shq(src), shq(tree))
		if err := d.run(ctx, "", nil, out, "sh", "-c", unpack); err != nil {
			return nil, fmt.Errorf("unpacking failed: %w", err)
		}
		if err := d.linkShared(ctx, a, rel, out); err != nil {
			return nil, err
		}
		for _, c := range n.steps() {
			step(out, "Build: %s", c)
			if err := d.asUser(ctx, a, rel, a.wrap(d.miseBin(), c), out); err != nil {
				_ = d.run(context.WithoutCancel(ctx), "", nil, io.Discard, "rm", "-rf", rel)
				return nil, fmt.Errorf("build failed: %s: %w", c, err)
			}
		}
		for _, h := range spec.Hooks {
			step(out, "Hook: %s", h)
			if err := d.asUser(ctx, a, rel, a.wrap(d.miseBin(), h), out); err != nil {
				return nil, fmt.Errorf("hook failed: %s: %w", h, err)
			}
		}
	}
	rel := a.path("releases", id)
	if err := d.linkShared(ctx, a, rel, io.Discard); err != nil {
		return nil, err
	}
	bg, err := d.writeUnits(ctx, a)
	if err != nil {
		return nil, err
	}
	back := func(why error) (*State, error) {
		if oldRel != "" && oldRel != id {
			_ = d.switchTo(a, oldRel)
			step(out, "Back on releases/%s; the previous release keeps serving", oldRel)
		}
		return nil, why
	}
	step(out, "Switching current to releases/%s", id)
	if err := d.switchTo(a, id); err != nil {
		return nil, err
	}

	port := 0
	if n.serves() {
		port = 0
		if prev != nil {
			port = prev.HostPort
		}
		if port == 0 {
			if port, err = freePort(d.usedPorts()); err != nil {
				return back(err)
			}
		}
		if n.Runtime == "php" {
			if _, err := d.Native.NativePool(ctx, a.user, n.Version, a.root, out); err != nil {
				return back(err)
			}
			if err := d.Native.ReloadPHP(ctx, n.Version, out); err != nil {
				return back(err)
			}
		}
		if err := d.Native.NativeCaddy(ctx, "dev-"+spec.App, nativeCaddy(a, port)); err != nil {
			return back(err)
		}
		step(out, "Waiting for 127.0.0.1:%d%s to answer", port, spec.Health)
		if !d.waitHealthy(ctx, port, spec.Health, "") {
			if n.Runtime == "php" {
				_ = d.Native.ReloadPHP(context.WithoutCancel(ctx), n.Version, io.Discard)
			}
			return back(fmt.Errorf("%w: the release did not answer %s with 2xx or 3xx", ErrUnhealthy, spec.Health))
		}
	} else {
		used := d.usedPorts()
		if prev != nil {
			used[prev.HostPort] = true
		}
		if port, err = freePort(used); err != nil {
			return back(err)
		}
		web := d.unitName(a, "web") + "@" + strconv.Itoa(port)
		step(out, "Starting %s", web)
		if err := d.run(ctx, "", nil, out, "systemctl", "start", web); err != nil {
			return back(fmt.Errorf("start failed: %w", err))
		}
		step(out, "Waiting for it to answer on 127.0.0.1:%d%s", port, spec.Health)
		if !d.waitHealthy(ctx, port, spec.Health, "unit:"+web) {
			step(out, "Last log lines of the new release:")
			_ = d.run(context.WithoutCancel(ctx), "", nil, out, "journalctl", "--no-pager", "-o", "cat", "-n", "30", "-u", web)
			_ = d.run(context.WithoutCancel(ctx), "", nil, io.Discard, "systemctl", "stop", web)
			return back(fmt.Errorf("%w: the new release did not answer %s with 2xx or 3xx", ErrUnhealthy, spec.Health))
		}
		if err := d.publish(ctx, spec, port, out); err != nil {
			_ = d.run(context.WithoutCancel(ctx), "", nil, io.Discard, "systemctl", "stop", web)
			return back(err)
		}
		_ = d.run(ctx, "", nil, io.Discard, "systemctl", "enable", web)
		if prev != nil && prev.HostPort != 0 && prev.HostPort != port && prev.Build == "native" {
			old := d.unitName(a, "web") + "@" + strconv.Itoa(prev.HostPort)
			step(out, "Stopping the previous release (%s)", old)
			_ = d.run(context.WithoutCancel(ctx), "", nil, io.Discard, "systemctl", "disable", "--now", old)
		}
	}
	for _, u := range bg {
		step(out, "Restarting %s", u)
		_ = d.run(ctx, "", nil, io.Discard, "systemctl", "enable", u)
		if err := d.run(ctx, "", nil, out, "systemctl", "restart", u); err != nil {
			fmt.Fprintf(out, "%s didn't restart: %v\n", u, err)
		}
	}
	d.pruneReleases(ctx, a, id, oldRel, spec.Keep)
	return &State{App: spec.App, Build: "native", Sha: sha, Message: msg, Container: id, HostPort: port, Domain: spec.Domain, Deployed: time.Now().Unix(), Native: n}, nil
}

func nativeCaddy(a *nativeApp, port int) []byte {
	n := a.n
	body := &strings.Builder{}
	body.WriteString("\tencode zstd gzip\n")
	if n.Runtime == "php" {
		fmt.Fprintf(body, "\troot * %s\n\tphp_fastcgi unix//run/php/fleet-%s.sock\n\tfile_server\n\t@hidden path /.git/* /.env /composer.* /vendor/* /.fleet/*\n\trespond @hidden 404\n",
			filepath.Join(a.path("current"), n.Docroot), a.user)
	} else {
		fmt.Fprintf(body, "\troot * %s\n", filepath.Join(a.path("current"), n.Output))
		if n.SPA {
			body.WriteString("\ttry_files {path} /index.html\n")
		}
		body.WriteString("\tfile_server {\n\t\thide .git .env .fleet\n\t}\n")
	}
	b := &strings.Builder{}
	fmt.Fprintf(b, "# ServerKeel native app %s. Replaced on every deploy.\nhttp://127.0.0.1:%d {\n\tbind 127.0.0.1\n%s}\n", a.spec.App, port, body.String())
	if a.spec.Domain != "" {
		fmt.Fprintf(b, "\n%s {\n%s}\n", a.spec.Domain, body.String())
	}
	return []byte(b.String())
}

func (d *Deployer) pruneReleases(ctx context.Context, a *nativeApp, cur, prev string, keep int) {
	if keep <= 0 {
		keep = 5
	}
	for i, r := range d.releases(a) {
		if i < keep || r == cur || r == prev {
			continue
		}
		_ = d.asUser(ctx, a, a.path("releases"), "rm -rf "+shq(r), io.Discard)
	}
}

func (d *Deployer) nativeStatus(ctx context.Context, st *State) {
	a := &nativeApp{spec: Spec{App: st.App}, user: nativeUser(st.App), root: filepath.Join(d.appsRoot(), st.App), n: &NativeSpec{}}
	var parts []string
	running := true
	units := []string{}
	if st.HostPort != 0 {
		if _, err := os.Stat(filepath.Join(d.unitDir(), d.unitName(a, "web")+"@.service")); err == nil {
			units = append(units, d.unitName(a, "web")+"@"+strconv.Itoa(st.HostPort))
		}
	}
	for _, p := range []string{"worker", "scheduler"} {
		if _, err := os.Stat(filepath.Join(d.unitDir(), d.unitName(a, p)+".service")); err == nil {
			units = append(units, d.unitName(a, p))
		}
	}
	for _, u := range units {
		s, _ := d.output(ctx, "", "systemctl", "is-active", u)
		if s != "active" {
			running = false
		}
		parts = append(parts, strings.TrimPrefix(u, d.unitName(a, ""))+": "+s)
	}
	st.Running = &running
	st.Status = strings.Join(parts, ", ")
	if st.Status == "" {
		st.Status = "served by Caddy from releases/" + st.Container
	}
}

func (d *Deployer) nativeLogs(ctx context.Context, app string, tail int, out io.Writer) error {
	err := d.run(ctx, "", nil, out, "journalctl", "--no-pager", "-o", "short-iso", "-n", strconv.Itoa(tail), "-u", "fleet-app-"+app+"-*")
	if b, e := os.ReadFile(filepath.Join(d.appsRoot(), app, "logs", "php-error.log")); e == nil && len(b) > 0 {
		lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
		if len(lines) > tail {
			lines = lines[len(lines)-tail:]
		}
		fmt.Fprintln(out, "--- PHP error log ---")
		fmt.Fprintln(out, strings.Join(lines, "\n"))
	}
	return err
}

func (d *Deployer) nativeRemove(ctx context.Context, st *State, n *NativeSpec, volumes bool, out io.Writer) {
	app := st.App
	a := &nativeApp{spec: Spec{App: app}, user: nativeUser(app), root: filepath.Join(d.appsRoot(), app), n: n}
	if list, err := d.output(ctx, "", "systemctl", "list-units", "--all", "--plain", "--no-legend", "fleet-app-"+app+"-*"); err == nil {
		for _, l := range strings.Split(list, "\n") {
			if f := strings.Fields(l); len(f) > 0 {
				_ = d.run(ctx, "", nil, out, "systemctl", "disable", "--now", f[0])
			}
		}
	}
	for _, p := range []string{"web@", "worker", "scheduler"} {
		_ = os.Remove(filepath.Join(d.unitDir(), d.unitName(a, p)+".service"))
	}
	_ = d.run(ctx, "", nil, io.Discard, "systemctl", "daemon-reload")
	if d.Native != nil {
		if n.Runtime == "php" {
			d.Native.RemoveNativePool(ctx, a.user, n.Version, out)
		}
		d.Native.RemoveNativeCaddy(ctx, "dev-"+app)
		if volumes && (n.DB == "postgresql" || n.DB == "mariadb") {
			if err := d.Native.DropNativeDB(ctx, n.DB, nativeDBName(app), nativeDBName(app), out); err != nil {
				fmt.Fprintln(out, "Database not dropped:", err)
			}
		}
	}
	if volumes {
		_ = d.run(ctx, "", nil, out, "rm", "-rf", a.root)
		_ = d.run(ctx, "", nil, io.Discard, "userdel", a.user)
		step(out, "Removed %s, its files, user and data", app)
		return
	}
	for _, p := range []string{"releases", "bin", "current", "env.sh", "home"} {
		_ = d.run(ctx, "", nil, io.Discard, "rm", "-rf", a.path(p))
	}
	step(out, "Kept %s and the database; the user %s stays as their owner", a.path("shared"), a.user)
}
