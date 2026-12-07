// Package catalog defines the App Store recipe format, builds the signed
// catalog from catalog/apps/<id>/, and verifies recipes on the agent.
//
// Each recipe is signed on its own so an agent checks exactly the recipe it is
// asked to run against the vendor key compiled into it:
//
//	recipe.sig  = ed25519.Sign(vendorKey, "fleet-app-v1\n" + recipeJSON)
//	catalog.sig = ed25519.Sign(vendorKey, "fleet-catalog-v1\n" + catalogJSON)
//
// The contexts keep a recipe, a catalog, a release manifest and a license
// from ever being passed off as one another.
package catalog

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	RecipeContext  = "fleet-app-v1\n"
	CatalogContext = "fleet-catalog-v1\n"
)

// System values the agent fills in for every app.
var SystemVars = []string{"APP_NAME", "APP_DOMAIN", "APP_URL", "APP_SCHEME", "APP_PORT", "APP_TZ", "APP_PUBLIC_IP"}

// BasicAuthVars are added when web.basic_auth is set: the panel generates the
// password, and Caddy gets the bcrypt hash.
var BasicAuthVars = []string{"BASIC_AUTH_PASSWORD", "BASIC_AUTH_HASH"}

type Web struct {
	Service   string `json:"service" yaml:"service"`
	Port      int    `json:"port" yaml:"port"`
	BasicAuth bool   `json:"basic_auth,omitempty" yaml:"basic_auth"`
	Health    string `json:"health,omitempty" yaml:"health"`
}

type Input struct {
	Key      string   `json:"key" yaml:"key"`
	Label    string   `json:"label" yaml:"label"`
	Type     string   `json:"type" yaml:"type"` // text | email | username | slug | url | select | password
	Default  string   `json:"default,omitempty" yaml:"default"`
	Options  []string `json:"options,omitempty" yaml:"options"`
	Required bool     `json:"required,omitempty" yaml:"required"`
	Help     string   `json:"help,omitempty" yaml:"help"`
}

type Secret struct {
	Key    string `json:"key" yaml:"key"`
	Length int    `json:"length,omitempty" yaml:"length"` // characters; default 32
	Format string `json:"format,omitempty" yaml:"format"` // alnum (default, letters and digits) | hex
}

// Derived values are computed by the panel from a secret: a bcrypt hash, or
// an HS256 JWT signed with the secret carrying {"role": JWTRole} (Supabase keys).
type Derived struct {
	Key       string `json:"key" yaml:"key"`
	Bcrypt    string `json:"bcrypt,omitempty" yaml:"bcrypt"`
	JWTSecret string `json:"jwt_secret,omitempty" yaml:"jwt_secret"`
	JWTRole   string `json:"jwt_role,omitempty" yaml:"jwt_role"`
}

// Elevation is extra access an app needs beyond the sandbox. The console
// shows each one with its reason and asks the admin to accept it before
// installing; the agent refuses an elevated recipe without that consent.
type Elevation struct {
	Kind string `json:"kind" yaml:"kind"` // docker-socket | net-admin | host-pid | host-network
	Why  string `json:"why" yaml:"why"`
}

// ElevationKinds and what each one unlocks in compose.yml.
var ElevationKinds = map[string]string{
	"docker-socket": "full control of Docker on this server (as good as root)",
	"net-admin":     "changes the server's network (VPN interfaces, forwarding)",
	"host-pid":      "sees every process on the server",
	"host-network":  "uses the server's network directly instead of its own",
}

type Dir struct {
	Path string `json:"path" yaml:"path"`
	UID  int    `json:"uid,omitempty" yaml:"uid"`
	GID  int    `json:"gid,omitempty" yaml:"gid"`
}

type File struct {
	Path     string `json:"path" yaml:"path"`
	Source   string `json:"-" yaml:"source"`
	Content  string `json:"content" yaml:"-"`
	Template bool   `json:"template,omitempty" yaml:"template"` // ${VAR} filled in by the agent
	Mode     string `json:"mode,omitempty" yaml:"mode"`
	UID      int    `json:"uid,omitempty" yaml:"uid"`
	GID      int    `json:"gid,omitempty" yaml:"gid"`
}

type Hook struct {
	Via     string   `json:"via" yaml:"via"` // run (one-off container) | exec (running container)
	User    string   `json:"user,omitempty" yaml:"user"`
	Run     []string `json:"run" yaml:"run"` // service, then the command
	Retries int      `json:"retries,omitempty" yaml:"retries"`
	DelayS  int      `json:"delay_s,omitempty" yaml:"delay_s"`
}

type Hooks struct {
	BeforeUp []Hook `json:"before_up,omitempty" yaml:"before_up"`
	AfterUp  []Hook `json:"after_up,omitempty" yaml:"after_up"`
}

type PublicPort struct {
	Port  int    `json:"port" yaml:"port"`
	Proto string `json:"proto" yaml:"proto"`
	Label string `json:"label" yaml:"label"`
}

type HostMount struct {
	Path string `json:"path" yaml:"path"`
	RO   bool   `json:"ro" yaml:"ro"`
}

type Login struct {
	Name        string `json:"name" yaml:"name"`
	URL         string `json:"url,omitempty" yaml:"url"`
	User        string `json:"user,omitempty" yaml:"user"`
	PasswordKey string `json:"password_key,omitempty" yaml:"password_key"`
	Type        string `json:"type,omitempty" yaml:"type"` // password (default) | token
	Note        string `json:"note,omitempty" yaml:"note"`
}

type Recipe struct {
	ID             string       `json:"id" yaml:"id"`
	Name           string       `json:"name" yaml:"name"`
	Version        string       `json:"version" yaml:"version"`
	Category       string       `json:"category" yaml:"category"`
	Summary        string       `json:"summary" yaml:"summary"`
	Description    string       `json:"description" yaml:"description"`
	Website        string       `json:"website" yaml:"website"`
	License        string       `json:"license" yaml:"license"`
	Badge          string       `json:"badge" yaml:"badge"` // open | limits
	Limits         string       `json:"limits,omitempty" yaml:"limits"`
	Replaces       []string     `json:"replaces,omitempty" yaml:"replaces"`
	MinRAMMB       int          `json:"min_ram_mb,omitempty" yaml:"min_ram_mb"`
	MinDiskGB      int          `json:"min_disk_gb,omitempty" yaml:"min_disk_gb"`
	RequiresDomain bool         `json:"requires_domain,omitempty" yaml:"requires_domain"`
	Web            *Web         `json:"web,omitempty" yaml:"web"`
	Inputs         []Input      `json:"inputs,omitempty" yaml:"inputs"`
	Secrets        []Secret     `json:"secrets,omitempty" yaml:"secrets"`
	Derived        []Derived    `json:"derived,omitempty" yaml:"derived"`
	Dirs           []Dir        `json:"dirs,omitempty" yaml:"dirs"`
	Files          []File       `json:"files,omitempty" yaml:"files"`
	Hooks          Hooks        `json:"hooks" yaml:"hooks"`
	PublicPorts    []PublicPort `json:"public_ports,omitempty" yaml:"public_ports"`
	Elevated       []Elevation  `json:"elevated,omitempty" yaml:"elevated"`
	HostMounts     []HostMount  `json:"host_mounts,omitempty" yaml:"host_mounts"`
	// GPU lists the services that can use the server's graphics card
	// (/dev/dri: Intel Quick Sync, AMD VAAPI) for video transcoding. The
	// admin opts in at install; the agent then adds the device in a
	// compose.gpu.yml next to compose.yml. compose.yml itself never has devices.
	GPU     []string `json:"gpu,omitempty" yaml:"gpu"`
	Logins  []Login  `json:"logins,omitempty" yaml:"logins"`
	Notes   string   `json:"notes,omitempty" yaml:"notes"`
	Compose string   `json:"compose" yaml:"-"`
	Images  []string `json:"images" yaml:"-"`

	elevated map[string]bool
}

// Entry is one signed recipe; Recipe holds the exact signed bytes.
type Entry struct {
	Recipe string `json:"recipe"`
	Sig    string `json:"sig"`
}

type Catalog struct {
	Version string  `json:"version"`
	Apps    []Entry `json:"apps"`
}

var (
	idRe       = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)
	keyRe      = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,40}$`)
	varRe      = regexp.MustCompile(`\$\$|\$\{([A-Za-z_][A-Za-z0-9_]*)(:?[-?][^}]*)?\}|\$([A-Za-z_][A-Za-z0-9_]*)`)
	pathRe     = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)
	inputTypes = map[string]bool{"text": true, "email": true, "username": true, "slug": true, "url": true, "select": true, "password": true}
	categories = map[string]bool{"websites": true, "office": true, "business": true, "communication": true, "monitoring": true, "security": true,
		"automation": true, "iot": true, "developer": true, "databases": true, "analytics": true, "backups": true, "ai": true, "media": true}
)

// Vars lists the ${VAR} names used in s ($$ is a literal dollar).
func Vars(s string) []string {
	var out []string
	for _, m := range varRe.FindAllStringSubmatch(s, -1) {
		if m[0] == "$$" {
			continue
		}
		if m[1] != "" {
			out = append(out, m[1])
		} else if m[3] != "" {
			out = append(out, m[3])
		}
	}
	return out
}

var braceRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// BraceVars lists the ${VAR} names the agent fills in (files, hooks, logins).
func BraceVars(s string) []string {
	var out []string
	for _, m := range braceRe.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return out
}

// Declared returns every variable the recipe may use.
func (r *Recipe) Declared() map[string]bool {
	d := map[string]bool{}
	for _, v := range SystemVars {
		d[v] = true
	}
	if r.Web != nil && r.Web.BasicAuth {
		for _, v := range BasicAuthVars {
			d[v] = true
		}
	}
	for _, i := range r.Inputs {
		d[i.Key] = true
	}
	for _, s := range r.Secrets {
		d[s.Key] = true
	}
	for _, x := range r.Derived {
		d[x.Key] = true
	}
	return d
}

// Load reads one app folder.
func Load(dir string) (*Recipe, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "app.yaml"))
	if err != nil {
		return nil, err
	}
	var r Recipe
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("app.yaml: %w", err)
	}
	compose, err := os.ReadFile(filepath.Join(dir, "compose.yml"))
	if err != nil {
		return nil, err
	}
	r.Compose = string(compose)
	for i := range r.Files {
		if r.Files[i].Source == "" || !pathRe.MatchString(r.Files[i].Source) {
			return nil, fmt.Errorf("file %s: source must be a relative path", r.Files[i].Path)
		}
		b, err := os.ReadFile(filepath.Join(dir, r.Files[i].Source))
		if err != nil {
			return nil, err
		}
		r.Files[i].Content = string(b)
	}
	if err := r.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", r.ID, err)
	}
	if filepath.Base(dir) != r.ID {
		return nil, fmt.Errorf("folder %s holds app %s", filepath.Base(dir), r.ID)
	}
	return &r, nil
}

// Validate checks a recipe against the catalog rules (see catalog/README.md).
func (r *Recipe) Validate() error {
	var errs []string
	bad := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	if !idRe.MatchString(r.ID) {
		bad("id %q", r.ID)
	}
	if r.Name == "" || r.Version == "" || r.Summary == "" || r.License == "" || r.Website == "" {
		bad("name, version, summary, license and website are required")
	}
	if !categories[r.Category] {
		bad("unknown category %q", r.Category)
	}
	if r.Badge != "open" && r.Badge != "limits" {
		bad("badge must be open or limits")
	}
	if r.Badge == "limits" && r.Limits == "" {
		bad("badge limits needs the limits text")
	}
	seen := map[string]bool{}
	for _, v := range SystemVars {
		seen[v] = true
	}
	key := func(k, what string) {
		if !keyRe.MatchString(k) {
			bad("%s key %q", what, k)
		}
		if seen[k] {
			bad("%s key %q declared twice or reserved", what, k)
		}
		seen[k] = true
	}
	for _, i := range r.Inputs {
		key(i.Key, "input")
		if !inputTypes[i.Type] {
			bad("input %s: type %q", i.Key, i.Type)
		}
		if i.Type == "select" && len(i.Options) == 0 {
			bad("input %s: select needs options", i.Key)
		}
	}
	for _, s := range r.Secrets {
		key(s.Key, "secret")
		if s.Length != 0 && (s.Length < 12 || s.Length > 128) {
			bad("secret %s: length 12-128", s.Key)
		}
		if s.Format != "" && s.Format != "alnum" && s.Format != "hex" {
			bad("secret %s: format %q", s.Key, s.Format)
		}
	}
	isSecret := func(k string) bool {
		for _, s := range r.Secrets {
			if s.Key == k {
				return true
			}
		}
		return false
	}
	for _, x := range r.Derived {
		key(x.Key, "derived")
		switch {
		case x.Bcrypt != "" && x.JWTSecret == "":
			if !isSecret(x.Bcrypt) {
				bad("derived %s: bcrypt of unknown secret %q", x.Key, x.Bcrypt)
			}
		case x.JWTSecret != "" && x.Bcrypt == "":
			if !isSecret(x.JWTSecret) || !regexp.MustCompile(`^[a-z_]{1,32}$`).MatchString(x.JWTRole) {
				bad("derived %s: jwt needs a known jwt_secret and a jwt_role", x.Key)
			}
		default:
			bad("derived %s: set bcrypt or jwt_secret", x.Key)
		}
	}
	elevated := map[string]bool{}
	for _, e := range r.Elevated {
		if _, ok := ElevationKinds[e.Kind]; !ok || strings.TrimSpace(e.Why) == "" {
			bad("elevated %q needs a known kind and a reason", e.Kind)
		}
		elevated[e.Kind] = true
	}
	r.elevated = elevated
	declared := r.Declared()
	if r.Web != nil && r.Web.BasicAuth {
		for _, v := range BasicAuthVars {
			if seen[v] {
				bad("%s is set by basic_auth", v)
			}
		}
	}
	// compose.yml is filled in by Docker Compose ($VAR and ${VAR}); files,
	// hooks and logins by the agent, which only replaces ${VAR}.
	checkWith := func(vars func(string) []string, where, s string) {
		for _, v := range vars(s) {
			if !declared[v] {
				bad("%s uses undeclared ${%s}", where, v)
			}
		}
	}
	check := func(where, s string) { checkWith(BraceVars, where, s) }
	for _, d := range r.Dirs {
		if !pathRe.MatchString(d.Path) || strings.Contains(d.Path, "..") {
			bad("dir %q must be relative", d.Path)
		}
	}
	for _, f := range r.Files {
		if !pathRe.MatchString(f.Path) || strings.Contains(f.Path, "..") || f.Path == "compose.yml" || f.Path == ".env" || f.Path == "docker-compose.yml" {
			bad("file %q must be a relative path inside the app", f.Path)
		}
		if f.Template {
			check("file "+f.Path, f.Content)
		}
		if f.Mode != "" {
			if m, err := strconv.ParseUint(f.Mode, 8, 32); err != nil || m > 0o777 {
				bad("file %s: mode %q", f.Path, f.Mode)
			}
		}
	}
	for _, h := range append(append([]Hook{}, r.Hooks.BeforeUp...), r.Hooks.AfterUp...) {
		if h.Via != "run" && h.Via != "exec" {
			bad("hook via %q", h.Via)
		}
		if len(h.Run) < 2 {
			bad("hook needs a service and a command")
		}
		for _, a := range h.Run {
			check("hook", a)
		}
		check("hook user", h.User)
		if h.Retries > 60 || h.DelayS > 60 {
			bad("hook retries/delay too large")
		}
	}
	for _, l := range r.Logins {
		check("login "+l.Name, l.URL+" "+l.User)
		if l.PasswordKey != "" && !declared[l.PasswordKey] {
			bad("login %s: unknown password_key %s", l.Name, l.PasswordKey)
		}
	}
	for _, p := range r.PublicPorts {
		if p.Port < 1 || p.Port > 65535 || (p.Proto != "tcp" && p.Proto != "udp") {
			bad("public port %d/%s", p.Port, p.Proto)
		}
	}
	for _, m := range r.HostMounts {
		if !m.RO || !filepath.IsAbs(m.Path) || filepath.Clean(m.Path) != m.Path {
			bad("host mount %q must be an absolute, clean, read-only path", m.Path)
		}
	}
	checkWith(Vars, "compose.yml", r.Compose)
	images, cerrs := r.checkCompose()
	errs = append(errs, cerrs...)
	r.Images = images
	if r.Web != nil {
		if r.Web.Port < 1 || r.Web.Port > 65535 {
			bad("web port")
		}
		if !strings.Contains(r.Compose, "127.0.0.1:${APP_PORT}:") {
			bad("web apps publish 127.0.0.1:${APP_PORT}:<port>")
		}
	}
	if r.RequiresDomain && r.Web == nil {
		bad("requires_domain without web")
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

var allowedServiceKeys = map[string]bool{
	"image": true, "restart": true, "environment": true, "volumes": true, "ports": true, "depends_on": true, "command": true,
	"entrypoint": true, "user": true, "profiles": true, "expose": true, "networks": true, "extra_hosts": true, "ulimits": true,
	"healthcheck": true, "working_dir": true, "labels": true, "shm_size": true, "tmpfs": true, "stop_grace_period": true, "init": true,
	"logging": true, "hostname": true, "read_only": true, "stop_signal": true, "env_file": true,
}

// Keys a service may use only with the matching elevation.
var elevatedServiceKeys = map[string]string{"cap_add": "", "sysctls": "net-admin", "pid": "host-pid", "network_mode": "host-network", "security_opt": "host-pid"}

// Capabilities per elevation.
var allowedCaps = map[string][]string{"net-admin": {"NET_ADMIN", "SYS_MODULE"}, "host-pid": {"SYS_PTRACE"}}

// checkCompose enforces the sandbox rules on the compose file.
func (r *Recipe) checkCompose() (images []string, errs []string) {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(r.Compose), &doc); err != nil {
		return nil, []string{"compose.yml: " + err.Error()}
	}
	for k := range doc {
		if k != "services" && k != "networks" && !strings.HasPrefix(k, "x-") {
			errs = append(errs, "compose: top-level "+k+" not allowed (data lives in the app folder)")
		}
	}
	services, _ := doc["services"].(map[string]any)
	if len(services) == 0 {
		return nil, append(errs, "compose: no services")
	}
	public := map[string]bool{}
	for _, p := range r.PublicPorts {
		public[fmt.Sprintf("%d:%d", p.Port, p.Port)+map[bool]string{true: "/udp", false: ""}[p.Proto == "udp"]] = true
	}
	mounts := map[string]bool{}
	for _, m := range r.HostMounts {
		mounts[m.Path] = true
	}
	names := make([]string, 0, len(services))
	for n := range services {
		names = append(names, n)
	}
	sort.Strings(names)
	webFound := r.Web == nil
	for _, name := range names {
		svc, _ := services[name].(map[string]any)
		if svc == nil {
			errs = append(errs, "service "+name+": empty")
			continue
		}
		if r.Web != nil && name == r.Web.Service {
			webFound = true
		}
		for k := range svc {
			need, special := elevatedServiceKeys[k]
			switch {
			case allowedServiceKeys[k] || strings.HasPrefix(k, "<<"):
			case special && need != "" && !r.elevated[need]:
				errs = append(errs, fmt.Sprintf("service %s: %s needs elevated %s", name, k, need))
			case special:
			default:
				errs = append(errs, fmt.Sprintf("service %s: %s not allowed", name, k))
			}
		}
		for _, c := range list(svc["cap_add"]) {
			ok := false
			for kind, caps := range allowedCaps {
				for _, a := range caps {
					ok = ok || (r.elevated[kind] && c == a)
				}
			}
			if !ok {
				errs = append(errs, fmt.Sprintf("service %s: capability %v not allowed", name, c))
			}
		}
		if v, ok := svc["pid"]; ok && v != "host" {
			errs = append(errs, fmt.Sprintf("service %s: pid may only be host", name))
		}
		if v, ok := svc["network_mode"]; ok && v != "host" {
			errs = append(errs, fmt.Sprintf("service %s: network_mode may only be host", name))
		}
		for _, o := range list(svc["security_opt"]) {
			if o != "apparmor:unconfined" {
				errs = append(errs, fmt.Sprintf("service %s: security_opt %v not allowed", name, o))
			}
		}
		if _, ok := svc["network_mode"]; ok && len(list(svc["ports"])) > 0 {
			errs = append(errs, fmt.Sprintf("service %s: host network has no port mappings", name))
		}
		img, _ := svc["image"].(string)
		tag := img[strings.LastIndex(img, "/")+1:]
		if img == "" || !strings.Contains(tag, ":") || strings.HasSuffix(img, ":latest") {
			errs = append(errs, fmt.Sprintf("service %s: image must be pinned to a tag", name))
		} else {
			images = append(images, img)
		}
		envFiles := list(svc["env_file"])
		if f, ok := svc["env_file"].(string); ok {
			envFiles = []any{f}
		}
		for _, f := range envFiles {
			if p, _ := f.(string); !strings.HasPrefix(p, "./") || strings.Contains(p, "..") {
				errs = append(errs, fmt.Sprintf("service %s: env_file %v must be ./relative", name, f))
			}
		}
		if ro, ok := svc["read_only"]; ok && ro != true {
			errs = append(errs, "service "+name+": read_only must be true if set")
		}
		for _, v := range list(svc["volumes"]) {
			src, ro := "", false
			switch x := v.(type) {
			case string:
				parts := strings.Split(x, ":")
				src = parts[0]
				ro = len(parts) > 2 && strings.Contains(parts[2], "ro")
			case map[string]any:
				src, _ = x["source"].(string)
				ro, _ = x["read_only"].(bool)
				if t, _ := x["type"].(string); t != "" && t != "bind" {
					errs = append(errs, fmt.Sprintf("service %s: volume type %s not allowed", name, t))
				}
			}
			switch {
			case strings.HasPrefix(src, "./") && !strings.Contains(src, ".."):
			case mounts[src] && ro:
			case src == "/var/run/docker.sock" && r.elevated["docker-socket"]:
			case strings.Contains(src, "docker.sock"):
				errs = append(errs, fmt.Sprintf("service %s: the Docker socket needs elevated docker-socket", name))
			default:
				errs = append(errs, fmt.Sprintf("service %s: volume %q must be ./relative or a declared read-only host mount", name, src))
			}
		}
		for _, p := range list(svc["ports"]) {
			s, _ := p.(string)
			if s == "" {
				errs = append(errs, fmt.Sprintf("service %s: ports use the short string form", name))
				continue
			}
			if !strings.HasPrefix(s, "127.0.0.1:${APP_PORT}:") && !public[s] {
				errs = append(errs, fmt.Sprintf("service %s: port %q is neither 127.0.0.1:${APP_PORT}:<port> nor a declared public port", name, s))
			}
		}
		// One-off helpers (profiles, run by hooks) may run as root to copy or
		// prepare files; long-running services may not ask for it.
		if u, ok := svc["user"].(string); ok && svc["profiles"] == nil && (u == "0" || u == "root" || strings.HasPrefix(u, "0:")) {
			errs = append(errs, fmt.Sprintf("service %s: no explicit root user", name))
		}
	}
	if !webFound {
		errs = append(errs, "web service "+r.Web.Service+" not in compose")
	}
	if len(r.GPU) > 3 {
		errs = append(errs, "gpu: at most 3 services")
	}
	for _, g := range r.GPU {
		if _, ok := services[g]; !ok {
			errs = append(errs, "gpu: service "+g+" not in compose")
		}
	}
	return images, errs
}

func list(v any) []any {
	l, _ := v.([]any)
	return l
}

// JSON returns the canonical bytes that get signed.
func (r *Recipe) JSON() ([]byte, error) { return json.Marshal(r) }

// Build loads, validates and signs every app under dir/apps.
func Build(dir, version string, key ed25519.PrivateKey) (*Catalog, []byte, string, error) {
	entries, err := os.ReadDir(filepath.Join(dir, "apps"))
	if err != nil {
		return nil, nil, "", err
	}
	c := &Catalog{Version: version, Apps: []Entry{}}
	var errs []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		r, err := Load(filepath.Join(dir, "apps", e.Name()))
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		raw, _ := r.JSON()
		c.Apps = append(c.Apps, Entry{Recipe: string(raw), Sig: sign(key, RecipeContext, raw)})
	}
	if len(errs) > 0 {
		return nil, nil, "", errors.New(strings.Join(errs, "\n"))
	}
	raw, err := json.MarshalIndent(c, "", " ")
	if err != nil {
		return nil, nil, "", err
	}
	return c, raw, sign(key, CatalogContext, raw), nil
}

func sign(key ed25519.PrivateKey, ctx string, msg []byte) string {
	if key == nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, append([]byte(ctx), msg...)))
}

func verify(pub ed25519.PublicKey, ctx string, msg []byte, sig string) bool {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(sig))
	return err == nil && len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, append([]byte(ctx), msg...), b)
}

var ErrBadSignature = errors.New("bad_signature")

// VerifyCatalog checks the whole catalog's signature.
func VerifyCatalog(pub ed25519.PublicKey, raw []byte, sig string) (*Catalog, error) {
	if !verify(pub, CatalogContext, raw, sig) {
		return nil, ErrBadSignature
	}
	var c Catalog
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// VerifyRecipe checks one recipe's signature and parses it. pub == nil skips
// the check (agents in dev_mode only).
func VerifyRecipe(pub ed25519.PublicKey, raw []byte, sig string) (*Recipe, error) {
	if pub != nil && !verify(pub, RecipeContext, raw, sig) {
		return nil, ErrBadSignature
	}
	var r Recipe
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	if !idRe.MatchString(r.ID) || r.Compose == "" {
		return nil, errors.New("not a recipe")
	}
	return &r, nil
}
