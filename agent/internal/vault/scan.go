// Package vault finds logins in application config files on the host:
// Laravel-style .env files, WordPress wp-config.php and Docker Compose files.
//
// A scan reports what it found WITHOUT the secret values (path, which key,
// username, host, database). A value leaves the server only when someone
// saves that finding to the panel's vault, through Fetch, which re-reads a
// recognized config file under the scan roots and returns that one value.
package vault

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Finding is one secret in one file, described but not included.
type Finding struct {
	Path     string `json:"path"`
	Kind     string `json:"kind"`  // env | wordpress | compose
	App      string `json:"app"`   // folder or compose service, for display
	Label    string `json:"label"` // "Database (MySQL)", "Mail", "Redis", "AWS", or the key
	Category string `json:"category"`
	Key      string `json:"key"` // the variable holding the secret
	Username string `json:"username,omitempty"`
	Host     string `json:"host,omitempty"`
	Port     string `json:"port,omitempty"`
	Database string `json:"database,omitempty"`
}

type Scanner struct {
	Roots    []string // default /var/www, /srv, /opt, /home
	MaxDepth int      // levels below each root, default 5
	MaxFiles int      // config files parsed per scan, default 2000
	Docker   string   // docker CLI; "" = PATH lookup, "-" = none
}

const maxFileSize = 256 << 10

var skipDirs = map[string]bool{"node_modules": true, "vendor": true, ".git": true, ".cache": true, "cache": true,
	"storage": true, "proc": true, "sys": true, ".npm": true, ".local": true, "tmp": true, "logs": true}

func (s *Scanner) roots(ctx context.Context) []string {
	roots := s.Roots
	if len(roots) == 0 {
		roots = []string{"/var/www", "/srv", "/opt", "/home"}
	}
	return append(append([]string{}, roots...), s.composeDirs(ctx)...)
}

// composeDirs adds the project folders of running Compose stacks, wherever they are.
func (s *Scanner) composeDirs(ctx context.Context) []string {
	bin := s.Docker
	if bin == "-" {
		return nil
	}
	if bin == "" {
		p, err := exec.LookPath("docker")
		if err != nil {
			return nil
		}
		bin = p
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "ps", "--format", `{{.Label "com.docker.compose.project.working_dir"}}`).Output()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var dirs []string
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); l != "" && filepath.IsAbs(l) && !seen[l] {
			seen[l] = true
			dirs = append(dirs, filepath.Clean(l))
		}
	}
	return dirs
}

// kindOf says which parser reads a file, by name; "" = not a config we read.
func kindOf(name string) string {
	switch {
	case name == ".env" || strings.HasPrefix(name, ".env.") && !strings.HasSuffix(name, ".example") && !strings.HasSuffix(name, ".sample") && !strings.HasSuffix(name, ".dist"):
		return "env"
	case name == "wp-config.php":
		return "wordpress"
	case name == "docker-compose.yml" || name == "docker-compose.yaml" || name == "compose.yml" || name == "compose.yaml":
		return "compose"
	}
	return ""
}

// Scan walks the roots and reports every login it recognizes.
func (s *Scanner) Scan(ctx context.Context) []Finding {
	maxDepth, maxFiles := s.MaxDepth, s.MaxFiles
	if maxDepth == 0 {
		maxDepth = 5
	}
	if maxFiles == 0 {
		maxFiles = 2000
	}
	seenFile := map[string]bool{}
	var out []Finding
	files := 0
	for _, root := range s.roots(ctx) {
		root = filepath.Clean(root)
		base := strings.Count(root, string(filepath.Separator))
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || ctx.Err() != nil {
				return nil
			}
			if d.IsDir() {
				if path != root && (skipDirs[d.Name()] || strings.Count(path, string(filepath.Separator))-base > maxDepth) {
					return filepath.SkipDir
				}
				return nil
			}
			kind := kindOf(d.Name())
			if kind == "" || !d.Type().IsRegular() || seenFile[path] || files >= maxFiles {
				return nil
			}
			seenFile[path] = true
			files++
			found, _ := parseFile(path, kind)
			out = append(out, found...)
			return nil
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// ErrNotFound: the path is not a recognized config under the roots, or the key isn't a secret in it.
var ErrNotFound = errors.New("not_found")

// Fetch returns one secret value. The file must be a config the scanner
// itself would read, under the current roots (symlinks resolved), and the key
// must be one the scanner reports for it.
func (s *Scanner) Fetch(ctx context.Context, path, key string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || kindOf(filepath.Base(path)) == "" {
		return "", ErrNotFound
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil || real != path {
		return "", ErrNotFound
	}
	inside := false
	for _, r := range s.roots(ctx) {
		if rr, err := filepath.EvalSymlinks(filepath.Clean(r)); err == nil && strings.HasPrefix(path, rr+string(filepath.Separator)) {
			inside = true
			break
		}
	}
	if !inside {
		return "", ErrNotFound
	}
	_, values := parseFile(path, kindOf(filepath.Base(path)))
	v, ok := values[key]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

// parseFile returns findings and the secret values by key (values never leave via Scan).
func parseFile(path, kind string) ([]Finding, map[string]string) {
	st, err := os.Stat(path)
	if err != nil || st.Size() > maxFileSize {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil
	}
	app := filepath.Base(filepath.Dir(path))
	switch kind {
	case "env":
		return fromEnv(path, app, parseEnv(b))
	case "wordpress":
		return fromWordPress(path, app, b)
	case "compose":
		return fromCompose(path, b)
	}
	return nil, nil
}

func parseEnv(b []byte) map[string]string {
	vars := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(sc.Text()), "export "))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		} else if i := strings.Index(v, " #"); i >= 0 {
			v = strings.TrimSpace(v[:i])
		}
		vars[k] = v
	}
	return vars
}

// placeholder values that are not real secrets.
func placeholder(v string) bool {
	l := strings.ToLower(strings.TrimSpace(v))
	switch l {
	case "", "null", "none", "secret", "password", "changeme", "change-me", "xxx", "your-password", "root", "example":
		return true
	}
	return strings.HasPrefix(l, "${") || strings.HasPrefix(l, "$(") || strings.HasPrefix(l, "<")
}

type group struct {
	label, category, secret, user, host, port, db string
	dbType                                        string
}

// Known families in .env files; anything else ending in _PASSWORD/_SECRET/_TOKEN/_API_KEY is generic.
var envGroups = []group{
	{label: "Database", category: "databases", secret: "DB_PASSWORD", user: "DB_USERNAME", host: "DB_HOST", port: "DB_PORT", db: "DB_DATABASE", dbType: "DB_CONNECTION"},
	{label: "Mail", category: "apps", secret: "MAIL_PASSWORD", user: "MAIL_USERNAME", host: "MAIL_HOST", port: "MAIL_PORT"},
	{label: "Redis", category: "databases", secret: "REDIS_PASSWORD", host: "REDIS_HOST", port: "REDIS_PORT"},
	{label: "AWS", category: "cloud", secret: "AWS_SECRET_ACCESS_KEY", user: "AWS_ACCESS_KEY_ID"},
	{label: "Pusher", category: "cloud", secret: "PUSHER_APP_SECRET", user: "PUSHER_APP_KEY"},
	{label: "Meilisearch", category: "apps", secret: "MEILISEARCH_KEY", host: "MEILISEARCH_HOST"},
}

var genericSecret = regexp.MustCompile(`^[A-Z][A-Z0-9_]*_(PASSWORD|PASS|SECRET|TOKEN|API_KEY|APIKEY|SECRET_KEY)$`)

// Not logins: framework keys and signing secrets.
var notLogins = map[string]bool{"APP_KEY": true, "JWT_SECRET": true, "SESSION_SECRET": true, "NEXTAUTH_SECRET": true,
	"SECRET_KEY_BASE": true, "VITE_PUSHER_APP_KEY": true, "FLEET_INSTALL_SECRET": true}

// Keys that sign or encrypt rather than log in to something.
var signingKey = regexp.MustCompile(`(^|_)(JWT|SESSION|COOKIE|CSRF|SIGNING|ENCRYPTION|HASH|HASHING|INSTALL|NEXTAUTH|AUTH_SECRET)(_|$)`)

func skipKey(k string) bool { return notLogins[k] || signingKey.MatchString(k) }

func fromEnv(path, app string, vars map[string]string) ([]Finding, map[string]string) {
	var out []Finding
	values := map[string]string{}
	used := map[string]bool{}
	for _, g := range envGroups {
		v, ok := vars[g.secret]
		used[g.secret] = true
		if !ok || placeholder(v) {
			continue
		}
		label := g.label
		if t := vars[g.dbType]; t != "" {
			label += " (" + dbName(t) + ")"
		}
		out = append(out, Finding{Path: path, Kind: "env", App: app, Label: label, Category: g.category, Key: g.secret,
			Username: vars[g.user], Host: vars[g.host], Port: vars[g.port], Database: vars[g.db]})
		values[g.secret] = v
	}
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := vars[k]
		if used[k] || skipKey(k) || !genericSecret.MatchString(k) || placeholder(v) {
			continue
		}
		cat := "apps"
		if strings.Contains(k, "AWS") || strings.Contains(k, "CLOUDFLARE") || strings.Contains(k, "STRIPE") || strings.Contains(k, "OPENAI") || strings.Contains(k, "ANTHROPIC") {
			cat = "cloud"
		}
		out = append(out, Finding{Path: path, Kind: "env", App: app, Label: k, Category: cat, Key: k})
		values[k] = v
	}
	return out, values
}

func dbName(t string) string {
	switch strings.ToLower(t) {
	case "mysql":
		return "MySQL"
	case "mariadb":
		return "MariaDB"
	case "pgsql", "postgres", "postgresql":
		return "PostgreSQL"
	case "sqlsrv":
		return "SQL Server"
	}
	return t
}

var wpDefine = regexp.MustCompile(`define\(\s*['"](DB_NAME|DB_USER|DB_PASSWORD|DB_HOST)['"]\s*,\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")\s*\)`)

func fromWordPress(path, app string, b []byte) ([]Finding, map[string]string) {
	vals := map[string]string{}
	for _, m := range wpDefine.FindAllSubmatch(b, -1) {
		v := string(m[2])
		if len(m[3]) > 0 {
			v = string(m[3])
		}
		vals[string(m[1])] = strings.ReplaceAll(strings.ReplaceAll(v, `\'`, `'`), `\\`, `\`)
	}
	pw, ok := vals["DB_PASSWORD"]
	if !ok || placeholder(pw) {
		return nil, nil
	}
	host, port, _ := strings.Cut(vals["DB_HOST"], ":")
	return []Finding{{Path: path, Kind: "wordpress", App: app, Label: "WordPress database (MySQL)", Category: "databases",
		Key: "DB_PASSWORD", Username: vals["DB_USER"], Host: host, Port: port, Database: vals["DB_NAME"]}}, map[string]string{"DB_PASSWORD": pw}
}

// Compose: well-known database images' variables, plus generic *_PASSWORD.
var composeGroups = []group{
	{label: "PostgreSQL", category: "databases", secret: "POSTGRES_PASSWORD", user: "POSTGRES_USER", db: "POSTGRES_DB"},
	{label: "MySQL root", category: "databases", secret: "MYSQL_ROOT_PASSWORD"},
	{label: "MySQL", category: "databases", secret: "MYSQL_PASSWORD", user: "MYSQL_USER", db: "MYSQL_DATABASE"},
	{label: "MariaDB root", category: "databases", secret: "MARIADB_ROOT_PASSWORD"},
	{label: "MariaDB", category: "databases", secret: "MARIADB_PASSWORD", user: "MARIADB_USER", db: "MARIADB_DATABASE"},
	{label: "MongoDB root", category: "databases", secret: "MONGO_INITDB_ROOT_PASSWORD", user: "MONGO_INITDB_ROOT_USERNAME"},
}

func fromCompose(path string, b []byte) ([]Finding, map[string]string) {
	var doc struct {
		Name     string `yaml:"name"`
		Services map[string]struct {
			Environment yaml.Node `yaml:"environment"`
		} `yaml:"services"`
	}
	if yaml.Unmarshal(b, &doc) != nil {
		return nil, nil
	}
	project := doc.Name
	if project == "" {
		project = filepath.Base(filepath.Dir(path))
	}
	names := make([]string, 0, len(doc.Services))
	for n := range doc.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []Finding
	values := map[string]string{}
	for _, svc := range names {
		env := composeEnv(doc.Services[svc].Environment)
		used := map[string]bool{}
		for _, g := range composeGroups {
			v, ok := env[g.secret]
			used[g.secret] = true
			if !ok || placeholder(v) {
				continue
			}
			key := svc + "." + g.secret
			user := env[g.user]
			if strings.HasSuffix(g.label, "root") {
				user = "root"
			}
			if g.secret == "POSTGRES_PASSWORD" && user == "" {
				user = "postgres"
			}
			out = append(out, Finding{Path: path, Kind: "compose", App: project + "/" + svc, Label: g.label, Category: g.category,
				Key: key, Username: user, Host: svc, Database: env[g.db]})
			values[key] = v
		}
		keys := make([]string, 0, len(env))
		for k := range env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if used[k] || skipKey(k) || !genericSecret.MatchString(k) || placeholder(env[k]) {
				continue
			}
			key := svc + "." + k
			out = append(out, Finding{Path: path, Kind: "compose", App: project + "/" + svc, Label: k, Category: "apps", Key: key})
			values[key] = env[k]
		}
	}
	return out, values
}

// composeEnv reads `environment:` in either map or list form.
func composeEnv(n yaml.Node) map[string]string {
	out := map[string]string{}
	switch n.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			out[n.Content[i].Value] = n.Content[i+1].Value
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if k, v, ok := strings.Cut(c.Value, "="); ok {
				out[k] = v
			}
		}
	}
	return out
}
