// Package wordpress finds WordPress sites on this server and looks after
// them: versions, plugins and themes, updates with a backup first and a
// health check after (rolled back when the site breaks), backups of files
// and database, restores, plugin switches and integrity checks.
//
// Reading needs nothing but the files. Changes run WP-CLI as the site's own
// owner (never as root), from a release pinned by its SHA-512. Backups use
// tar and mysqldump with the site's own database login from wp-config.php,
// passed in a private options file.
package wordpress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ExecOpts: how one external command runs.
type ExecOpts struct {
	Stdin  io.Reader
	Stdout io.Writer // when set, stdout goes here instead of being returned
	Dir    string
}

// Exec runs a command; tests replace it.
type Exec func(ctx context.Context, o ExecOpts, name string, args ...string) ([]byte, error)

// WP finds and changes WordPress sites. Zero values are the defaults.
type WP struct {
	Roots     []string // where to look; default DefaultRoots
	BackupDir string   // default /var/backups/fleet-wp
	ToolDir   string   // where WP-CLI is kept; default /usr/local/lib/fleet-agent
	Exec      Exec
	HTTP      *http.Client
	OwnerOf   func(path string) string // tests replace it
	PHP       string                   // PHP binary for WP-CLI; default: found on the server
	Now       func() time.Time

	locks sync.Map // site path -> *sync.Mutex
}

// DefaultRoots and how deep to look under each.
var DefaultRoots = map[string]int{"/home": 6, "/var/www": 5, "/www/wwwroot": 3, "/srv": 4, "/usr/share/nginx": 3}

// Site is one WordPress installation.
type Site struct {
	Path      string `json:"path"`
	URL       string `json:"url,omitempty"`
	Owner     string `json:"owner,omitempty"`
	Version   string `json:"version"`
	Multisite bool   `json:"multisite"`
	Debug     bool   `json:"debug"`
	DBName    string `json:"db_name,omitempty"`
	Plugins   []Item `json:"plugins"`
	Themes    []Item `json:"themes"`
	CLI       bool   `json:"cli"`             // plugin status and site URL came from WP-CLI
	Note      string `json:"note,omitempty"`  // why WP-CLI could not be used
	Error     string `json:"error,omitempty"` // what could not be read
}

// Item is a plugin or a theme.
type Item struct {
	Slug    string `json:"slug"`
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	Status  string `json:"status,omitempty"` // active | inactive | active-network | must-use | parent (themes) — with WP-CLI only
	Update  string `json:"update,omitempty"` // newer version WordPress knows of (WP-CLI)
	Auto    bool   `json:"auto,omitempty"`   // auto-updates on
}

// --- defaults ----------------------------------------------------------------

func (w *WP) exec(ctx context.Context, o ExecOpts, name string, args ...string) ([]byte, error) {
	if w.Exec != nil {
		return w.Exec(ctx, o, name, args...)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin, cmd.Dir = o.Stdin, o.Dir
	var stdout, stderr bytes.Buffer
	if o.Stdout != nil {
		cmd.Stdout = o.Stdout
	} else {
		cmd.Stdout = &stdout
	}
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if len(msg) > 600 {
			msg = msg[len(msg)-600:]
		}
		return stdout.Bytes(), fmt.Errorf("%s: %v: %s", filepath.Base(name), err, msg)
	}
	return stdout.Bytes(), nil
}

func (w *WP) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *WP) backupDir() string {
	if w.BackupDir != "" {
		return w.BackupDir
	}
	return "/var/backups/fleet-wp"
}

func (w *WP) toolDir() string {
	if w.ToolDir != "" {
		return w.ToolDir
	}
	return "/usr/local/lib/fleet-agent"
}

func (w *WP) owner(path string) string {
	if w.OwnerOf != nil {
		return w.OwnerOf(path)
	}
	fi, err := os.Stat(path)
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
	return strconv.Itoa(int(st.Uid))
}

func (w *WP) lock(path string) func() {
	m, _ := w.locks.LoadOrStore(path, &sync.Mutex{})
	mu := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// --- finding sites -----------------------------------------------------------

// skipDirs are never searched: big, not sites, or (cPanel's virtfs) a view of
// the whole system.
var skipDirs = map[string]bool{"node_modules": true, ".git": true, "vendor": true, "wp-content": true, "wp-admin": true, "wp-includes": true,
	"cache": true, ".cache": true, ".trash": true, "tmp": true, "mail": true, "logs": true, ".cpanel": true, "etc": true, "virtfs": true,
	".cagefs": true, "backups": true, ".npm": true, ".composer": true, "proc": true, "lost+found": true, "ssl": true, ".ssh": true}

// Find lists WordPress installations under the roots (at most max).
func (w *WP) Find(max int) []string {
	roots := map[string]int{}
	for _, r := range w.Roots {
		roots[r] = 6
	}
	if len(roots) == 0 {
		roots = DefaultRoots
	}
	seen := map[string]bool{}
	var found []string
	keys := make([]string, 0, len(roots))
	for r := range roots {
		keys = append(keys, r)
	}
	sort.Strings(keys)
	for _, root := range keys {
		depth := roots[root]
		base := strings.Count(filepath.Clean(root), string(os.PathSeparator))
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || len(found) >= max {
				if len(found) >= max {
					return filepath.SkipAll
				}
				return nil
			}
			if !d.IsDir() {
				return nil
			}
			if p != root && (skipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".fleet-")) {
				return filepath.SkipDir
			}
			if strings.Count(p, string(os.PathSeparator))-base > depth {
				return filepath.SkipDir
			}
			if IsSite(p) {
				if real, err := filepath.EvalSymlinks(p); err == nil && !seen[real] {
					seen[real] = true
					found = append(found, p)
				}
			}
			return nil
		})
	}
	sort.Strings(found)
	return found
}

// IsSite: a WordPress core with its wp-config.php here or one folder up.
func IsSite(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, "wp-includes", "version.php")); err != nil {
		return false
	}
	return configPath(dir) != ""
}

func configPath(dir string) string {
	for _, p := range []string{filepath.Join(dir, "wp-config.php"), filepath.Join(filepath.Dir(dir), "wp-config.php")} {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// checkPath: an absolute, clean path to a WordPress site.
func checkPath(p string) (string, error) {
	if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, "\x00\n") {
		return "", errors.New("not a valid site path")
	}
	if !IsSite(p) {
		return "", errors.New("no WordPress site at " + p)
	}
	return p, nil
}

// --- reading one site --------------------------------------------------------

var (
	reVersion = regexp.MustCompile(`\$wp_version\s*=\s*['"]([^'"]+)['"]`)
	reDefine  = regexp.MustCompile(`(?m)(?:^|;|<\?php)\s*define\s*\(\s*['"]([A-Z_]+)['"]\s*,\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"|(true|false|1|0))\s*\)`)
)

// Config is what the console needs from wp-config.php. The password never
// leaves the agent.
type Config struct {
	DBName, DBUser, DBPassword, DBHost string
	Home                               string
	Multisite, Debug                   bool
}

func readConfig(dir string) Config {
	b, _ := os.ReadFile(configPath(dir))
	c := Config{}
	unq := strings.NewReplacer(`\'`, `'`, `\"`, `"`, `\\`, `\`)
	for _, m := range reDefine.FindAllStringSubmatch(string(b), -1) {
		val := unq.Replace(m[2] + m[3])
		on := m[4] == "true" || m[4] == "1"
		switch m[1] {
		case "DB_NAME":
			c.DBName = val
		case "DB_USER":
			c.DBUser = val
		case "DB_PASSWORD":
			c.DBPassword = val
		case "DB_HOST":
			c.DBHost = val
		case "WP_HOME":
			c.Home = val
		case "WP_SITEURL":
			if c.Home == "" {
				c.Home = val
			}
		case "MULTISITE":
			c.Multisite = on
		case "WP_DEBUG":
			c.Debug = on
		}
	}
	return c
}

// Read describes one site from its files (no PHP is run).
func (w *WP) Read(dir string) *Site {
	s := &Site{Path: dir, Plugins: []Item{}, Themes: []Item{}}
	if m := reVersion.FindSubmatch(must(os.ReadFile(filepath.Join(dir, "wp-includes", "version.php")))); m != nil {
		s.Version = string(m[1])
	}
	c := readConfig(dir)
	s.DBName, s.Multisite, s.Debug = c.DBName, c.Multisite, c.Debug
	s.Owner = w.owner(configPath(dir))
	s.URL = strings.TrimRight(c.Home, "/")
	if s.URL == "" {
		if d := domainFromPath(dir); d != "" {
			s.URL = "https://" + d
		}
	}
	content := filepath.Join(dir, "wp-content")
	if entries, err := os.ReadDir(filepath.Join(content, "plugins")); err == nil {
		for _, e := range entries {
			p := filepath.Join(content, "plugins", e.Name())
			switch {
			case e.IsDir():
				files, _ := filepath.Glob(filepath.Join(p, "*.php"))
				for _, f := range files {
					if h := header(f, "Plugin Name"); h["Plugin Name"] != "" {
						s.Plugins = append(s.Plugins, Item{Slug: e.Name(), Name: h["Plugin Name"], Version: h["Version"]})
						break
					}
				}
			case strings.HasSuffix(e.Name(), ".php") && e.Name() != "index.php":
				if h := header(p, "Plugin Name"); h["Plugin Name"] != "" {
					s.Plugins = append(s.Plugins, Item{Slug: strings.TrimSuffix(e.Name(), ".php"), Name: h["Plugin Name"], Version: h["Version"]})
				}
			}
		}
	}
	if entries, err := os.ReadDir(filepath.Join(content, "themes")); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			if h := header(filepath.Join(content, "themes", e.Name(), "style.css"), "Theme Name"); h["Theme Name"] != "" {
				s.Themes = append(s.Themes, Item{Slug: e.Name(), Name: h["Theme Name"], Version: h["Version"]})
			}
		}
	}
	return s
}

func must(b []byte, _ error) []byte { return b }

// header reads WordPress file headers ("Plugin Name: ...") from the first 8 KB.
func header(path, want string) map[string]string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf := make([]byte, 8192)
	n, _ := io.ReadFull(f, buf)
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(buf[:n]))
	for sc.Scan() {
		l := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(sc.Text()), "*#/ \t"))
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k == want || k == "Version" {
			if _, seen := out[k]; !seen {
				out[k] = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "*/"))
			}
		}
	}
	if out[want] == "" {
		return nil
	}
	return out
}

var reDomain = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.[a-z]{2,}$`)

// domainFromPath picks the last folder name that looks like a domain
// (/var/www/vhosts/example.com/httpdocs, /home/u/domains/example.com/public_html ...).
func domainFromPath(p string) string {
	parts := strings.Split(p, "/")
	for i := len(parts) - 1; i >= 0; i-- {
		if reDomain.MatchString(parts[i]) {
			return strings.ToLower(parts[i])
		}
	}
	return ""
}

// --- small helpers -----------------------------------------------------------

// siteID names a site's backup folder.
func siteID(path string) string {
	h := sha256.Sum256([]byte(path))
	return hex.EncodeToString(h[:6])
}

var validSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,100}$`)

func slugList(s string) ([]string, error) {
	if s == "" || s == "all" {
		return nil, nil
	}
	var out []string
	for _, x := range strings.Split(s, ",") {
		x = strings.TrimSpace(x)
		if !validSlug.MatchString(x) {
			return nil, fmt.Errorf("not a valid plugin or theme name: %q", x)
		}
		out = append(out, x)
	}
	return out, nil
}
