package wordpress

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// WP-CLI, pinned: the agent only ever runs this exact file.
const CLIVersion = "2.12.0"

// cliURL and cliSHA512 are variables only so tests can pin a fake file.
var cliURL = "https://github.com/wp-cli/wp-cli/releases/download/v" + CLIVersion + "/wp-cli-" + CLIVersion + ".phar"

var cliSHA512 = "be928f6b8ca1e8dfb9d2f4b75a13aa4aee0896f8a9a0a1c45cd5d2c98605e6172e6d014dda2e27f88c98befc16c040cbb2bd1bfa121510ea5cdf5f6a30fe8832"

func (w *WP) cliPath() string { return filepath.Join(w.toolDir(), "wp-cli-"+CLIVersion+".phar") }

// HaveCLI: WP-CLI is in place and is the pinned file.
func (w *WP) HaveCLI() bool {
	f, err := os.Open(w.cliPath())
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha512.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == cliSHA512
}

// EnsureCLI downloads the pinned WP-CLI release when it is missing.
func (w *WP) EnsureCLI(ctx context.Context) error {
	if w.HaveCLI() {
		return nil
	}
	if err := os.MkdirAll(w.toolDir(), 0o755); err != nil {
		return err
	}
	client := w.HTTP
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, cliURL, nil)
	res, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("downloading WP-CLI: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("downloading WP-CLI: HTTP %d", res.StatusCode)
	}
	tmp, err := os.CreateTemp(w.toolDir(), ".wp-cli-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	h := sha512.New()
	_, err = io.Copy(io.MultiWriter(tmp, h), io.LimitReader(res.Body, 64<<20))
	tmp.Close()
	if err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != cliSHA512 {
		return errors.New("WP-CLI download did not match its pinned checksum; nothing was installed")
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), w.cliPath())
}

var phpBinRe = regexp.MustCompile(`php[/-]?(\d)\.?(\d{1,2})`)

// php picks the server's default PHP command-line binary, or else the newest
// panel build (cPanel EA, Plesk, LiteSpeed, aaPanel).
func (w *WP) php() string {
	if w.PHP != "" {
		return w.PHP
	}
	for _, c := range []string{"/usr/local/bin/php", "/usr/bin/php"} {
		if executable(c) {
			return c
		}
	}
	best, bestV := "", -1
	for _, g := range []string{"/opt/cpanel/ea-php*/root/usr/bin/php", "/opt/plesk/php/*/bin/php", "/usr/local/lsws/lsphp*/bin/php",
		"/www/server/php/*/bin/php", "/usr/bin/php[0-9]*"} {
		m, _ := filepath.Glob(g)
		for _, c := range m {
			if !executable(c) {
				continue
			}
			v := 0
			if x := phpBinRe.FindStringSubmatch(c); x != nil {
				v = atoi(x[1])*100 + atoi(x[2])
			}
			if v > bestV {
				best, bestV = c, v
			}
		}
	}
	return best
}

func executable(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0
}

func atoi(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			break
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// ErrNoCLI: changes need WP-CLI, which cannot be used for this site.
var ErrNoCLI = errors.New("no_cli")

// cli runs WP-CLI on a site as the site's owner. Plugins and themes are not
// loaded (--skip-plugins --skip-themes) unless loadCode is set.
func (w *WP) cli(ctx context.Context, s *Site, timeout time.Duration, out io.Writer, args ...string) ([]byte, error) {
	if s.Owner == "" || s.Owner == "root" || s.Owner == "0" {
		return nil, fmt.Errorf("%w: the site's files belong to root, and WordPress code is never run as root", ErrNoCLI)
	}
	if !w.HaveCLI() {
		return nil, fmt.Errorf("%w: WP-CLI is not installed yet", ErrNoCLI)
	}
	php := w.php()
	if php == "" {
		return nil, fmt.Errorf("%w: no PHP command-line binary found", ErrNoCLI)
	}
	home := "/tmp"
	if u, err := user.Lookup(s.Owner); err == nil && u.HomeDir != "" {
		home = u.HomeDir
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	argv := []string{"-u", s.Owner, "--", "env", "HOME=" + home, "WP_CLI_CACHE_DIR=/tmp/fleet-wpcli-" + s.Owner, "PATH=/usr/local/bin:/usr/bin:/bin",
		php, "-d", "memory_limit=512M", "-d", "max_execution_time=0", w.cliPath(), "--path=" + s.Path, "--no-color", "--skip-plugins", "--skip-themes"}
	argv = append(argv, args...)
	o := ExecOpts{Dir: s.Path}
	if out != nil {
		o.Stdout = out
	}
	return w.exec(ctx, o, "runuser", argv...)
}

type cliItem struct {
	Name          string `json:"name"`
	Status        string `json:"status"`
	Version       string `json:"version"`
	UpdateVersion string `json:"update_version"`
	AutoUpdate    string `json:"auto_update"`
}

// enrich adds what only WordPress itself knows: the site address, which
// plugins are on, and the updates WordPress has seen.
func (w *WP) enrich(ctx context.Context, s *Site) {
	if out, err := w.cli(ctx, s, 30*time.Second, nil, "option", "get", "siteurl"); err == nil {
		if u := strings.TrimSpace(string(out)); strings.HasPrefix(u, "http") {
			s.URL = strings.TrimRight(u, "/")
		}
	} else {
		if errors.Is(err, ErrNoCLI) {
			s.Note = strings.TrimPrefix(err.Error(), "no_cli: ")
		} else {
			s.Note = "WP-CLI could not load the site: " + short(err.Error())
		}
		return
	}
	merge := func(kind string, list []Item) []Item {
		out, err := w.cli(ctx, s, 45*time.Second, nil, kind, "list", "--format=json", "--fields=name,status,version,update_version,auto_update", "--skip-update-check")
		if err != nil {
			return list
		}
		var items []cliItem
		if json.Unmarshal(lastJSON(out), &items) != nil {
			return list
		}
		byName := map[string]int{}
		for i, it := range list {
			byName[it.Slug] = i
		}
		for _, it := range items {
			i, ok := byName[it.Name]
			if !ok {
				list = append(list, Item{Slug: it.Name, Version: it.Version})
				i = len(list) - 1
			}
			list[i].Status, list[i].Update, list[i].Auto = it.Status, it.UpdateVersion, it.AutoUpdate == "on"
			if list[i].Version == "" {
				list[i].Version = it.Version
			}
		}
		sort.Slice(list, func(a, b int) bool { return list[a].Slug < list[b].Slug })
		return list
	}
	s.Plugins = merge("plugin", s.Plugins)
	s.Themes = merge("theme", s.Themes)
	s.CLI = true
}

// lastJSON: WP-CLI may print PHP notices before its JSON.
func lastJSON(b []byte) []byte {
	if i := strings.LastIndex(string(b), "\n["); i >= 0 {
		return b[i+1:]
	}
	if i := strings.Index(string(b), "["); i >= 0 {
		return b[i:]
	}
	return b
}

func short(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}
