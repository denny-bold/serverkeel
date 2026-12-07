package wordpress

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// --- backups -----------------------------------------------------------------

// Backup is one archive of a site's files and database.
type Backup struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	Created string `json:"created"` // RFC 3339
}

var (
	validBackup = regexp.MustCompile(`^\d{8}-\d{6}-[a-z0-9-]{1,32}\.tar\.gz$`)
	validLabel  = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
)

// Left out of backups: caches and other backup plugins' archives.
var backupExcludes = []string{"./wp-content/cache", "./wp-content/upgrade", "./wp-content/updraft", "./wp-content/ai1wm-backups",
	"./wp-content/backups-dup-lite", "./wp-content/backup-db", "./wp-content/uploads/backwpup*", "./wp-content/wflogs", "*.log", "./.fleet-*"}

func (w *WP) siteBackups(path string) string { return filepath.Join(w.backupDir(), siteID(path)) }

// Backups lists a site's archives, newest first.
func (w *WP) Backups(path string) ([]Backup, error) {
	if _, err := checkPath(path); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(w.siteBackups(path))
	if errors.Is(err, os.ErrNotExist) {
		return []Backup{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []Backup{}
	for _, e := range entries {
		if !validBackup.MatchString(e.Name()) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, Backup{Name: e.Name(), Size: fi.Size(), Created: fi.ModTime().UTC().Format(time.RFC3339)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out, nil
}

// MakeBackup archives the site's files and a dump of its database, then keeps
// only the newest keep archives.
func (w *WP) MakeBackup(ctx context.Context, path, label string, keep int, log io.Writer) (*Backup, error) {
	if _, err := checkPath(path); err != nil {
		return nil, err
	}
	defer w.lock(path)()
	return w.backup(ctx, path, label, keep, log)
}

func (w *WP) backup(ctx context.Context, path, label string, keep int, log io.Writer) (*Backup, error) {
	if !validLabel.MatchString(label) {
		label = "manual"
	}
	if keep < 1 || keep > 30 {
		keep = 5
	}
	dir := w.siteBackups(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	size := dirSize(path)
	if free := freeBytes(dir); free >= 0 && free < size+size/10+(200<<20) {
		return nil, fmt.Errorf("not enough free space for a backup: the site is %d MB, %d MB free in %s", size>>20, free>>20, w.backupDir())
	}
	tmp, err := os.MkdirTemp(dir, ".work-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)

	fmt.Fprintf(log, "Backing up %s (%d MB of files)…\n", path, size>>20)
	c := readConfig(path)
	dump := filepath.Join(tmp, "fleet-db.sql")
	if c.DBName != "" {
		if err := w.dumpDB(ctx, c, dump); err != nil {
			return nil, fmt.Errorf("database dump: %v", err)
		}
		fi, _ := os.Stat(dump)
		fmt.Fprintf(log, "Database %s dumped (%d KB).\n", c.DBName, fi.Size()>>10)
	}
	name := w.now().UTC().Format("20060102-150405") + "-" + label + ".tar.gz"
	part := filepath.Join(tmp, name)
	args := []string{"-czf", part}
	for _, x := range backupExcludes {
		args = append(args, "--exclude="+x)
	}
	args = append(args, "-C", path, ".")
	if c.DBName != "" {
		args = append(args, "-C", tmp, "fleet-db.sql")
	}
	if _, err := w.exec(ctx, ExecOpts{}, "tar", args...); err != nil {
		return nil, fmt.Errorf("archive: %v", err)
	}
	final := filepath.Join(dir, name)
	if err := os.Rename(part, final); err != nil {
		return nil, err
	}
	fi, _ := os.Stat(final)
	fmt.Fprintf(log, "Backup %s saved (%d MB).\n", name, fi.Size()>>20)
	if list, err := w.Backups(path); err == nil {
		for _, old := range list[min(keep, len(list)):] {
			_ = os.Remove(filepath.Join(dir, old.Name))
		}
	}
	return &Backup{Name: name, Size: fi.Size(), Created: fi.ModTime().UTC().Format(time.RFC3339)}, nil
}

// DeleteBackup removes one archive.
func (w *WP) DeleteBackup(path, name string) error {
	if _, err := checkPath(path); err != nil {
		return err
	}
	if !validBackup.MatchString(name) {
		return errors.New("not a valid backup name")
	}
	return os.Remove(filepath.Join(w.siteBackups(path), name))
}

// Restore puts files and database back from an archive. The database goes in
// first; the files are unpacked next to the site and swapped in, so a failed
// unpack leaves the site as it was.
func (w *WP) Restore(ctx context.Context, path, name string, log io.Writer) error {
	if _, err := checkPath(path); err != nil {
		return err
	}
	defer w.lock(path)()
	return w.restore(ctx, path, name, log)
}

func (w *WP) restore(ctx context.Context, path, name string, log io.Writer) error {
	if !validBackup.MatchString(name) {
		return errors.New("not a valid backup name")
	}
	archive := filepath.Join(w.siteBackups(path), name)
	if _, err := os.Stat(archive); err != nil {
		return errors.New("that backup is not on the server any more")
	}
	stamp := w.now().UTC().Format("20060102150405")
	work := filepath.Join(filepath.Dir(path), ".fleet-restore-"+filepath.Base(path)+"-"+stamp)
	if err := os.Mkdir(work, 0o700); err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			os.RemoveAll(work)
		}
	}()
	fmt.Fprintf(log, "Unpacking %s…\n", name)
	if _, err := w.exec(ctx, ExecOpts{}, "tar", "-xzf", archive, "-C", work); err != nil {
		return fmt.Errorf("unpack: %v", err)
	}
	dump := filepath.Join(work, "fleet-db.sql")
	if _, err := os.Stat(dump); err == nil {
		c := readConfig(work)
		if c.DBName == "" {
			c = readConfig(path)
		}
		fmt.Fprintf(log, "Loading database %s…\n", c.DBName)
		if err := w.loadDB(ctx, c, dump); err != nil {
			return fmt.Errorf("database: %v (the files were not changed)", err)
		}
		_ = os.Remove(dump)
	}
	old := filepath.Join(filepath.Dir(path), ".fleet-old-"+filepath.Base(path)+"-"+stamp)
	if err := os.Rename(path, old); err != nil {
		return err
	}
	if err := os.Rename(work, path); err != nil {
		_ = os.Rename(old, path)
		return err
	}
	cleanup = false
	_ = os.RemoveAll(old)
	fmt.Fprintln(log, "Files restored.")
	return nil
}

// --- database ----------------------------------------------------------------

// dbClient writes the site's database login to a private options file.
func dbClient(c Config, dir string) (string, error) {
	f, err := os.CreateTemp(dir, ".my-*.cnf")
	if err != nil {
		return "", err
	}
	defer f.Close()
	if err := f.Chmod(0o600); err != nil {
		return "", err
	}
	host, port, socket := c.DBHost, "", ""
	if host == "" {
		host = "localhost"
	}
	if h, rest, ok := strings.Cut(host, ":"); ok {
		host = h
		if strings.HasPrefix(rest, "/") {
			socket = rest
		} else if _, err := strconv.Atoi(rest); err == nil {
			port = rest
		}
	}
	fmt.Fprintf(f, "[client]\nuser=%q\npassword=%q\nhost=%q\n", c.DBUser, c.DBPassword, host)
	if port != "" {
		fmt.Fprintf(f, "port=%s\n", port)
	}
	if socket != "" {
		fmt.Fprintf(f, "socket=%q\n", socket)
	}
	return f.Name(), nil
}

func firstBin(names ...string) string {
	for _, n := range names {
		for _, d := range []string{"/usr/bin/", "/usr/local/bin/", "/usr/local/mysql/bin/", "/www/server/mysql/bin/"} {
			if executable(d + n) {
				return d + n
			}
		}
	}
	return names[0]
}

func (w *WP) dumpDB(ctx context.Context, c Config, to string) error {
	cnf, err := dbClient(c, filepath.Dir(to))
	if err != nil {
		return err
	}
	defer os.Remove(cnf)
	f, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = w.exec(ctx, ExecOpts{Stdout: f}, firstBin("mysqldump", "mariadb-dump"), "--defaults-extra-file="+cnf,
		"--single-transaction", "--quick", "--routines", "--no-tablespaces", "--default-character-set=utf8mb4", c.DBName)
	return err
}

func (w *WP) loadDB(ctx context.Context, c Config, from string) error {
	cnf, err := dbClient(c, filepath.Dir(from))
	if err != nil {
		return err
	}
	defer os.Remove(cnf)
	f, err := os.Open(from)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = w.exec(ctx, ExecOpts{Stdin: f}, firstBin("mysql", "mariadb"), "--defaults-extra-file="+cnf, "--default-character-set=utf8mb4", c.DBName)
	return err
}

// --- updates -----------------------------------------------------------------

// UpdateArgs: what to update on one site.
type UpdateArgs struct {
	Path    string
	URL     string // checked before and after; empty = no check
	Core    string // "" | "minor" | "latest"
	Plugins string // "" | "all" | comma-separated slugs
	Themes  string // "" | "all" | comma-separated slugs
	Backup  bool
	Keep    int
}

// UpdateResult says how it went.
type UpdateResult struct {
	Before     int    `json:"before"` // HTTP status before (0 = not checked or no answer)
	After      int    `json:"after"`
	Backup     string `json:"backup,omitempty"`
	RolledBack bool   `json:"rolled_back"`
	Failed     string `json:"failed,omitempty"` // steps that reported an error
}

// Update backs up (when asked), updates, and checks the home page. If the
// page answered before and fails after, the backup is put back.
func (w *WP) Update(ctx context.Context, a UpdateArgs, log io.Writer) (*UpdateResult, error) {
	if _, err := checkPath(a.Path); err != nil {
		return nil, err
	}
	if a.Core != "" && a.Core != "minor" && a.Core != "latest" {
		return nil, errors.New("core is minor or latest")
	}
	plugins, err := slugList(a.Plugins)
	if err != nil {
		return nil, err
	}
	themes, err := slugList(a.Themes)
	if err != nil {
		return nil, err
	}
	if a.URL != "" && !strings.HasPrefix(a.URL, "https://") && !strings.HasPrefix(a.URL, "http://") {
		return nil, errors.New("not a valid site address")
	}
	if a.Core == "" && a.Plugins == "" && a.Themes == "" {
		return nil, errors.New("nothing to update")
	}
	defer w.lock(a.Path)()
	s := w.Read(a.Path)
	if err := w.EnsureCLI(ctx); err != nil {
		return nil, err
	}
	res := &UpdateResult{}
	if a.URL != "" {
		res.Before = w.probe(ctx, a.URL)
		fmt.Fprintf(log, "Home page before: %s\n", statusWord(res.Before))
	}
	if a.Backup {
		b, err := w.backup(ctx, a.Path, "before-update", a.Keep, log)
		if err != nil {
			return nil, fmt.Errorf("backup failed, nothing was updated: %v", err)
		}
		res.Backup = b.Name
	}
	var failed []string
	step := func(what string, args ...string) {
		fmt.Fprintf(log, "\n$ wp %s\n", strings.Join(args, " "))
		if _, err := w.cli(ctx, s, 15*time.Minute, log, args...); err != nil {
			fmt.Fprintf(log, "%s did not finish: %s\n", what, short(err.Error()))
			failed = append(failed, what)
		}
	}
	if a.Core != "" {
		args := []string{"core", "update"}
		if a.Core == "minor" {
			args = append(args, "--minor")
		}
		step("core", args...)
		step("database", "core", "update-db")
	}
	if a.Plugins == "all" {
		step("plugins", "plugin", "update", "--all")
	} else if len(plugins) > 0 {
		step("plugins", append([]string{"plugin", "update"}, plugins...)...)
	}
	if a.Themes == "all" {
		step("themes", "theme", "update", "--all")
	} else if len(themes) > 0 {
		step("themes", append([]string{"theme", "update"}, themes...)...)
	}
	res.Failed = strings.Join(failed, ",")
	if a.URL != "" {
		res.After = w.probe(ctx, a.URL)
		fmt.Fprintf(log, "\nHome page after: %s\n", statusWord(res.After))
		if healthy(res.Before) && !healthy(res.After) && res.Backup != "" {
			fmt.Fprintln(log, "The site broke during the update: putting the backup back.")
			if err := w.restore(ctx, a.Path, res.Backup, log); err != nil {
				return res, fmt.Errorf("the site broke and the backup could not be put back: %v", err)
			}
			res.RolledBack = true
			res.After = w.probe(ctx, a.URL)
			fmt.Fprintf(log, "Home page after the rollback: %s\n", statusWord(res.After))
		}
	}
	return res, nil
}

func healthy(code int) bool { return code >= 200 && code < 500 }

func statusWord(code int) string {
	if code == 0 {
		return "no answer"
	}
	return "HTTP " + strconv.Itoa(code)
}

// probe fetches the home page; 0 = no answer. A WordPress "critical error"
// page counts as 500 whatever its status.
func (w *WP) probe(ctx context.Context, url string) int {
	client := w.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // status check only
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0
	}
	req.Header.Set("User-Agent", "fleet-agent site check")
	req.Header.Set("Cache-Control", "no-cache")
	res, err := client.Do(req)
	if err != nil {
		return 0
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 256<<10))
	if bytes.Contains(body, []byte("There has been a critical error on this website")) {
		return 500
	}
	return res.StatusCode
}

// --- plugins and checks ------------------------------------------------------

// PluginAction switches one plugin.
func (w *WP) PluginAction(ctx context.Context, path, slug, action string) error {
	if _, err := checkPath(path); err != nil {
		return err
	}
	if !validSlug.MatchString(slug) {
		return errors.New("not a valid plugin name")
	}
	args := map[string][]string{
		"activate": {"plugin", "activate", slug}, "deactivate": {"plugin", "deactivate", slug}, "delete": {"plugin", "delete", slug},
		"auto_on": {"plugin", "auto-updates", "enable", slug}, "auto_off": {"plugin", "auto-updates", "disable", slug},
	}[action]
	if args == nil {
		return errors.New("unknown plugin action")
	}
	defer w.lock(path)()
	if err := w.EnsureCLI(ctx); err != nil {
		return err
	}
	_, err := w.cli(ctx, w.Read(path), 2*time.Minute, nil, args...)
	return err
}

// CheckResult: WordPress files compared with the official checksums.
type CheckResult struct {
	CoreOK         bool     `json:"core_ok"`
	Core           []string `json:"core"`    // files that differ or should not be there
	Plugins        []string `json:"plugins"` // plugins whose files differ
	PluginsChecked bool     `json:"plugins_checked"`
}

var reChecksumFile = regexp.MustCompile(`(?i)(?:doesn't verify against checksum|should not exist|File doesn't exist)[^:]*:\s*(\S+)`)

// Check compares core and plugin files with wordpress.org's checksums.
func (w *WP) Check(ctx context.Context, path string) (*CheckResult, error) {
	if _, err := checkPath(path); err != nil {
		return nil, err
	}
	if err := w.EnsureCLI(ctx); err != nil {
		return nil, err
	}
	s := w.Read(path)
	r := &CheckResult{Core: []string{}, Plugins: []string{}}
	out, err := w.cli(ctx, s, 3*time.Minute, nil, "core", "verify-checksums")
	if errors.Is(err, ErrNoCLI) {
		return nil, err
	}
	r.CoreOK = err == nil
	for _, m := range reChecksumFile.FindAllStringSubmatch(string(out)+" "+errText(err), -1) {
		if len(r.Core) < 100 {
			r.Core = append(r.Core, m[1])
		}
	}
	out, err = w.cli(ctx, s, 5*time.Minute, nil, "plugin", "verify-checksums", "--all", "--format=csv")
	r.PluginsChecked = true
	seen := map[string]bool{}
	for _, l := range strings.Split(string(out)+"\n"+errText(err), "\n") {
		f := strings.Split(strings.TrimSpace(l), ",")
		if len(f) >= 2 && validSlug.MatchString(f[0]) && f[0] != "plugin_name" && !seen[f[0]] {
			seen[f[0]] = true
			r.Plugins = append(r.Plugins, f[0])
		}
	}
	return r, nil
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// --- disk --------------------------------------------------------------------

func dirSize(p string) int64 {
	var total int64
	n := 0
	_ = filepath.WalkDir(p, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if n++; n > 500000 {
			return filepath.SkipAll
		}
		if d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				total += fi.Size()
			}
		}
		return nil
	})
	return total
}

func freeBytes(dir string) int64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return -1
	}
	return int64(st.Bavail) * int64(st.Bsize)
}
