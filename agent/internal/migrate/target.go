package migrate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/denny-bold/fleet-console/agent/internal/platform"
	"github.com/denny-bold/fleet-console/agent/internal/stack"
)

// XferUser is the account the old server pushes as.
const XferUser = "fleetxfer"

// Importer runs on the new server (the one with the web stack).
type Importer struct {
	Dir       string // /var/lib/fleet-import
	Root      string // "/" (tests)
	Run       Runner
	Stack     *stack.Stack
	Platforms *platform.Manager
	Agent     string // path of the fleet-agent binary (for the forced command)
	mu        sync.Mutex
}

func (im *Importer) run() Runner {
	if im.Run == nil {
		return stack.ExecRunner{}
	}
	return im.Run
}

func (im *Importer) path(p string) string {
	if im.Root == "" || im.Root == "/" {
		return p
	}
	return filepath.Join(im.Root, p)
}

func (im *Importer) sh(ctx context.Context, out io.Writer, name string, args ...string) error {
	return im.run().Run(ctx, stack.Cmd{Name: name, Args: args}, out)
}

func (im *Importer) quiet(ctx context.Context, name string, args ...string) (string, error) {
	var b bytes.Buffer
	err := im.run().Run(ctx, stack.Cmd{Name: name, Args: args}, &b)
	return b.String(), err
}

var pubKeyRe = regexp.MustCompile(`^ssh-ed25519 [A-Za-z0-9+/=]{60,100}( [A-Za-z0-9@._-]{0,80})?$`)

// Prepared is what the old server needs to push here.
type Prepared struct {
	User     string   `json:"user"`
	Dir      string   `json:"dir"`
	Port     int      `json:"port"`
	HostKey  string   `json:"host_key"`
	Warnings []string `json:"warnings,omitempty"`
}

// Prepare lets one key push into this job's folder, and nothing else.
func (im *Importer) Prepare(ctx context.Context, id, pubKey string, out io.Writer) (*Prepared, error) {
	if !idRe.MatchString(id) {
		return nil, ErrBadID
	}
	pubKey = strings.TrimSpace(pubKey)
	if !pubKeyRe.MatchString(pubKey) {
		return nil, errors.New("bad public key")
	}
	if !exists(im.path("/usr/sbin/sshd")) {
		return nil, errors.New("this server has no SSH server (install openssh-server) to receive the files")
	}
	if _, err := im.quiet(ctx, "rsync", "--version"); err != nil {
		step(out, "Installing rsync")
		if err := im.sh(ctx, out, "apt-get", "-q", "install", "-y", "--no-install-recommends", "rsync"); err != nil {
			return nil, fmt.Errorf("rsync: %w", err)
		}
	}
	if _, err := im.quiet(ctx, "id", XferUser); err != nil {
		if err := im.sh(ctx, out, "useradd", "--system", "--home-dir", im.Dir, "--no-create-home", "--shell", "/bin/sh", XferUser); err != nil {
			return nil, fmt.Errorf("create the transfer user: %w", err)
		}
	}
	// No password at all ("*"), rather than a locked one ("!"): sshd without
	// PAM refuses keys for locked accounts.
	_ = im.sh(ctx, io.Discard, "usermod", "-p", "*", XferUser)
	in := filepath.Join(im.Dir, id, "in")
	if err := os.MkdirAll(in, 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(im.Dir, 0o711)
	_ = os.Chmod(filepath.Join(im.Dir, id), 0o711)
	if err := im.sh(ctx, io.Discard, "chown", XferUser+":"+XferUser, in); err != nil {
		return nil, err
	}
	agent := im.Agent
	if agent == "" {
		agent, _ = os.Executable()
		if r, err := filepath.EvalSymlinks(agent); err == nil {
			agent = r
		}
	}
	line := fmt.Sprintf(`restrict,command="%s rsync-guard %s" %s fleet-import-%s`, agent, in, strings.Fields(pubKey)[0]+" "+strings.Fields(pubKey)[1], id)
	if err := im.editKeys(id, line); err != nil {
		return nil, err
	}
	p := &Prepared{User: XferUser, Dir: in, Port: 22}
	_ = os.MkdirAll(im.path("/run/sshd"), 0o755)
	if t, err := im.quiet(ctx, "sshd", "-T"); err == nil {
		for _, l := range strings.Split(t, "\n") {
			f := strings.Fields(l)
			if len(f) == 2 && f[0] == "port" {
				fmt.Sscan(f[1], &p.Port)
				break
			}
		}
		for _, l := range strings.Split(t, "\n") {
			f := strings.Fields(l)
			if len(f) >= 2 && (f[0] == "allowusers" || f[0] == "allowgroups") && !strings.Contains(l, XferUser) {
				p.Warnings = append(p.Warnings, "sshd_config has "+f[0]+"; add "+XferUser+" to it or the old server cannot send the files")
			}
		}
	}
	for _, k := range []string{"ssh_host_ed25519_key.pub", "ssh_host_ecdsa_key.pub"} {
		if b, err := os.ReadFile(im.path("/etc/ssh/" + k)); err == nil {
			f := strings.Fields(string(b))
			if len(f) >= 2 {
				p.HostKey = f[0] + " " + f[1]
				break
			}
		}
	}
	if p.HostKey == "" {
		return nil, errors.New("this server has no SSH host key")
	}
	_ = im.sh(ctx, io.Discard, "systemctl", "start", "ssh")
	return p, nil
}

func (im *Importer) keysPath() string { return filepath.Join(im.Dir, ".ssh", "authorized_keys") }

// editKeys replaces this job's line (or removes it when line is "").
func (im *Importer) editKeys(id, line string) error {
	im.mu.Lock()
	defer im.mu.Unlock()
	p := im.keysPath()
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	old, _ := os.ReadFile(p)
	var keep []string
	for _, l := range strings.Split(string(old), "\n") {
		if l != "" && !strings.HasSuffix(l, " fleet-import-"+id) {
			keep = append(keep, l)
		}
	}
	if line != "" {
		keep = append(keep, line)
	}
	content := strings.Join(keep, "\n")
	if content != "" {
		content += "\n"
	}
	// Root owns the file, so the transfer user cannot add keys of its own.
	return os.WriteFile(p, []byte(content), 0o644)
}

// Clean removes the job's key and files.
func (im *Importer) Clean(id string) error {
	if !idRe.MatchString(id) {
		return ErrBadID
	}
	if err := im.editKeys(id, ""); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(im.Dir, id))
}

// ---------------------------------------------------------------- import

type ImportArgs struct {
	ID        string
	File      string // a cPanel backup already on this server (instead of a push)
	Files     bool
	Databases bool
	Mail      bool
}

type ImportedSite struct {
	User    string   `json:"user"`
	Domain  string   `json:"domain"`
	Aliases []string `json:"aliases"`
	PHP     string   `json:"php"`
	DBs     []string `json:"dbs,omitempty"`
	DBUsers []string `json:"db_users,omitempty"`
	TLS     string   `json:"tls,omitempty"`
	TLSErr  string   `json:"tls_error,omitempty"`
	Expires int64    `json:"cert_expires,omitempty"`
}

type ImportedDB struct {
	Name  string            `json:"name"`
	Site  string            `json:"site"`
	Users []string          `json:"users"`
	New   map[string]string `json:"new_passwords,omitempty"` // users that got a new password
}

type ImportedMail struct {
	Domains  []string          `json:"domains"`
	Boxes    int               `json:"boxes"`
	Forwards int               `json:"forwards"`
	New      map[string]string `json:"new_passwords,omitempty"` // mailboxes whose password could not be kept
	Skipped  string            `json:"skipped,omitempty"`
}

type ImportResult struct {
	Panel     string         `json:"panel"`
	Account   string         `json:"account"`
	Sites     []ImportedSite `json:"sites"`
	Databases []ImportedDB   `json:"databases"`
	Mail      ImportedMail   `json:"mail"`
	Cron      int            `json:"cron_lines"`
	Warnings  []string       `json:"warnings"`
}

// Import reads what was pushed (or the backup file) and creates everything.
// A failure removes the sites and databases it made.
func (im *Importer) Import(ctx context.Context, a ImportArgs, out io.Writer) (res *ImportResult, err error) {
	if !idRe.MatchString(a.ID) {
		return nil, ErrBadID
	}
	if im.Stack == nil || im.Stack.Web() == "" {
		return nil, errors.New("install the web stack on this server first")
	}
	if !im.mu.TryLock() {
		return nil, errors.New("another import is running on this server")
	}
	defer im.mu.Unlock()
	work := filepath.Join(im.Dir, a.ID)
	in := filepath.Join(work, "in")
	m, err := im.read(ctx, a, work, in, out)
	if err != nil {
		return nil, err
	}
	res = &ImportResult{Panel: m.Panel, Account: m.Account, Sites: []ImportedSite{}, Databases: []ImportedDB{}, Warnings: append([]string{}, m.Notes...)}
	if err := im.preflight(ctx, m, a, res); err != nil {
		return nil, err
	}

	var undo []func()
	defer func() {
		if err != nil {
			step(out, "Import failed; removing what it created")
			for i := len(undo) - 1; i >= 0; i-- {
				undo[i]()
			}
		}
	}()
	bg := context.WithoutCancel(ctx)

	// Sites, main domain first.
	sort.SliceStable(m.Domains, func(i, j int) bool { return m.Domains[i].Main && !m.Domains[j].Main })
	taken := map[string]bool{}
	roots := map[string]string{} // domain -> public dir
	for _, d := range m.Domains {
		user := im.siteUser(ctx, d.Name, taken)
		taken[user] = true
		php := im.pickPHP(d.PHP)
		if d.PHP != "" && php != d.PHP {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s used PHP %s; it runs on PHP %s here", d.Name, d.PHP, php))
		}
		var aliases []string
		for _, al := range d.Aliases {
			if al != d.Name && im.Stack.DomainsFree(al, nil) == nil && !contains(aliases, al) {
				aliases = append(aliases, al)
			}
		}
		step(out, "Site %s (user %s, PHP %s)", d.Name, user, php)
		st, cerr := im.Stack.CreateSite(ctx, stack.SiteArgs{User: user, Domain: d.Name, Aliases: aliases, PHP: php}, out)
		if cerr != nil {
			return nil, fmt.Errorf("site %s: %w", d.Name, cerr)
		}
		u := user
		undo = append(undo, func() { _, _ = im.Stack.DeleteSite(bg, u, false, false, io.Discard) })
		public := filepath.Join(st.Root, "public")
		roots[d.Name] = public
		res.Sites = append(res.Sites, ImportedSite{User: user, Domain: d.Name, Aliases: st.Aliases, PHP: php, TLS: st.TLS, TLSErr: st.TLSError, Expires: st.Expires})
		if a.Files {
			if err = im.copyFiles(ctx, m, d, public, user, out, res); err != nil {
				return nil, err
			}
		}
	}

	// Databases, with the same users and password hashes.
	if a.Databases && len(m.Databases) > 0 {
		made := map[string]bool{}
		for _, db := range m.Databases {
			step(out, "Database %s", db.Name)
			idb, derr := im.loadDB(ctx, m, db, made, out)
			name := db.Name
			undo = append(undo, func() {
				_ = im.run().Run(bg, stack.Cmd{Name: "mariadb", Stdin: []byte("DROP DATABASE IF EXISTS `" + name + "`;\n")}, io.Discard)
			})
			if derr != nil {
				err = derr
				return nil, err
			}
			res.Databases = append(res.Databases, *idb)
		}
		users := map[string]bool{}
		for u := range made {
			users[u] = true
		}
		undo = append(undo, func() {
			var b strings.Builder
			for u := range users {
				fmt.Fprintf(&b, "DROP USER IF EXISTS '%s'@'localhost';\n", u)
			}
			_ = im.run().Run(bg, stack.Cmd{Name: "mariadb", Stdin: []byte(b.String())}, io.Discard)
		})
		im.attachDBs(res, roots)
		owned := map[string]bool{}
		for i := range res.Sites {
			var dbs, us []string
			for _, d := range res.Databases {
				if d.Site == res.Sites[i].Domain {
					dbs = append(dbs, d.Name)
					for _, u := range d.Users {
						if !owned[u] {
							owned[u] = true
							us = append(us, u)
						}
					}
				}
			}
			if len(dbs) > 0 {
				if _, err = im.Stack.SetDatabases(res.Sites[i].User, dbs, us); err != nil {
					return nil, err
				}
				res.Sites[i].DBs, res.Sites[i].DBUsers = dbs, us
			}
		}
	}

	// Mail goes last: a problem there is reported, not undone.
	if len(m.Mail) > 0 {
		if !a.Mail {
			res.Mail.Skipped = "mail was not selected"
		} else {
			im.importMail(ctx, m, res, out)
		}
	}
	if strings.TrimSpace(m.Cron) != "" && len(res.Sites) > 0 {
		res.Cron = im.installCron(ctx, m, res.Sites[0], out, res)
	}
	im.pathWarnings(m, roots, res)
	step(out, "Imported %d site(s), %d database(s), %d mailbox(es)", len(res.Sites), len(res.Databases), res.Mail.Boxes)
	_ = os.RemoveAll(filepath.Join(work, "x"))
	return res, nil
}

// read finds what came in and turns it into a manifest.
func (im *Importer) read(ctx context.Context, a ImportArgs, work, in string, out io.Writer) (*Manifest, error) {
	archive := ""
	if a.File != "" {
		if !filepath.IsAbs(a.File) || strings.Contains(a.File, "..") {
			return nil, errors.New("give the backup file's full path")
		}
		fi, err := os.Stat(im.path(a.File))
		if err != nil || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("no backup file at %s", a.File)
		}
		if !strings.HasSuffix(a.File, ".tar.gz") && !strings.HasSuffix(a.File, ".tgz") && !strings.HasSuffix(a.File, ".tar") {
			return nil, errors.New("the backup must be a cPanel .tar.gz (Backup → Download a Full Account Backup, or pkgacct's cpmove file)")
		}
		archive = im.path(a.File)
	} else {
		if exists(filepath.Join(in, "manifest.json")) {
			b, err := os.ReadFile(filepath.Join(in, "manifest.json"))
			if err != nil {
				return nil, err
			}
			var m Manifest
			if err := json.Unmarshal(b, &m); err != nil || m.Format != Format {
				return nil, errors.New("the export's manifest is not one this agent reads")
			}
			m.base = in
			return &m, nil
		}
		found, _ := filepath.Glob(filepath.Join(in, "cpmove-*.tar*"))
		if len(found) != 1 {
			return nil, errors.New("nothing was received for this import")
		}
		archive = found[0]
	}
	x := filepath.Join(work, "x")
	_ = os.RemoveAll(x)
	top, err := unpackCpanel(ctx, im.run(), archive, x, out)
	if err != nil {
		return nil, err
	}
	return readCpanel(top)
}

func (im *Importer) preflight(ctx context.Context, m *Manifest, a ImportArgs, res *ImportResult) error {
	if len(m.Domains) == 0 {
		return errors.New("the account has no websites to import")
	}
	if len(im.Stack.InstalledPHP()) == 0 {
		return errors.New("install PHP with the web stack first")
	}
	var bad []string
	for _, d := range m.Domains {
		if !domainRe.MatchString(d.Name) {
			return fmt.Errorf("unexpected domain %q", d.Name)
		}
		if err := im.Stack.DomainsFree(d.Name, nil); err != nil {
			bad = append(bad, err.Error())
		}
	}
	if len(bad) > 0 {
		return errors.New(strings.Join(bad, "; "))
	}
	if a.Databases && len(m.Databases) > 0 {
		if !im.Stack.HasMariaDB() {
			return errors.New("the account has MySQL databases; install the web stack with MariaDB on this server")
		}
		for _, db := range m.Databases {
			out, _ := im.quiet(ctx, "mariadb", "-N", "-e", "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME="+sqlQuote(db.Name))
			if strings.TrimSpace(out) == db.Name {
				return fmt.Errorf("a database named %s already exists here", db.Name)
			}
		}
	}
	return nil
}

var reservedUsers = map[string]bool{"root": true, "www": true, "caddy": true, "mysql": true, "postgres": true, "backup": true, "admin": true, "daemon": true, "sys": true,
	"bin": true, "mail": true, "news": true, "nobody": true, "sshd": true, "systemd": true, "html": true, XferUser: true}

// siteUser picks a free Linux user name from the domain (shop.example.com -> shop).
func (im *Importer) siteUser(ctx context.Context, domain string, taken map[string]bool) string {
	parts := strings.Split(strings.ToLower(domain), ".")
	b := parts[0]
	if len(parts) > 2 && parts[0] == "www" {
		b = parts[1]
	}
	b = regexp.MustCompile(`[^a-z0-9]`).ReplaceAllString(b, "")
	if b == "" || b[0] < 'a' || b[0] > 'z' {
		b = "s" + b
	}
	if len(b) > 24 {
		b = b[:24]
	}
	for len(b) < 3 {
		b += "x"
	}
	existing := map[string]bool{}
	for _, s := range im.Stack.Sites() {
		existing[s.User] = true
	}
	free := func(u string) bool {
		if taken[u] || existing[u] || reservedUsers[u] {
			return false
		}
		_, err := im.quiet(ctx, "id", u)
		return err != nil
	}
	if free(b) {
		return b
	}
	for n := 2; ; n++ {
		if u := fmt.Sprintf("%s%d", b, n); free(u) {
			return u
		}
	}
}

// pickPHP keeps the account's version when it is installed here, else the
// closest newer one, else the newest.
func (im *Importer) pickPHP(want string) string {
	have := im.Stack.InstalledPHP()
	if contains(have, want) {
		return want
	}
	for _, v := range have { // sorted ascending
		if want != "" && v > want {
			return v
		}
	}
	return have[len(have)-1]
}

func (im *Importer) copyFiles(ctx context.Context, m *Manifest, d Domain, public, user string, out io.Writer, res *ImportResult) error {
	src := m.path(d.Docroot)
	if d.Docroot == "" || !exists(src) {
		res.Warnings = append(res.Warnings, fmt.Sprintf("no files found for %s (%s)", d.Name, d.OldDocroot))
		return nil
	}
	args := []string{"-a", "--safe-links", "--no-owner", "--no-group", "--chown=" + user + ":" + user}
	// Leave out folders that are another imported site's document root.
	for _, o := range m.Domains {
		if o.Name != d.Name && d.OldDocroot != "" && strings.HasPrefix(o.OldDocroot, strings.TrimRight(d.OldDocroot, "/")+"/") {
			args = append(args, "--exclude=/"+strings.TrimPrefix(o.OldDocroot, strings.TrimRight(d.OldDocroot, "/")+"/")+"/")
		}
	}
	_ = os.Remove(filepath.Join(public, "index.php")) // the placeholder
	step(out, "Copying the files of %s", d.Name)
	if err := im.run().Run(ctx, stack.Cmd{Name: "rsync", Args: append(args, strings.TrimRight(src, "/")+"/", public+"/")}, out); err != nil {
		return fmt.Errorf("copy files of %s: %w", d.Name, err)
	}
	web := im.Stack.WebUser()
	_ = im.sh(ctx, io.Discard, "setfacl", "-R", "-m", "u:"+web+":rX", public)
	_ = im.sh(ctx, io.Discard, "setfacl", "-R", "-d", "-m", "u:"+web+":rX", public)
	return nil
}

func (im *Importer) loadDB(ctx context.Context, m *Manifest, db Database, made map[string]bool, out io.Writer) (*ImportedDB, error) {
	res := &ImportedDB{Name: db.Name, Users: []string{}}
	if err := im.run().Run(ctx, stack.Cmd{Name: "mariadb", Stdin: []byte("CREATE DATABASE `" + db.Name + "` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n")}, out); err != nil {
		return nil, fmt.Errorf("create database %s: %w", db.Name, err)
	}
	if dump := m.path(db.Dump); db.Dump != "" && exists(dump) {
		filtered := dump + ".fleet"
		in, err := os.Open(dump)
		if err != nil {
			return nil, err
		}
		f, err := os.OpenFile(filtered, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			in.Close()
			return nil, err
		}
		err = filterSQL(in, f)
		in.Close()
		f.Close()
		if err != nil {
			return nil, err
		}
		var b bytes.Buffer
		err = im.run().Run(ctx, stack.Cmd{Name: "mariadb", Args: []string{db.Name}, StdinFile: filtered}, &b)
		_ = os.Remove(filtered)
		if err != nil {
			return nil, fmt.Errorf("load %s: %s", db.Name, trunc(strings.TrimSpace(b.String()), 300))
		}
	}
	var sql strings.Builder
	for _, u := range db.Users {
		if !dbUserRe.MatchString(u.Name) {
			continue
		}
		if !made[u.Name] {
			outU, _ := im.quiet(ctx, "mariadb", "-N", "-e", "SELECT COUNT(*) FROM mysql.user WHERE User="+sqlQuote(u.Name))
			if strings.TrimSpace(outU) != "0" && strings.TrimSpace(outU) != "" {
				return nil, fmt.Errorf("a database user named %s already exists here", u.Name)
			}
			if nativeRe.MatchString(u.Hash) {
				fmt.Fprintf(&sql, "CREATE USER '%s'@'localhost' IDENTIFIED BY PASSWORD '%s';\n", u.Name, u.Hash)
			} else {
				pw := randomPassword()
				fmt.Fprintf(&sql, "CREATE USER '%s'@'localhost' IDENTIFIED BY '%s';\n", u.Name, pw)
				if res.New == nil {
					res.New = map[string]string{}
				}
				res.New[u.Name] = pw
			}
			made[u.Name] = true
		}
		fmt.Fprintf(&sql, "GRANT ALL PRIVILEGES ON `%s`.* TO '%s'@'localhost';\n", db.Name, u.Name)
		res.Users = append(res.Users, u.Name)
	}
	if sql.Len() > 0 {
		sql.WriteString("FLUSH PRIVILEGES;\n")
		if err := im.run().Run(ctx, stack.Cmd{Name: "mariadb", Stdin: []byte(sql.String())}, out); err != nil {
			return nil, fmt.Errorf("database users of %s: %w", db.Name, err)
		}
	}
	return res, nil
}

var configFiles = regexp.MustCompile(`(?i)(^|/)(wp-config\.php|configuration\.php|config\.php|settings\.php|local\.xml|env\.php|database\.php|\.env|parameters\.yml|config\.inc\.php|LocalSettings\.php)$`)

// attachDBs gives each database to the site whose config names it (the
// main site when none does).
func (im *Importer) attachDBs(res *ImportResult, roots map[string]string) {
	main := res.Sites[0].Domain
	for i := range res.Databases {
		res.Databases[i].Site = main
		name := res.Databases[i].Name
	sites:
		for _, s := range res.Sites {
			root := roots[s.Domain]
			found := false
			_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
				if err != nil || found {
					return filepath.SkipDir
				}
				rel, _ := filepath.Rel(root, p)
				if d.IsDir() && strings.Count(rel, "/") >= 3 {
					return filepath.SkipDir
				}
				if d.IsDir() || !configFiles.MatchString(p) {
					return nil
				}
				if fi, err := d.Info(); err != nil || fi.Size() > 512<<10 {
					return nil
				}
				b, _ := os.ReadFile(p)
				if bytes.Contains(b, []byte("'"+name+"'")) || bytes.Contains(b, []byte(`"`+name+`"`)) || bytes.Contains(b, []byte("="+name+"\n")) {
					found = true
				}
				return nil
			})
			if found {
				res.Databases[i].Site = s.Domain
				break sites
			}
		}
	}
}

// installCron puts the account's cron jobs on the main site user, switched
// off and with old paths rewritten, for someone to review and turn on.
func (im *Importer) installCron(ctx context.Context, m *Manifest, site ImportedSite, out io.Writer, res *ImportResult) int {
	newHome := filepath.Join(filepath.Dir(filepath.Dir(rootsHint(im, site.User))), site.User)
	var lines []string
	n := 0
	for _, l := range strings.Split(m.Cron, "\n") {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") || strings.Contains(t, "=") && !strings.Contains(t, " ") {
			continue
		}
		if m.OldHome != "" {
			l = strings.ReplaceAll(l, m.OldHome+"/public_html", newHome+"/public")
			l = strings.ReplaceAll(l, m.OldHome+"/httpdocs", newHome+"/public")
			l = strings.ReplaceAll(l, m.OldHome, newHome)
		}
		l = regexp.MustCompile(`/(usr/local/bin|opt/cpanel/ea-php\d+/root/usr/bin|opt/plesk/php/[0-9.]+/bin)/php(-cli)?\b`).ReplaceAllString(l, "/usr/bin/php"+site.PHP)
		lines = append(lines, "# imported, turned off — check, then remove the leading '#off ':\n#off "+l)
		n++
	}
	if n == 0 {
		return 0
	}
	if _, err := im.quiet(ctx, "crontab", "-V"); err != nil && !exists(im.path("/usr/bin/crontab")) {
		step(out, "Installing cron")
		_ = im.sh(ctx, out, "apt-get", "-q", "install", "-y", "--no-install-recommends", "cron")
		_ = im.sh(ctx, io.Discard, "systemctl", "enable", "--now", "cron")
	}
	content := "# Cron jobs imported from " + m.Panel + " (" + m.Account + ") by Fleet Console.\n" + strings.Join(lines, "\n") + "\n"
	if err := im.run().Run(ctx, stack.Cmd{Name: "crontab", Args: []string{"-u", site.User, "-"}, Stdin: []byte(content)}, out); err != nil {
		res.Warnings = append(res.Warnings, "cron jobs were not installed: "+err.Error())
		return 0
	}
	res.Warnings = append(res.Warnings, fmt.Sprintf("%d cron job(s) are in %s's crontab, turned off; review and turn them on (crontab -u %s -e)", n, site.User, site.User))
	return n
}

func rootsHint(im *Importer, user string) string {
	for _, s := range im.Stack.Sites() {
		if s.User == user {
			return filepath.Join(s.Root, "public")
		}
	}
	return "/var/www/" + user + "/public"
}

// pathWarnings lists config files that still name the old home folder.
func (im *Importer) pathWarnings(m *Manifest, roots map[string]string, res *ImportResult) {
	if m.OldHome == "" || len(m.OldHome) < 6 {
		return
	}
	needle := []byte(m.OldHome + "/")
	var hits []string
	for dom, root := range roots {
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || len(hits) >= 10 {
				return filepath.SkipDir
			}
			rel, _ := filepath.Rel(root, p)
			if d.IsDir() && strings.Count(rel, "/") >= 2 {
				return filepath.SkipDir
			}
			name := d.Name()
			if d.IsDir() || !(strings.HasSuffix(name, ".php") || name == ".htaccess" || name == ".user.ini" || name == ".env") {
				return nil
			}
			if fi, err := d.Info(); err != nil || fi.Size() > 512<<10 {
				return nil
			}
			if b, _ := os.ReadFile(p); bytes.Contains(b, needle) {
				hits = append(hits, dom+": "+rel)
			}
			return nil
		})
	}
	sort.Strings(hits)
	if len(hits) > 0 {
		res.Warnings = append(res.Warnings, "these files still mention "+m.OldHome+" and may need editing: "+strings.Join(hits, ", "))
	}
}

// ---------------------------------------------------------------- mail

func (im *Importer) importMail(ctx context.Context, m *Manifest, res *ImportResult, out io.Writer) {
	if im.Platforms == nil {
		res.Mail.Skipped = "Mailcow is not installed on this server"
		return
	}
	mc, err := im.Platforms.Mailcow(ctx)
	if err != nil {
		res.Mail.Skipped = "Mailcow is not installed on this server; install it under Apps → Platforms and import again for the mail"
		return
	}
	vmail, err := mc.VmailPath(ctx)
	if err != nil {
		res.Mail.Skipped = err.Error()
		return
	}
	res.Mail.Domains = []string{}
	for _, md := range m.Mail {
		step(out, "Mail for %s", md.Domain)
		var existing map[string]any
		_ = mc.API(ctx, "GET", "/get/domain/"+md.Domain, nil, &existing)
		if len(existing) == 0 {
			if err := mc.API(ctx, "POST", "/add/domain", map[string]string{"domain": md.Domain, "description": "Imported from " + m.Panel,
				"aliases": "1000", "mailboxes": "1000", "defquota": "3072", "maxquota": "51200", "quota": "1048576", "active": "1", "restart_sogo": "1"}, nil); err != nil {
				res.Warnings = append(res.Warnings, "mail domain "+md.Domain+": "+err.Error())
				continue
			}
		}
		res.Mail.Domains = append(res.Mail.Domains, md.Domain)
		for _, b := range md.Boxes {
			addr := b.Local + "@" + md.Domain
			pw := randomPassword()
			quota := "3072"
			if b.QuotaMB > 0 {
				quota = fmt.Sprint(min(b.QuotaMB, 51200)) // the domain's per-mailbox maximum
			}
			if err := mc.API(ctx, "POST", "/add/mailbox", map[string]string{"local_part": b.Local, "domain": md.Domain, "name": b.Name,
				"quota": quota, "password": pw, "password2": pw, "active": "1", "force_pw_update": "0", "tls_enforce_in": "0", "tls_enforce_out": "0"}, nil); err != nil {
				res.Warnings = append(res.Warnings, "mailbox "+addr+": "+err.Error())
				continue
			}
			if b.Hash != "" && !strings.ContainsAny(b.Hash, "'\\\n") {
				if err := mc.SQL(ctx, "UPDATE mailbox SET password='"+b.Hash+"' WHERE username='"+addr+"';\n"); err != nil {
					res.Warnings = append(res.Warnings, "mailbox "+addr+" keeps a new password: "+err.Error())
					b.Hash = ""
				}
			}
			if b.Hash == "" {
				if res.Mail.New == nil {
					res.Mail.New = map[string]string{}
				}
				res.Mail.New[addr] = pw
			}
			if src := m.path(b.Maildir); b.Maildir != "" && exists(src) {
				dst := filepath.Join(vmail, md.Domain, b.Local)
				_ = os.MkdirAll(dst, 0o700)
				if err := im.run().Run(ctx, stack.Cmd{Name: "rsync", Args: []string{"-a", "--safe-links", "--exclude=dovecot.index*", "--exclude=dovecot.list.index*",
					"--exclude=maildirsize", strings.TrimRight(src, "/") + "/", dst + "/"}}, io.Discard); err != nil {
					res.Warnings = append(res.Warnings, "mail of "+addr+" was not copied: "+err.Error())
				} else {
					_ = im.sh(ctx, io.Discard, "chown", "-R", "5000:5000", filepath.Join(vmail, md.Domain))
					_ = mc.Doveadm(ctx, "force-resync", "-u", addr, "*")
					_ = mc.Doveadm(ctx, "quota", "recalc", "-u", addr)
				}
			}
			res.Mail.Boxes++
		}
		for _, f := range md.Forwards {
			if err := mc.API(ctx, "POST", "/add/alias", map[string]string{"address": f.From, "goto": strings.Join(f.To, ","), "active": "1"}, nil); err != nil {
				res.Warnings = append(res.Warnings, "forwarder "+f.From+": "+err.Error())
				continue
			}
			res.Mail.Forwards++
		}
	}
	if len(res.Mail.Domains) > 0 {
		res.Warnings = append(res.Warnings, "point MX (and SPF, DKIM, DMARC: see Mailcow → Domains → DNS) for "+strings.Join(res.Mail.Domains, ", ")+" at "+mc.Hostname+" when you switch over")
	}
}
