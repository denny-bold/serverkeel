package migrate

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/denny-bold/fleet-console/agent/internal/stack"
)

// Exporter runs on the old server (the one with cPanel or Plesk).
type Exporter struct {
	Dir  string // /var/lib/fleet-export
	Root string // "/" (tests: a temp dir for panel files)
	Run  Runner
	Kind func() string // which panel is here ("cpanel", "plesk", "")
}

func (e *Exporter) run() Runner {
	if e.Run == nil {
		return stack.ExecRunner{}
	}
	return e.Run
}

func (e *Exporter) path(p string) string {
	if e.Root == "" || e.Root == "/" {
		return p
	}
	return filepath.Join(e.Root, p)
}

func (e *Exporter) dir(id string) string { return filepath.Join(e.Dir, id) }

func (e *Exporter) quiet(ctx context.Context, name string, args ...string) (string, error) {
	var b bytes.Buffer
	err := e.run().Run(ctx, stack.Cmd{Name: name, Args: args}, &b)
	return b.String(), err
}

// Key makes the SSH key this job pushes with and returns its public half.
func (e *Exporter) Key(ctx context.Context, id string) (string, error) {
	if !idRe.MatchString(id) {
		return "", ErrBadID
	}
	d := e.dir(id)
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", err
	}
	key := filepath.Join(d, "key")
	if !exists(key) {
		if msg, err := e.quiet(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fleet-import-"+id, "-f", key); err != nil {
			return "", fmt.Errorf("ssh-keygen: %s", strings.TrimSpace(msg))
		}
	}
	b, err := os.ReadFile(key + ".pub")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// ExportArgs says what to pack and where to push it.
type ExportArgs struct {
	ID         string
	User       string // cPanel account
	Domain     string // Plesk subscription
	Host       string // the new server, as this one reaches it
	Port       int
	HostKey    string // the new server's SSH host key ("ssh-ed25519 AAAA...")
	RemoteUser string
	RemoteDir  string
}

var (
	hostRe       = regexp.MustCompile(`^[A-Za-z0-9.:-]{1,253}$`)
	hostKeyRe    = regexp.MustCompile(`^(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ssh-rsa) [A-Za-z0-9+/=]{20,1000}$`)
	accountRe    = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,31}$`)
	remoteUserRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
)

// ExportResult is what the panel shows and passes on.
type ExportResult struct {
	Panel string `json:"panel"`
	Bytes int64  `json:"bytes"`
	Items int    `json:"items"` // domains for Plesk, 1 archive for cPanel
}

// Export packs the account and pushes it to the new server.
func (e *Exporter) Export(ctx context.Context, a ExportArgs, out io.Writer) (*ExportResult, error) {
	if !idRe.MatchString(a.ID) {
		return nil, ErrBadID
	}
	if !hostRe.MatchString(a.Host) || strings.HasPrefix(a.Host, "-") || a.Port <= 0 || a.Port > 65535 {
		return nil, errors.New("bad address for the new server")
	}
	if !hostKeyRe.MatchString(strings.TrimSpace(a.HostKey)) {
		return nil, errors.New("bad host key for the new server")
	}
	if !remoteUserRe.MatchString(a.RemoteUser) || !strings.HasPrefix(a.RemoteDir, "/var/lib/fleet-import/") {
		return nil, errors.New("bad destination")
	}
	d := e.dir(a.ID)
	if !exists(filepath.Join(d, "key")) {
		return nil, errors.New("no key for this job; start the move again")
	}
	if _, err := e.quiet(ctx, "rsync", "--version"); err != nil {
		return nil, errors.New("rsync is not installed on this server (install the rsync package)")
	}
	staging := filepath.Join(d, "out")
	_ = os.RemoveAll(staging)
	if err := os.MkdirAll(staging, 0o700); err != nil {
		return nil, err
	}
	// The new server's host key, so nothing else can pose as it.
	kh := []string{fmt.Sprintf("[%s]:%d %s", a.Host, a.Port, a.HostKey)}
	if a.Port == 22 {
		kh = append(kh, a.Host+" "+a.HostKey)
	}
	if err := os.WriteFile(filepath.Join(d, "known_hosts"), []byte(strings.Join(kh, "\n")+"\n"), 0o600); err != nil {
		return nil, err
	}
	push := func(src, dst string) error {
		ssh := fmt.Sprintf("ssh -i %s -p %d -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=%s -o ConnectTimeout=20 -o ServerAliveInterval=30",
			filepath.Join(d, "key"), a.Port, filepath.Join(d, "known_hosts"))
		target := fmt.Sprintf("%s@%s:%s", a.RemoteUser, a.Host, strings.TrimRight(a.RemoteDir, "/")+"/"+dst)
		if strings.Contains(a.Host, ":") { // IPv6
			target = fmt.Sprintf("%s@[%s]:%s", a.RemoteUser, a.Host, strings.TrimRight(a.RemoteDir, "/")+"/"+dst)
		}
		var b bytes.Buffer
		err := e.run().Run(ctx, stack.Cmd{Name: "rsync", Args: []string{"-a", "--partial", "--safe-links", "-e", ssh, src, target}}, io.MultiWriter(&b, out))
		if err != nil {
			return fmt.Errorf("sending to %s failed: %s", a.Host, sshHint(b.String()))
		}
		return nil
	}
	res := &ExportResult{}
	switch e.Kind() {
	case "cpanel":
		res.Panel = "cpanel"
		if !accountRe.MatchString(a.User) {
			return nil, errors.New("bad cPanel account name")
		}
		step(out, "Packing %s with cPanel's pkgacct (files, databases, mail, settings)", a.User)
		pkg := e.path("/usr/local/cpanel/scripts/pkgacct")
		if err := e.run().Run(ctx, stack.Cmd{Name: pkg, Args: []string{"--skipbwdata", "--skiplogs", a.User, staging}}, out); err != nil {
			return nil, fmt.Errorf("pkgacct: %w", err)
		}
		archives, _ := filepath.Glob(filepath.Join(staging, "cpmove-*.tar*"))
		if len(archives) != 1 {
			return nil, errors.New("pkgacct did not leave an archive")
		}
		if fi, err := os.Stat(archives[0]); err == nil {
			res.Bytes = fi.Size()
		}
		res.Items = 1
		step(out, "Sending %s (%s) to %s", filepath.Base(archives[0]), human(res.Bytes), a.Host)
		if err := push(archives[0], ""); err != nil {
			return nil, err
		}
	case "plesk":
		res.Panel = "plesk"
		if !domainRe.MatchString(a.Domain) {
			return nil, errors.New("bad subscription name")
		}
		m, trees, err := e.plesk(ctx, strings.ToLower(a.Domain), staging, out)
		if err != nil {
			return nil, err
		}
		res.Items = len(m.Domains)
		step(out, "Sending the manifest and %d database dump(s)", len(m.Databases))
		if err := push(staging+"/", ""); err != nil {
			return nil, err
		}
		keys := make([]string, 0, len(trees))
		for k := range trees {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, rel := range keys {
			step(out, "Sending %s", rel)
			if err := push(strings.TrimRight(trees[rel], "/")+"/", rel+"/"); err != nil {
				return nil, err
			}
		}
	case "directadmin", "hestia":
		res.Panel = e.Kind()
		read := e.directAdmin
		if res.Panel == "hestia" {
			read = e.hestia
		}
		m, trees, err := read(ctx, a.User, staging, out)
		if err != nil {
			return nil, err
		}
		res.Items = len(m.Domains)
		step(out, "Sending the manifest and %d database dump(s)", len(m.Databases))
		if err := push(staging+"/", ""); err != nil {
			return nil, err
		}
		keys := make([]string, 0, len(trees))
		for k := range trees {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, rel := range keys {
			step(out, "Sending %s", rel)
			if err := push(strings.TrimRight(trees[rel], "/")+"/", rel+"/"); err != nil {
				return nil, err
			}
		}
	default:
		return nil, errors.New("no cPanel, Plesk, DirectAdmin or HestiaCP on this server")
	}
	step(out, "Everything is on %s", a.Host)
	return res, nil
}

// sshHint turns ssh/rsync output into the reason a person can act on.
func sshHint(out string) string {
	l := strings.ToLower(out)
	switch {
	case strings.Contains(l, "connection refused"), strings.Contains(l, "timed out"), strings.Contains(l, "no route"):
		return "this server cannot reach the new server's SSH port (firewall, or the wrong address)"
	case strings.Contains(l, "host key verification failed"), strings.Contains(l, "remote host identification has changed"):
		return "the new server's SSH host key did not match (wrong address?)"
	case strings.Contains(l, "permission denied"):
		return "the new server refused the key (an AllowUsers/AllowGroups rule in sshd_config may block the fleetxfer user)"
	case strings.Contains(l, "no space left"):
		return "the new server ran out of disk space"
	}
	ls := strings.Split(strings.TrimSpace(out), "\n")
	return trunc(ls[len(ls)-1], 300)
}

func human(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.0f MB", float64(b)/(1<<20))
	}
	return fmt.Sprintf("%d KB", b/1024)
}

// Clean removes the job's key and staging files.
func (e *Exporter) Clean(id string) error {
	if !idRe.MatchString(id) {
		return ErrBadID
	}
	return os.RemoveAll(e.dir(id))
}

// ---------------------------------------------------------------- Plesk

func (e *Exporter) pleskBin() string {
	if exists(e.path("/usr/sbin/plesk")) {
		return e.path("/usr/sbin/plesk")
	}
	return e.path("/usr/local/psa/bin/plesk")
}

func (e *Exporter) pleskRows(ctx context.Context, q string) ([][]string, error) {
	out, err := e.quiet(ctx, e.pleskBin(), "db", "-Ne", q)
	if err != nil {
		return nil, fmt.Errorf("plesk db: %s", trunc(strings.TrimSpace(out), 300))
	}
	var rows [][]string
	for _, l := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if l != "" {
			rows = append(rows, strings.Split(l, "\t"))
		}
	}
	return rows, nil
}

func inList(ids []string) string { return strings.Join(ids, ",") }

// plesk writes manifest.json and database dumps into staging and returns
// the trees to send: relative destination -> absolute source folder.
func (e *Exporter) plesk(ctx context.Context, sub, staging string, out io.Writer) (*Manifest, map[string]string, error) {
	m := &Manifest{Format: Format, Panel: "plesk"}
	trees := map[string]string{}
	rows, err := e.pleskRows(ctx, "SELECT d.id, COALESCE(su.login,''), COALESCE(su.home,'') FROM domains d LEFT JOIN hosting h ON h.dom_id=d.id LEFT JOIN sys_users su ON su.id=h.sys_user_id WHERE d.webspace_id=0 AND d.name='"+sub+"'")
	if err != nil {
		return nil, nil, err
	}
	if len(rows) != 1 || len(rows[0]) < 3 {
		return nil, nil, fmt.Errorf("subscription %s was not found in Plesk", sub)
	}
	subID, sysUser := rows[0][0], rows[0][1]
	m.Account, m.OldHome = sysUser, rows[0][2]
	if _, err := strconv.Atoi(subID); err != nil {
		return nil, nil, errors.New("unexpected answer from Plesk")
	}
	rows, err = e.pleskRows(ctx, "SELECT d.id, d.name, d.htype, COALESCE(h.www_root,''), COALESCE(h.php_handler_id,'') FROM domains d LEFT JOIN hosting h ON h.dom_id=d.id WHERE d.id="+subID+" OR d.webspace_id="+subID+" ORDER BY d.id")
	if err != nil {
		return nil, nil, err
	}
	var ids []string
	names := map[string]string{}
	for _, r := range rows {
		if len(r) < 5 || !domainRe.MatchString(r[1]) {
			continue
		}
		if _, err := strconv.Atoi(r[0]); err != nil {
			continue
		}
		ids = append(ids, r[0])
		names[r[0]] = strings.ToLower(r[1])
		if r[2] != "vrt_hst" || r[3] == "" {
			continue // forwarding or mail-only domain
		}
		rel := "files/" + strings.ToLower(r[1])
		m.Domains = append(m.Domains, Domain{Name: strings.ToLower(r[1]), Main: r[0] == subID, Docroot: rel, OldDocroot: r[3], PHP: phpVersion(r[4])})
		trees[rel] = e.path(r[3])
		_ = os.MkdirAll(filepath.Join(staging, rel), 0o700)
	}
	if len(ids) == 0 {
		return nil, nil, errors.New("the subscription has no domains")
	}
	if rows, err := e.pleskRows(ctx, "SELECT name, dom_id FROM domain_aliases WHERE web='true' AND dom_id IN ("+inList(ids)+")"); err == nil {
		for _, r := range rows {
			for i := range m.Domains {
				if len(r) == 2 && names[r[1]] == m.Domains[i].Name && domainRe.MatchString(r[0]) {
					m.Domains[i].Aliases = append(m.Domains[i].Aliases, strings.ToLower(r[0]), "www."+strings.ToLower(r[0]))
				}
			}
		}
	}
	for i := range m.Domains {
		m.Domains[i].Aliases = append([]string{"www." + m.Domains[i].Name}, m.Domains[i].Aliases...)
	}

	// Databases on the local server, their users and password hashes.
	rows, err = e.pleskRows(ctx, "SELECT db.name, COALESCE(u.login,'') FROM data_bases db LEFT JOIN db_users u ON u.db_id=db.id LEFT JOIN DatabaseServers s ON s.id=db.db_server_id WHERE db.type='mysql' AND (s.host IS NULL OR s.host IN ('localhost','127.0.0.1')) AND db.dom_id IN ("+inList(ids)+") ORDER BY db.name")
	if err != nil {
		return nil, nil, err
	}
	byName := map[string]int{}
	var userNames []string
	for _, r := range rows {
		if len(r) < 2 || !dbNameRe.MatchString(r[0]) {
			continue
		}
		i, ok := byName[r[0]]
		if !ok {
			m.Databases = append(m.Databases, Database{Name: r[0], Dump: "db/" + r[0] + ".sql"})
			i = len(m.Databases) - 1
			byName[r[0]] = i
		}
		if r[1] != "" && dbUserRe.MatchString(r[1]) {
			m.Databases[i].Users = append(m.Databases[i].Users, DBUser{Name: r[1]})
			userNames = append(userNames, "'"+r[1]+"'")
		}
	}
	if len(userNames) > 0 {
		hashes := map[string]string{}
		q := "SELECT User, COALESCE(NULLIF(authentication_string,''), Password, '') FROM mysql.user WHERE User IN (" + strings.Join(userNames, ",") + ")"
		rs, err := e.pleskRows(ctx, q)
		if err != nil {
			rs, _ = e.pleskRows(ctx, "SELECT User, authentication_string FROM mysql.user WHERE User IN ("+strings.Join(userNames, ",")+")")
		}
		for _, r := range rs {
			if len(r) == 2 && nativeRe.MatchString(r[1]) {
				hashes[r[0]] = r[1]
			}
		}
		for i := range m.Databases {
			for j := range m.Databases[i].Users {
				m.Databases[i].Users[j].Hash = hashes[m.Databases[i].Users[j].Name]
			}
		}
	}
	if len(m.Databases) > 0 {
		_ = os.MkdirAll(filepath.Join(staging, "db"), 0o700)
	}
	for _, db := range m.Databases {
		step(out, "Dumping database %s", db.Name)
		if err := e.dumpDB(ctx, db.Name, filepath.Join(staging, db.Dump)); err != nil {
			return nil, nil, err
		}
	}

	// Mail: mailboxes (passwords hashed here, never written in clear),
	// forwarding and aliases.
	pw := e.mailPasswords(ctx)
	rows, err = e.pleskRows(ctx, "SELECT m.id, m.mail_name, m.dom_id, m.postbox, COALESCE(m.mbox_quota,-1) FROM mail m WHERE m.dom_id IN ("+inList(ids)+") ORDER BY m.dom_id, m.mail_name")
	if err == nil {
		boxOf := map[string]string{} // mail id -> address
		get := func(dom string) *MailDomain {
			for i := range m.Mail {
				if m.Mail[i].Domain == dom {
					return &m.Mail[i]
				}
			}
			m.Mail = append(m.Mail, MailDomain{Domain: dom})
			return &m.Mail[len(m.Mail)-1]
		}
		for _, r := range rows {
			if len(r) < 5 || !localRe.MatchString(r[1]) || names[r[2]] == "" {
				continue
			}
			dom := names[r[2]]
			addr := strings.ToLower(r[1]) + "@" + dom
			boxOf[r[0]] = addr
			if r[3] != "true" {
				continue
			}
			md := get(dom)
			mb := Mailbox{Local: strings.ToLower(r[1]), Maildir: "mail/" + dom + "/" + strings.ToLower(r[1])}
			if p := pw[addr]; p != "" {
				mb.Hash = ssha256(p)
			}
			if q, err := strconv.ParseInt(r[4], 10, 64); err == nil && q > 0 {
				mb.QuotaMB = q / (1 << 20)
			}
			md.Boxes = append(md.Boxes, mb)
			src := e.path("/var/qmail/mailnames/" + dom + "/" + r[1] + "/Maildir")
			if exists(src) {
				trees[mb.Maildir] = src
				_ = os.MkdirAll(filepath.Join(staging, mb.Maildir), 0o700)
			}
		}
		fwd := map[string][]string{}
		if rs, err := e.pleskRows(ctx, "SELECT r.mn_id, r.address FROM mail_redir r JOIN mail m ON m.id=r.mn_id WHERE m.dom_id IN ("+inList(ids)+")"); err == nil {
			for _, r := range rs {
				if len(r) == 2 && boxOf[r[0]] != "" && strings.Contains(r[1], "@") {
					fwd[boxOf[r[0]]] = append(fwd[boxOf[r[0]]], strings.ToLower(r[1]))
				}
			}
		}
		if rs, err := e.pleskRows(ctx, "SELECT a.mn_id, a.alias FROM mail_aliases a JOIN mail m ON m.id=a.mn_id WHERE m.dom_id IN ("+inList(ids)+")"); err == nil {
			for _, r := range rs {
				if len(r) == 2 && boxOf[r[0]] != "" && localRe.MatchString(r[1]) {
					dom := boxOf[r[0]][strings.Index(boxOf[r[0]], "@")+1:]
					fwd[strings.ToLower(r[1])+"@"+dom] = append(fwd[strings.ToLower(r[1])+"@"+dom], boxOf[r[0]])
				}
			}
		}
		addrs := make([]string, 0, len(fwd))
		for a := range fwd {
			addrs = append(addrs, a)
		}
		sort.Strings(addrs)
		for _, a := range addrs {
			dom := a[strings.Index(a, "@")+1:]
			md := get(dom)
			md.Forwards = append(md.Forwards, Forward{From: a, To: fwd[a]})
		}
	} else {
		m.Notes = append(m.Notes, "mail was not read: "+err.Error())
	}
	if sysUser != "" && accountRe.MatchString(sysUser) {
		if c, err := e.quiet(ctx, "crontab", "-l", "-u", sysUser); err == nil {
			m.Cron = c
		}
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(staging, "manifest.json"), b, 0o600); err != nil {
		return nil, nil, err
	}
	return m, trees, nil
}

// dumpDB dumps one database with Plesk's admin login.
func (e *Exporter) dumpDB(ctx context.Context, db, file string) error {
	f, err := os.OpenFile(file, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	shadow, _ := os.ReadFile(e.path("/etc/psa/.psa.shadow"))
	pass := strings.TrimSpace(string(shadow))
	if pass != "" && !strings.HasPrefix(pass, "$AES") {
		err = e.run().Run(ctx, stack.Cmd{Name: "mysqldump", Args: []string{"-u", "admin", "--single-transaction", "--routines", "--triggers", "--default-character-set=utf8mb4", db},
			Env: []string{"MYSQL_PWD=" + pass}}, f)
		if err == nil {
			return nil
		}
		_, _ = f.Seek(0, 0)
		_ = f.Truncate(0)
	}
	if err := e.run().Run(ctx, stack.Cmd{Name: e.pleskBin(), Args: []string{"db", "dump", db}}, f); err != nil {
		return fmt.Errorf("dump %s: %w", db, err)
	}
	return nil
}

// mailPasswords reads Plesk's mail logins (address -> password).
func (e *Exporter) mailPasswords(ctx context.Context) map[string]string {
	out := map[string]string{}
	s, err := e.quiet(ctx, e.path("/usr/local/psa/admin/bin/mail_auth_view"))
	if err != nil {
		return out
	}
	for _, l := range strings.Split(s, "\n") {
		f := strings.Split(l, "|")
		if len(f) < 4 {
			continue
		}
		addr := strings.ToLower(strings.TrimSpace(f[1]))
		if strings.Contains(addr, "@") && addr != "address" {
			out[addr] = strings.TrimSpace(f[len(f)-2])
		}
	}
	return out
}

// ssha256 is Dovecot's {SSHA256}.
func ssha256(pw string) string {
	salt := make([]byte, 8)
	_, _ = rand.Read(salt)
	h := sha256.Sum256(append([]byte(pw), salt...))
	return "{SSHA256}" + base64.StdEncoding.EncodeToString(append(h[:], salt...))
}
