package migrate

// Reading a cPanel account archive (pkgacct's cpmove-<user>.tar.gz, or the
// "Full Account Backup" an account owner downloads, backup-<date>_<user>.tar.gz).
//
//	<top>/cp/<user>             account settings (key=value)
//	<top>/userdata/main         main_domain, addon_domains, sub_domains, parked_domains
//	<top>/userdata/<vhost>      documentroot, serveralias, phpversion, homedir
//	<top>/homedir.tar | homedir/  the home folder: public_html, mail/, etc/<domain>/{shadow,quota}
//	<top>/mysql/<db>.sql        dumps; <top>/mysql.sql the grants (with password hashes)
//	<top>/va/<domain>           forwarders
//	<top>/cron/<user>           crontab

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/denny-bold/fleet-console/agent/internal/stack"
)

// unpackCpanel extracts a cPanel archive into dir and returns its top folder.
func unpackCpanel(ctx context.Context, run Runner, archive, dir string, out io.Writer) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	args := []string{"-xf", archive, "-C", dir, "--no-same-owner", "--no-same-permissions"}
	if strings.HasSuffix(archive, ".gz") || strings.HasSuffix(archive, ".tgz") {
		args = append([]string{"-z"}, args...)
	}
	step(out, "Unpacking %s", filepath.Base(archive))
	if err := run.Run(ctx, stack.Cmd{Name: "tar", Args: args}, out); err != nil {
		return "", fmt.Errorf("unpack: %w", err)
	}
	ents, _ := os.ReadDir(dir)
	var tops []string
	for _, e := range ents {
		if e.IsDir() {
			tops = append(tops, e.Name())
		}
	}
	if len(tops) != 1 {
		return "", errors.New("this does not look like a cPanel account backup (expected one top folder)")
	}
	top := filepath.Join(dir, tops[0])
	if !exists(filepath.Join(top, "userdata", "main")) {
		return "", errors.New("this does not look like a cPanel account backup (no userdata/main)")
	}
	if ht := filepath.Join(top, "homedir.tar"); exists(ht) && !exists(filepath.Join(top, "homedir")) {
		_ = os.MkdirAll(filepath.Join(top, "homedir"), 0o700)
		step(out, "Unpacking the home folder")
		if err := run.Run(ctx, stack.Cmd{Name: "tar", Args: []string{"-xf", ht, "-C", filepath.Join(top, "homedir"), "--no-same-owner"}}, out); err != nil {
			return "", fmt.Errorf("unpack homedir.tar: %w", err)
		}
		_ = os.Remove(ht)
	}
	return top, nil
}

type cpMain struct {
	MainDomain    string            `yaml:"main_domain"`
	AddonDomains  map[string]string `yaml:"addon_domains"`
	SubDomains    []string          `yaml:"sub_domains"`
	ParkedDomains []string          `yaml:"parked_domains"`
}

type cpVhost struct {
	DocumentRoot string `yaml:"documentroot"`
	ServerAlias  string `yaml:"serveralias"`
	ServerName   string `yaml:"servername"`
	PHPVersion   string `yaml:"phpversion"`
	Homedir      string `yaml:"homedir"`
	User         string `yaml:"user"`
}

func readYAML(p string, into any) error {
	b, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	return yaml.Unmarshal(b, into)
}

// readCpanel builds a manifest from an unpacked cPanel archive.
func readCpanel(top string) (*Manifest, error) {
	m := &Manifest{Format: Format, Panel: "cpanel", base: top}
	var main cpMain
	if err := readYAML(filepath.Join(top, "userdata", "main"), &main); err != nil {
		return nil, fmt.Errorf("userdata/main: %w", err)
	}
	if main.MainDomain == "" {
		return nil, errors.New("userdata/main names no main domain")
	}
	if ents, _ := os.ReadDir(filepath.Join(top, "cp")); len(ents) == 1 {
		m.Account = ents[0].Name()
	}
	vhost := func(name string) cpVhost {
		var v cpVhost
		_ = readYAML(filepath.Join(top, "userdata", name), &v)
		return v
	}
	mv := vhost(main.MainDomain)
	m.OldHome = mv.Homedir
	if m.Account == "" {
		m.Account = mv.User
	}
	if m.OldHome == "" && m.Account != "" {
		m.OldHome = "/home/" + m.Account
	}
	rel := func(abs string) string {
		if m.OldHome != "" && (abs == m.OldHome || strings.HasPrefix(abs, m.OldHome+"/")) {
			return filepath.Join("homedir", strings.TrimPrefix(abs, m.OldHome))
		}
		return ""
	}
	aliases := func(v cpVhost, except ...string) []string {
		var out []string
		seen := map[string]bool{}
		for _, e := range except {
			seen[strings.ToLower(e)] = true
		}
		for _, h := range strings.Fields(strings.ToLower(v.ServerAlias)) {
			if seen[h] || skipHost(h) || !domainRe.MatchString(h) {
				continue
			}
			seen[h] = true
			out = append(out, h)
		}
		return out
	}
	m.Domains = append(m.Domains, Domain{Name: strings.ToLower(main.MainDomain), Main: true, OldDocroot: mv.DocumentRoot, Docroot: rel(mv.DocumentRoot),
		Aliases: aliases(mv, main.MainDomain), PHP: phpVersion(mv.PHPVersion)})
	// Addon domains are served by an internal subdomain vhost (addon.main.tld).
	addonOf := map[string]string{}
	for addon, sub := range main.AddonDomains {
		addonOf[strings.ToLower(sub)] = strings.ToLower(addon)
	}
	subs := append([]string(nil), main.SubDomains...)
	sort.Strings(subs)
	for _, sub := range subs {
		sub = strings.ToLower(sub)
		v := vhost(sub)
		name := sub
		except := []string{sub}
		if a, ok := addonOf[sub]; ok {
			name = a
			except = append(except, a)
		}
		m.Domains = append(m.Domains, Domain{Name: name, OldDocroot: v.DocumentRoot, Docroot: rel(v.DocumentRoot), Aliases: aliases(v, except...), PHP: phpVersion(v.PHPVersion)})
	}

	// Databases and their users (mysql.sql holds the grants).
	grants, _ := os.ReadFile(filepath.Join(top, "mysql.sql"))
	users, dbUsers := parseGrants(string(grants))
	dumps, _ := filepath.Glob(filepath.Join(top, "mysql", "*.sql"))
	sort.Strings(dumps)
	for _, d := range dumps {
		name := strings.TrimSuffix(filepath.Base(d), ".sql")
		if name == "roundcube" || name == "horde" || !dbNameRe.MatchString(name) {
			continue
		}
		db := Database{Name: name, Dump: filepath.Join("mysql", name+".sql")}
		for _, u := range dbUsers[name] {
			db.Users = append(db.Users, DBUser{Name: u, Hash: users[u]})
		}
		m.Databases = append(m.Databases, db)
	}

	// Mail: homedir/etc/<domain>/{shadow,quota}, homedir/mail/<domain>/<box>.
	etcs, _ := os.ReadDir(filepath.Join(top, "homedir", "etc"))
	for _, e := range etcs {
		dom := strings.ToLower(e.Name())
		if !e.IsDir() || !domainRe.MatchString(dom) {
			continue
		}
		md := MailDomain{Domain: dom}
		quota := readKV(filepath.Join(top, "homedir", "etc", e.Name(), "quota"), ":")
		for box, line := range readShadow(filepath.Join(top, "homedir", "etc", e.Name(), "shadow")) {
			if !localRe.MatchString(box) {
				continue
			}
			mb := Mailbox{Local: box, Hash: cryptScheme(line), Maildir: filepath.Join("homedir", "mail", e.Name(), box)}
			if q := quota[box]; q != "" {
				var n int64
				fmt.Sscan(q, &n)
				mb.QuotaMB = n / (1 << 20)
			}
			md.Boxes = append(md.Boxes, mb)
		}
		sort.Slice(md.Boxes, func(i, j int) bool { return md.Boxes[i].Local < md.Boxes[j].Local })
		md.Forwards = readForwards(filepath.Join(top, "va", e.Name()), dom)
		if len(md.Boxes) > 0 || len(md.Forwards) > 0 {
			m.Mail = append(m.Mail, md)
		}
	}
	// Forwarders for domains without mailboxes.
	vas, _ := os.ReadDir(filepath.Join(top, "va"))
	for _, v := range vas {
		dom := strings.ToLower(v.Name())
		if !domainRe.MatchString(dom) || hasMailDomain(m.Mail, dom) {
			continue
		}
		if f := readForwards(filepath.Join(top, "va", v.Name()), dom); len(f) > 0 {
			m.Mail = append(m.Mail, MailDomain{Domain: dom, Forwards: f})
		}
	}
	if m.Account != "" {
		if b, err := os.ReadFile(filepath.Join(top, "cron", m.Account)); err == nil {
			m.Cron = string(b)
		}
	}
	return m, nil
}

func hasMailDomain(l []MailDomain, d string) bool {
	for _, x := range l {
		if x.Domain == d {
			return true
		}
	}
	return false
}

var (
	grantUserRe = regexp.MustCompile("(?i)(?:GRANT\\s+USAGE\\s+ON\\s+\\*\\.\\*\\s+TO|CREATE\\s+USER(?:\\s+IF\\s+NOT\\s+EXISTS)?)\\s+['`\"]?([^'`\"@\\s]+)['`\"]?@['`\"]?([^'`\"\\s]+)['`\"]?\\s+IDENTIFIED\\s+(?:BY\\s+PASSWORD|WITH\\s+['`\"]?mysql_native_password['`\"]?\\s+AS)\\s+'([^']*)'")
	grantDBRe   = regexp.MustCompile("(?i)GRANT\\s+.+?\\s+ON\\s+[`'\"]([^`'\"]+)[`'\"]\\.\\*\\s+TO\\s+['`\"]?([^'`\"@\\s]+)['`\"]?@")
)

// parseGrants reads cPanel's mysql.sql: user -> password hash, db -> users.
func parseGrants(sql string) (map[string]string, map[string][]string) {
	users := map[string]string{}
	dbs := map[string][]string{}
	for _, st := range strings.Split(sql, ";") {
		if m := grantUserRe.FindStringSubmatch(st); m != nil {
			if m[2] == "localhost" || users[m[1]] == "" {
				users[m[1]] = m[3]
			}
			continue
		}
		if m := grantDBRe.FindStringSubmatch(st); m != nil {
			db := strings.NewReplacer(`\_`, "_", `\%`, "%").Replace(m[1])
			if strings.ContainsAny(db, "%*") || !dbUserRe.MatchString(m[2]) {
				continue
			}
			if !contains(dbs[db], m[2]) {
				dbs[db] = append(dbs[db], m[2])
			}
		}
	}
	return users, dbs
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// readShadow: box -> hash (box:hash:...).
func readShadow(p string) map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(p)
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.SplitN(l, ":", 3)
		if len(f) >= 2 && f[0] != "" && f[1] != "" {
			out[f[0]] = f[1]
		}
	}
	return out
}

// cryptScheme names a crypt(3) hash for Dovecot (and Mailcow).
func cryptScheme(h string) string {
	switch {
	case strings.HasPrefix(h, "{"):
		return h
	case strings.HasPrefix(h, "$6$"):
		return "{SHA512-CRYPT}" + h
	case strings.HasPrefix(h, "$5$"):
		return "{SHA256-CRYPT}" + h
	case strings.HasPrefix(h, "$2y$"), strings.HasPrefix(h, "$2b$"), strings.HasPrefix(h, "$2a$"):
		return "{BLF-CRYPT}" + h
	case strings.HasPrefix(h, "$1$"):
		return "{MD5-CRYPT}" + h
	}
	return "" // unknown or locked: the mailbox gets a new password
}

// readForwards reads valiases lines "from: to1, to2". Pipes, :fail: and the
// catch-all are left out.
func readForwards(p, domain string) []Forward {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var out []Forward
	for _, l := range strings.Split(string(b), "\n") {
		from, to, ok := strings.Cut(l, ":")
		from = strings.ToLower(strings.TrimSpace(from))
		if !ok || from == "*" || from == "" || !strings.HasSuffix(from, "@"+domain) {
			continue
		}
		var dest []string
		for _, t := range strings.Split(to, ",") {
			t = strings.TrimSpace(t)
			if strings.Contains(t, "@") && !strings.HasPrefix(t, "|") && !strings.HasPrefix(t, ":") && !strings.HasPrefix(t, "\"") {
				dest = append(dest, strings.ToLower(t))
			}
		}
		if len(dest) > 0 {
			out = append(out, Forward{From: from, To: dest})
		}
	}
	return out
}
