package migrate

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/denny-bold/fleet-console/agent/internal/stack"
)

// DirectAdmin and HestiaCP accounts, read from their own files and CLI into
// the same manifest as Plesk: sites with their document roots, MySQL
// databases (users and password hashes), mailboxes and cron.

func (e *Exporter) mysqlRows(ctx context.Context, env []string, user, q string) ([][]string, error) {
	args := []string{"-N", "-B", "-e", q}
	if user != "" {
		args = append([]string{"-u", user}, args...)
	}
	var b strings.Builder
	if err := e.run().Run(ctx, stack.Cmd{Name: "mysql", Args: args, Env: env}, &b); err != nil {
		return nil, fmt.Errorf("mysql: %w", err)
	}
	var rows [][]string
	for _, l := range strings.Split(strings.TrimRight(b.String(), "\n"), "\n") {
		if l != "" {
			rows = append(rows, strings.Split(l, "\t"))
		}
	}
	return rows, nil
}

// daMySQL is DirectAdmin's own MySQL admin login.
func (e *Exporter) daMySQL() (string, []string) {
	b, _ := os.ReadFile(e.path("/usr/local/directadmin/conf/mysql.conf"))
	user, pass := "", ""
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok {
			continue
		}
		switch k {
		case "user":
			user = v
		case "passwd":
			pass = v
		}
	}
	if user == "" {
		return "", nil
	}
	return user, []string{"MYSQL_PWD=" + pass}
}

func lines(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// databases fills the manifest's databases (and their users' hashes) and dumps them.
func (e *Exporter) databases(ctx context.Context, m *Manifest, names []string, env []string, user, staging string, out io.Writer) error {
	sort.Strings(names)
	for _, n := range names {
		if dbNameRe.MatchString(n) {
			m.Databases = append(m.Databases, Database{Name: n, Dump: "db/" + n + ".sql"})
		}
	}
	if len(m.Databases) == 0 {
		return nil
	}
	_ = os.MkdirAll(filepath.Join(staging, "db"), 0o700)
	for i, db := range m.Databases {
		if rows, err := e.mysqlRows(ctx, env, user, "SELECT DISTINCT User FROM mysql.db WHERE Db='"+db.Name+"' OR Db='"+strings.ReplaceAll(db.Name, "_", "\\\\_")+"'"); err == nil {
			for _, r := range rows {
				if len(r) == 1 && dbUserRe.MatchString(r[0]) {
					h := ""
					if hs, err := e.mysqlRows(ctx, env, user, "SELECT authentication_string FROM mysql.user WHERE User='"+r[0]+"' LIMIT 1"); err == nil && len(hs) == 1 && nativeRe.MatchString(hs[0][0]) {
						h = hs[0][0]
					}
					m.Databases[i].Users = append(m.Databases[i].Users, DBUser{Name: r[0], Hash: h})
				}
			}
		}
		step(out, "Dumping database %s", db.Name)
		f, err := os.OpenFile(filepath.Join(staging, db.Dump), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		args := []string{"--single-transaction", "--routines", "--triggers", "--default-character-set=utf8mb4", db.Name}
		if user != "" {
			args = append([]string{"-u", user}, args...)
		}
		err = e.run().Run(ctx, stack.Cmd{Name: "mysqldump", Args: args, Env: env}, f)
		f.Close()
		if err != nil {
			return fmt.Errorf("dump %s: %w", db.Name, err)
		}
	}
	return nil
}

func hashScheme(h string) string {
	switch {
	case strings.HasPrefix(h, "{"):
		return h
	case strings.HasPrefix(h, "$6$"):
		return "{SHA512-CRYPT}" + h
	case strings.HasPrefix(h, "$5$"):
		return "{SHA256-CRYPT}" + h
	case strings.HasPrefix(h, "$1$"):
		return "{MD5-CRYPT}" + h
	case strings.HasPrefix(h, "$2y$"), strings.HasPrefix(h, "$2b$"):
		return "{BLF-CRYPT}" + h
	case h == "":
		return ""
	}
	return "{CRYPT}" + h
}

func (e *Exporter) finish(ctx context.Context, m *Manifest, user, staging string) error {
	if accountRe.MatchString(user) {
		if c, err := e.quiet(ctx, "crontab", "-l", "-u", user); err == nil {
			m.Cron = c
		}
	}
	for i := range m.Domains {
		m.Domains[i].Aliases = append([]string{"www." + m.Domains[i].Name}, m.Domains[i].Aliases...)
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	return os.WriteFile(filepath.Join(staging, "manifest.json"), b, 0o600)
}

// directAdmin reads one DirectAdmin user.
func (e *Exporter) directAdmin(ctx context.Context, user, staging string, out io.Writer) (*Manifest, map[string]string, error) {
	if !accountRe.MatchString(user) {
		return nil, nil, errors.New("bad DirectAdmin user")
	}
	data := e.path("/usr/local/directadmin/data/users/" + user)
	if !exists(filepath.Join(data, "user.conf")) {
		return nil, nil, fmt.Errorf("user %s was not found in DirectAdmin", user)
	}
	m := &Manifest{Format: Format, Panel: "directadmin", Account: user, OldHome: "/home/" + user}
	trees := map[string]string{}
	main := ""
	for _, l := range lines(filepath.Join(data, "user.conf")) {
		if v, ok := strings.CutPrefix(l, "domain="); ok {
			main = strings.ToLower(v)
		}
	}
	for _, d := range lines(filepath.Join(data, "domains.list")) {
		d = strings.ToLower(d)
		if !domainRe.MatchString(d) {
			continue
		}
		root := "/home/" + user + "/domains/" + d + "/public_html"
		rel := "files/" + d
		dom := Domain{Name: d, Docroot: rel, OldDocroot: root, Main: d == main}
		for _, p := range lines(filepath.Join(data, "domains", d+".pointers")) {
			a, _, _ := strings.Cut(p, "=")
			if domainRe.MatchString(a) {
				dom.Aliases = append(dom.Aliases, strings.ToLower(a), "www."+strings.ToLower(a))
			}
		}
		m.Domains = append(m.Domains, dom)
		if exists(e.path(root)) {
			trees[rel] = e.path(root)
			_ = os.MkdirAll(filepath.Join(staging, rel), 0o700)
		}
		// mailboxes: /etc/virtual/<domain>/passwd and ~/imap/<domain>/<box>/Maildir
		md := MailDomain{Domain: d}
		for _, l := range lines(e.path("/etc/virtual/" + d + "/passwd")) {
			parts := strings.Split(l, ":")
			if len(parts) < 2 || !localRe.MatchString(parts[0]) {
				continue
			}
			mb := Mailbox{Local: strings.ToLower(parts[0]), Hash: hashScheme(parts[1]), Maildir: "mail/" + d + "/" + strings.ToLower(parts[0])}
			src := e.path("/home/" + user + "/imap/" + d + "/" + parts[0] + "/Maildir")
			if exists(src) {
				trees[mb.Maildir] = src
				_ = os.MkdirAll(filepath.Join(staging, mb.Maildir), 0o700)
			}
			md.Boxes = append(md.Boxes, mb)
		}
		for _, l := range lines(e.path("/etc/virtual/" + d + "/aliases")) {
			from, to, ok := strings.Cut(l, ":")
			if !ok || !localRe.MatchString(strings.TrimSpace(from)) {
				continue
			}
			var dst []string
			for _, t := range strings.Split(to, ",") {
				if t = strings.TrimSpace(t); strings.Contains(t, "@") {
					dst = append(dst, strings.ToLower(t))
				}
			}
			if len(dst) > 0 {
				md.Forwards = append(md.Forwards, Forward{From: strings.ToLower(strings.TrimSpace(from)) + "@" + d, To: dst})
			}
		}
		if len(md.Boxes)+len(md.Forwards) > 0 {
			m.Mail = append(m.Mail, md)
		}
	}
	if len(m.Domains) == 0 {
		return nil, nil, errors.New("the user has no domains")
	}
	dbUser, env := e.daMySQL()
	var names []string
	if rows, err := e.mysqlRows(ctx, env, dbUser, "SHOW DATABASES LIKE '"+strings.ReplaceAll(user, "_", "\\\\_")+"\\\\_%'"); err == nil {
		for _, r := range rows {
			names = append(names, r[0])
		}
	} else {
		m.Notes = append(m.Notes, "databases were not read: "+err.Error())
	}
	if err := e.databases(ctx, m, names, env, dbUser, staging, out); err != nil {
		return nil, nil, err
	}
	return m, trees, e.finish(ctx, m, user, staging)
}

// hestia reads one HestiaCP (or VestaCP) user through its v-* commands.
func (e *Exporter) hestia(ctx context.Context, user, staging string, out io.Writer) (*Manifest, map[string]string, error) {
	if !accountRe.MatchString(user) {
		return nil, nil, errors.New("bad HestiaCP user")
	}
	bin := e.path("/usr/local/hestia/bin")
	if !exists(bin) {
		bin = e.path("/usr/local/vesta/bin")
	}
	list := func(cmd string, args ...string) (map[string]map[string]any, error) {
		var b strings.Builder
		if err := e.run().Run(ctx, stack.Cmd{Name: filepath.Join(bin, cmd), Args: append(args, "json")}, &b); err != nil {
			return nil, fmt.Errorf("%s: %w", cmd, err)
		}
		v := map[string]map[string]any{}
		if s := strings.TrimSpace(b.String()); s != "" && s != "[]" {
			if err := json.Unmarshal([]byte(s), &v); err != nil {
				return nil, fmt.Errorf("%s: unexpected answer", cmd)
			}
		}
		return v, nil
	}
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	web, err := list("v-list-web-domains", user)
	if err != nil {
		return nil, nil, err
	}
	m := &Manifest{Format: Format, Panel: "hestia", Account: user, OldHome: "/home/" + user}
	trees := map[string]string{}
	names := make([]string, 0, len(web))
	for d := range web {
		names = append(names, d)
	}
	sort.Strings(names)
	for i, d := range names {
		ld := strings.ToLower(d)
		if !domainRe.MatchString(ld) {
			continue
		}
		root := "/home/" + user + "/web/" + d + "/public_html"
		if cr := str(web[d], "CUSTOM_DOCROOT"); strings.HasPrefix(cr, "/home/"+user+"/") {
			root = cr
		}
		rel := "files/" + ld
		dom := Domain{Name: ld, Docroot: rel, OldDocroot: root, Main: i == 0}
		for _, a := range strings.Split(str(web[d], "ALIAS"), ",") {
			if a = strings.ToLower(strings.TrimSpace(a)); domainRe.MatchString(a) && a != "www."+ld {
				dom.Aliases = append(dom.Aliases, a)
			}
		}
		m.Domains = append(m.Domains, dom)
		if exists(e.path(root)) {
			trees[rel] = e.path(root)
			_ = os.MkdirAll(filepath.Join(staging, rel), 0o700)
		}
	}
	if len(m.Domains) == 0 {
		return nil, nil, errors.New("the user has no web domains")
	}
	if mail, err := list("v-list-mail-domains", user); err == nil {
		for d := range mail {
			ld := strings.ToLower(d)
			if !domainRe.MatchString(ld) {
				continue
			}
			md := MailDomain{Domain: ld}
			hashes := map[string]string{}
			for _, l := range lines(e.path("/home/" + user + "/conf/mail/" + d + "/passwd")) {
				p := strings.Split(l, ":")
				if len(p) >= 2 {
					hashes[p[0]] = p[1]
				}
			}
			accts, _ := list("v-list-mail-accounts", user, d)
			for a, info := range accts {
				if !localRe.MatchString(a) {
					continue
				}
				if fwd := str(info, "FWD"); fwd != "" {
					var to []string
					for _, t := range strings.Split(fwd, ",") {
						if t = strings.TrimSpace(t); strings.Contains(t, "@") {
							to = append(to, strings.ToLower(t))
						}
					}
					if len(to) > 0 {
						md.Forwards = append(md.Forwards, Forward{From: strings.ToLower(a) + "@" + ld, To: to})
					}
				}
				mb := Mailbox{Local: strings.ToLower(a), Hash: hashScheme(hashes[a]), Maildir: "mail/" + ld + "/" + strings.ToLower(a)}
				src := e.path("/home/" + user + "/mail/" + d + "/" + a)
				if exists(src) {
					trees[mb.Maildir] = src
					_ = os.MkdirAll(filepath.Join(staging, mb.Maildir), 0o700)
				}
				md.Boxes = append(md.Boxes, mb)
			}
			sort.Slice(md.Boxes, func(i, j int) bool { return md.Boxes[i].Local < md.Boxes[j].Local })
			if len(md.Boxes)+len(md.Forwards) > 0 {
				m.Mail = append(m.Mail, md)
			}
		}
	} else {
		m.Notes = append(m.Notes, "mail was not read: "+err.Error())
	}
	var dbs []string
	if v, err := list("v-list-databases", user); err == nil {
		for n, info := range v {
			if t := strings.ToLower(str(info, "TYPE")); t == "" || t == "mysql" {
				dbs = append(dbs, n)
			}
		}
	} else {
		m.Notes = append(m.Notes, "databases were not read: "+err.Error())
	}
	if err := e.databases(ctx, m, dbs, nil, "", staging, out); err != nil {
		return nil, nil, err
	}
	return m, trees, e.finish(ctx, m, user, staging)
}
