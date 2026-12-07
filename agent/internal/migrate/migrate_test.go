package migrate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denny-bold/fleet-console/agent/internal/platform"
	"github.com/denny-bold/fleet-console/agent/internal/stack"
)

type rt func(*http.Request) (*http.Response, error)

func (f rt) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type fake struct {
	calls []string
	stdin []string
	hook  func(c stack.Cmd, out io.Writer) error
}

func (f *fake) Run(_ context.Context, c stack.Cmd, out io.Writer) error {
	f.calls = append(f.calls, c.Name+" "+strings.Join(c.Args, " "))
	if c.Stdin != nil {
		f.stdin = append(f.stdin, string(c.Stdin))
	}
	if f.hook != nil {
		return f.hook(c, out)
	}
	return nil
}

func write(t *testing.T, p, s string) {
	t.Helper()
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestGuardArgs(t *testing.T) {
	root := "/var/lib/fleet-import/abcd1234abcd/in"
	argv, err := GuardArgs("rsync --server -logDtpre.iLsfxCIvu --partial --safe-links . /var/lib/fleet-import/abcd1234abcd/in/files/x.com/", root)
	if err != nil || strings.Join(argv, " ") != "rsync --server -logDtpre.iLsfxCIvu --partial --safe-links . "+root+"/files/x.com/" {
		t.Fatalf("%v %v", argv, err)
	}
	argv, err = GuardArgs("rsync --server -logDtpre.iLsfxCIvu . "+root+"/", root)
	if err != nil || !contains(argv, "--safe-links") {
		t.Fatalf("safe-links not forced: %v %v", argv, err)
	}
	for _, bad := range []string{
		"cat /etc/shadow",
		"rsync --server --sender -logDtpre.iLsfxCIvu . /etc/",
		"rsync --server -logDtpre.iLsfxCIvu . /etc/cron.d/",
		"rsync --server -logDtpre.iLsfxCIvu . " + root + "/../../x",
		"rsync --server -logDtpre.iLsfxCIvu --temp-dir=/tmp . " + root + "/",
		"rsync --server -logDtpre.iLsfxCIvu . " + root + "/ /etc/",
		"rsync --server -e;id . " + root + "/",
	} {
		if _, err := GuardArgs(bad, root); err == nil {
			t.Errorf("allowed: %s", bad)
		}
	}
}

// cpanelFixture lays out an unpacked pkgacct archive.
func cpanelFixture(t *testing.T) string {
	top := filepath.Join(t.TempDir(), "cpmove-acme")
	write(t, top+"/cp/acme", "USER=acme\nDNS=acme.com\n")
	write(t, top+"/userdata/main", "main_domain: acme.com\naddon_domains:\n  shop.net: shop.acme.com\nparked_domains:\n  - acme.org\nsub_domains:\n  - blog.acme.com\n  - shop.acme.com\n")
	write(t, top+"/userdata/acme.com", "documentroot: /home/acme/public_html\nhomedir: /home/acme\nserveralias: mail.acme.com www.acme.com acme.org www.acme.org\nservername: acme.com\nphpversion: ea-php81\nuser: acme\n")
	write(t, top+"/userdata/blog.acme.com", "documentroot: /home/acme/public_html/blog\nserveralias: www.blog.acme.com\nphpversion: ea-php74\n")
	write(t, top+"/userdata/shop.acme.com", "documentroot: /home/acme/shop.net\nserveralias: shop.net www.shop.net www.shop.acme.com\n")
	write(t, top+"/mysql.sql", "GRANT USAGE ON *.* TO 'acme_wp'@'localhost' IDENTIFIED BY PASSWORD '*0123456789ABCDEF0123456789ABCDEF01234567';\n"+
		"GRANT ALL PRIVILEGES ON `acme\\_wp`.* TO 'acme_wp'@'localhost';\n"+
		"CREATE USER 'acme_shop'@'localhost' IDENTIFIED WITH 'mysql_native_password' AS '*89ABCDEF0123456789ABCDEF0123456789ABCDEF';\n"+
		"GRANT ALL PRIVILEGES ON `acme\\_shop`.* TO 'acme_shop'@'localhost';\nGRANT ALL ON `acme\\_%`.* TO 'acme'@'localhost';\n")
	write(t, top+"/mysql/acme_wp.sql", "CREATE TABLE t (a int) DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;\n")
	write(t, top+"/mysql/acme_shop.sql", "SELECT 1;\n")
	write(t, top+"/mysql/roundcube.sql", "SELECT 1;\n")
	write(t, top+"/homedir/public_html/index.php", "<?php // site\n")
	write(t, top+"/homedir/public_html/wp-config.php", "<?php define('DB_NAME', 'acme_wp'); define('ABSPATH', '/home/acme/public_html/');\n")
	write(t, top+"/homedir/public_html/blog/index.html", "blog\n")
	write(t, top+"/homedir/shop.net/config.php", "<?php $db = \"acme_shop\";\n")
	write(t, top+"/homedir/etc/acme.com/shadow", "info:$6$salt$hash:19000::::::\nsales:*LOCKED*:19000::::::\n")
	write(t, top+"/homedir/etc/acme.com/quota", "info:524288000\n")
	write(t, top+"/homedir/mail/acme.com/info/cur/1.eml", "Subject: hi\n")
	write(t, top+"/va/acme.com", "*: acme\nboss@acme.com: ceo@gmail.com, info@acme.com\npipe@acme.com: |/home/acme/script.php\n")
	write(t, top+"/va/shop.net", "orders@shop.net: info@acme.com\n")
	write(t, top+"/cron/acme", "MAILTO=\"\"\n*/5 * * * * /usr/local/bin/php /home/acme/public_html/wp-cron.php\n")
	return top
}

func TestReadCpanel(t *testing.T) {
	m, err := readCpanel(cpanelFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if m.Account != "acme" || m.OldHome != "/home/acme" || len(m.Domains) != 3 {
		t.Fatalf("%+v", m)
	}
	main := m.Domains[0]
	if main.Name != "acme.com" || !main.Main || main.Docroot != "homedir/public_html" || main.PHP != "8.1" || strings.Join(main.Aliases, ",") != "www.acme.com,acme.org,www.acme.org" {
		t.Errorf("main %+v", main)
	}
	if d := m.Domains[1]; d.Name != "blog.acme.com" || d.PHP != "7.4" || d.Docroot != "homedir/public_html/blog" {
		t.Errorf("sub %+v", d)
	}
	if d := m.Domains[2]; d.Name != "shop.net" || d.Docroot != "homedir/shop.net" || strings.Join(d.Aliases, ",") != "www.shop.net,www.shop.acme.com" {
		t.Errorf("addon %+v", d)
	}
	if len(m.Databases) != 2 || m.Databases[0].Name != "acme_shop" || m.Databases[0].Users[0].Hash != "*89ABCDEF0123456789ABCDEF0123456789ABCDEF" ||
		m.Databases[1].Users[0].Name != "acme_wp" || m.Databases[1].Users[0].Hash != "*0123456789ABCDEF0123456789ABCDEF01234567" {
		t.Errorf("dbs %+v", m.Databases)
	}
	if len(m.Mail) != 2 {
		t.Fatalf("mail %+v", m.Mail)
	}
	md := m.Mail[0]
	if md.Domain != "acme.com" || len(md.Boxes) != 2 || md.Boxes[0].Local != "info" || md.Boxes[0].Hash != "{SHA512-CRYPT}$6$salt$hash" || md.Boxes[0].QuotaMB != 500 || md.Boxes[1].Hash != "" {
		t.Errorf("boxes %+v", md.Boxes)
	}
	if len(md.Forwards) != 1 || md.Forwards[0].From != "boss@acme.com" || strings.Join(md.Forwards[0].To, ",") != "ceo@gmail.com,info@acme.com" {
		t.Errorf("forwards %+v", md.Forwards)
	}
	if m.Mail[1].Domain != "shop.net" || len(m.Mail[1].Forwards) != 1 {
		t.Errorf("forward-only domain %+v", m.Mail[1])
	}
	if !strings.Contains(m.Cron, "wp-cron.php") {
		t.Error("cron")
	}
}

func TestFilterSQL(t *testing.T) {
	var b bytes.Buffer
	in := "CREATE TABLE t (a int) COLLATE=utf8mb4_0900_ai_ci;\nCREATE DEFINER=`acme`@`localhost` TRIGGER x BEFORE INSERT ON t FOR EACH ROW SET @a=1;\n/*!50013 DEFINER=`root`@`%` SQL SECURITY DEFINER */\nINSERT INTO t VALUES (1);"
	if err := filterSQL(strings.NewReader(in), &b); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	if strings.Contains(got, "0900") || strings.Contains(got, "DEFINER=") || !strings.Contains(got, "utf8mb4_unicode_ci") || !strings.HasSuffix(got, "INSERT INTO t VALUES (1);") {
		t.Errorf("%s", got)
	}
}

func TestExportCpanelPushesTheArchive(t *testing.T) {
	root := t.TempDir()
	f := &fake{}
	e := &Exporter{Dir: filepath.Join(root, "export"), Root: root, Run: f, Kind: func() string { return "cpanel" }}
	f.hook = func(c stack.Cmd, out io.Writer) error {
		switch {
		case c.Name == "ssh-keygen":
			k := c.Args[len(c.Args)-1]
			write(t, k, "PRIVATE")
			write(t, k+".pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampleEx fleet-import-x\n")
		case strings.HasSuffix(c.Name, "pkgacct"):
			write(t, filepath.Join(c.Args[len(c.Args)-1], "cpmove-acme.tar.gz"), "archive")
		}
		return nil
	}
	id := "0123456789abcdef"
	pub, err := e.Key(context.Background(), id)
	if err != nil || !strings.HasPrefix(pub, "ssh-ed25519 ") {
		t.Fatal(pub, err)
	}
	a := ExportArgs{ID: id, User: "acme", Host: "203.0.113.9", Port: 2222, HostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHostKeyHostKeyHostKey", RemoteUser: XferUser, RemoteDir: "/var/lib/fleet-import/" + id + "/in"}
	r, err := e.Export(context.Background(), a, io.Discard)
	if err != nil || r.Panel != "cpanel" || r.Bytes != 7 {
		t.Fatalf("%+v %v", r, err)
	}
	calls := strings.Join(f.calls, "\n")
	for _, want := range []string{"pkgacct --skipbwdata --skiplogs acme ", "rsync -a --partial --safe-links -e ssh -i ", "-p 2222 -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes",
		"cpmove-acme.tar.gz fleetxfer@203.0.113.9:/var/lib/fleet-import/" + id + "/in/"} {
		if !strings.Contains(calls, want) {
			t.Errorf("no %q in\n%s", want, calls)
		}
	}
	kh, _ := os.ReadFile(filepath.Join(e.Dir, id, "known_hosts"))
	if string(kh) != "[203.0.113.9]:2222 "+a.HostKey+"\n" {
		t.Errorf("known_hosts %q", kh)
	}
	for _, bad := range []ExportArgs{{ID: id, User: "acme", Host: "-oProxyCommand=x", Port: 22, HostKey: a.HostKey, RemoteUser: XferUser, RemoteDir: a.RemoteDir},
		{ID: id, User: "acme", Host: "h.example", Port: 22, HostKey: "nope", RemoteUser: XferUser, RemoteDir: a.RemoteDir},
		{ID: id, User: "acme", Host: "h.example", Port: 22, HostKey: a.HostKey, RemoteUser: XferUser, RemoteDir: "/etc"},
		{ID: id, User: "../x", Host: "h.example", Port: 22, HostKey: a.HostKey, RemoteUser: XferUser, RemoteDir: a.RemoteDir}} {
		if _, err := e.Export(context.Background(), bad, io.Discard); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if err := e.Clean(id); err != nil || exists(filepath.Join(e.Dir, id)) {
		t.Error("not cleaned")
	}
}

func TestExportPlesk(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/var/qmail/mailnames/acme.com/info/Maildir/cur/1", "mail")
	write(t, root+"/etc/psa/.psa.shadow", "adminpass\n")
	f := &fake{}
	e := &Exporter{Dir: filepath.Join(root, "export"), Root: root, Run: f, Kind: func() string { return "plesk" }}
	f.hook = func(c stack.Cmd, out io.Writer) error {
		q := strings.Join(c.Args, " ")
		switch {
		case c.Name == "ssh-keygen":
			k := c.Args[len(c.Args)-1]
			write(t, k, "PRIVATE")
			write(t, k+".pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampleEx fleet-import-x\n")
		case strings.Contains(q, "d.webspace_id=0 AND d.name='acme.com'"):
			io.WriteString(out, "7\tacmeftp\t/var/www/vhosts/acme.com\n")
		case strings.Contains(q, "d.htype"):
			io.WriteString(out, "7\tacme.com\tvrt_hst\t/var/www/vhosts/acme.com/httpdocs\tplesk-php82-fpm\n8\tblog.acme.com\tvrt_hst\t/var/www/vhosts/acme.com/blog.acme.com\tplesk-php83-fpm\n9\tacme.net\tnone\t\t\n")
		case strings.Contains(q, "domain_aliases"):
			io.WriteString(out, "acme.org\t7\n")
		case strings.Contains(q, "FROM data_bases"):
			io.WriteString(out, "wp_acme\twpuser\nwp_acme\twpreader\n")
		case strings.Contains(q, "mysql.user"):
			io.WriteString(out, "wpuser\t*0123456789ABCDEF0123456789ABCDEF01234567\nwpreader\t$A$005$caching\n")
		case strings.Contains(q, "FROM mail m WHERE"):
			io.WriteString(out, "21\tinfo\t7\ttrue\t104857600\n22\tsales\t9\tfalse\t-1\n")
		case strings.Contains(q, "mail_redir"):
			io.WriteString(out, "22\tboss@gmail.com\n")
		case strings.Contains(q, "mail_aliases"):
			io.WriteString(out, "21\thello\n")
		case strings.HasSuffix(c.Name, "mail_auth_view"):
			io.WriteString(out, "+----+\n| address | flags | password |\n| info@acme.com |  | S3cret! |\n")
		case c.Name == "mysqldump":
			io.WriteString(out, "-- dump of "+c.Args[len(c.Args)-1]+"\n")
		case c.Name == "crontab":
			io.WriteString(out, "0 3 * * * /opt/plesk/php/8.2/bin/php /var/www/vhosts/acme.com/httpdocs/cron.php\n")
		}
		return nil
	}
	id := "0123456789abcdef"
	if _, err := e.Key(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	_, err := e.Export(context.Background(), ExportArgs{ID: id, Domain: "acme.com", Host: "new.example.com", Port: 22, HostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHostKeyHostKeyHostKey",
		RemoteUser: XferUser, RemoteDir: "/var/lib/fleet-import/" + id + "/in"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	var m Manifest
	b, _ := os.ReadFile(filepath.Join(e.Dir, id, "out", "manifest.json"))
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m.Account != "acmeftp" || len(m.Domains) != 2 || m.Domains[0].PHP != "8.2" || !m.Domains[0].Main || strings.Join(m.Domains[0].Aliases, ",") != "www.acme.com,acme.org,www.acme.org" {
		t.Errorf("domains %+v", m.Domains)
	}
	if len(m.Databases) != 1 || len(m.Databases[0].Users) != 2 || m.Databases[0].Users[0].Hash != "*0123456789ABCDEF0123456789ABCDEF01234567" || m.Databases[0].Users[1].Hash != "" {
		t.Errorf("dbs %+v", m.Databases)
	}
	if strings.Contains(string(b), "S3cret!") || len(m.Mail) == 0 || !strings.HasPrefix(m.Mail[0].Boxes[0].Hash, "{SSHA256}") || m.Mail[0].Boxes[0].QuotaMB != 100 {
		t.Errorf("mail %+v", m.Mail)
	}
	fw := map[string]string{}
	for _, md := range m.Mail {
		for _, x := range md.Forwards {
			fw[x.From] = strings.Join(x.To, ",")
		}
	}
	if fw["sales@acme.net"] != "boss@gmail.com" || fw["hello@acme.com"] != "info@acme.com" {
		t.Errorf("forwards %v", fw)
	}
	dump, _ := os.ReadFile(filepath.Join(e.Dir, id, "out", "db", "wp_acme.sql"))
	if string(dump) != "-- dump of wp_acme\n" {
		t.Errorf("dump %q", dump)
	}
	calls := strings.Join(f.calls, "\n")
	for _, want := range []string{root + "/var/www/vhosts/acme.com/httpdocs/ fleetxfer@new.example.com:/var/lib/fleet-import/" + id + "/in/files/acme.com/",
		root + "/var/qmail/mailnames/acme.com/info/Maildir/ fleetxfer@new.example.com:/var/lib/fleet-import/" + id + "/in/mail/acme.com/info/"} {
		if !strings.Contains(calls, want) {
			t.Errorf("no %q in\n%s", want, calls)
		}
	}
}

func TestPrepareAndClean(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/usr/sbin/sshd", "")
	write(t, root+"/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHostKeyHostKeyHostKey root@new\n")
	f := &fake{hook: func(c stack.Cmd, out io.Writer) error {
		switch c.Name {
		case "id":
			return errors.New("no such user")
		case "sshd":
			io.WriteString(out, "port 2222\nallowusers deploy\n")
		}
		return nil
	}}
	im := &Importer{Dir: filepath.Join(root, "import"), Root: root, Run: f, Agent: "/usr/local/bin/fleet-agent"}
	id := "0123456789abcdef"
	p, err := im.Prepare(context.Background(), id, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampleEx fleet-import-x", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if p.Port != 2222 || p.HostKey != "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHostKeyHostKeyHostKey" || len(p.Warnings) != 1 {
		t.Errorf("%+v", p)
	}
	keys, _ := os.ReadFile(im.keysPath())
	want := `restrict,command="/usr/local/bin/fleet-agent rsync-guard ` + filepath.Join(im.Dir, id, "in") + `" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampleEx fleet-import-` + id + "\n"
	if string(keys) != want {
		t.Errorf("authorized_keys:\n%s\nwant\n%s", keys, want)
	}
	if !strings.Contains(strings.Join(f.calls, "\n"), "useradd --system") {
		t.Error("no transfer user")
	}
	if _, err := im.Prepare(context.Background(), id, "ssh-rsa AAAA command=\"x\"", io.Discard); err == nil {
		t.Error("bad key accepted")
	}
	if err := im.Clean(id); err != nil {
		t.Fatal(err)
	}
	if keys, _ := os.ReadFile(im.keysPath()); len(keys) != 0 {
		t.Errorf("key left: %s", keys)
	}
}

// targetStack is a web stack (Nginx) in a temp dir with PHP 8.1 and 8.3.
func targetStack(t *testing.T, f *fake) (*stack.Stack, string) {
	r := t.TempDir()
	write(t, r+"/etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n")
	for _, p := range []string{"usr/sbin/php-fpm8.1", "usr/sbin/php-fpm8.3", "usr/sbin/mariadbd"} {
		write(t, filepath.Join(r, p), "")
	}
	for _, d := range []string{"etc/php/8.1/fpm/pool.d", "etc/php/8.3/fpm/pool.d", "etc/nginx/sites-available", "etc/nginx/sites-enabled"} {
		_ = os.MkdirAll(filepath.Join(r, d), 0o755)
	}
	s := &stack.Stack{Root: r, Run: f, SitesDir: filepath.Join(r, "var/www")}
	b, _ := json.Marshal(map[string]string{"web": "nginx"})
	write(t, filepath.Join(r, "etc/fleet-stack/stack.json"), string(b))
	return s, r
}

func TestImportCpanelAccount(t *testing.T) {
	if _, err := exec.LookPath("rsync"); err != nil {
		t.Skip("rsync is not installed")
	}
	f := &fake{}
	s, r := targetStack(t, f)
	top := cpanelFixture(t)
	failDB := ""
	f.hook = func(c stack.Cmd, out io.Writer) error {
		a := strings.Join(c.Args, " ")
		switch c.Name {
		case "id", "certbot":
			return errors.New("no")
		case "rsync":
			var args []string
			for _, x := range c.Args {
				if !strings.HasPrefix(x, "--chown=") {
					args = append(args, x)
				}
			}
			return exec.Command("rsync", args...).Run()
		case "tar":
			// the archive is the fixture, already unpacked
			return exec.Command("cp", "-a", top, tarDir(c.Args)+"/").Run()
		case "mariadb":
			if strings.Contains(a, "SCHEMATA") {
				return nil
			}
			if strings.Contains(a, "mysql.user") {
				io.WriteString(out, "0\n")
				return nil
			}
			if failDB != "" && len(c.Args) == 1 && c.Args[0] == failDB {
				io.WriteString(out, "ERROR 1064: syntax\n")
				return errors.New("exit status 1")
			}
		}
		return nil
	}
	write(t, r+"/backups/backup-acme.tar.gz", "x")
	im := &Importer{Dir: filepath.Join(r, "var/lib/fleet-import"), Root: r, Run: f, Stack: s}
	var log strings.Builder
	res, err := im.Import(context.Background(), ImportArgs{ID: "0123456789abcdef", File: "/backups/backup-acme.tar.gz", Files: true, Databases: true, Mail: true}, &log)
	if err != nil {
		t.Fatalf("%v\n%s", err, log.String())
	}
	if len(res.Sites) != 3 || res.Sites[0].User != "acme" || res.Sites[1].User != "blog" || res.Sites[2].User != "shop" || res.Sites[1].PHP != "8.1" || res.Sites[2].PHP != "8.3" {
		t.Fatalf("sites %+v", res.Sites)
	}
	if !exists(filepath.Join(r, "var/www/acme/public/wp-config.php")) || exists(filepath.Join(r, "var/www/acme/public/blog")) || !exists(filepath.Join(r, "var/www/blog/public/index.html")) {
		t.Error("files not placed (or nested docroot copied twice)")
	}
	// Databases follow the config that names them; users keep their hashes.
	bySite := map[string]string{}
	for _, d := range res.Databases {
		bySite[d.Name] = d.Site
		if len(d.New) > 0 {
			t.Errorf("new passwords for %s", d.Name)
		}
	}
	if bySite["acme_wp"] != "acme.com" || bySite["acme_shop"] != "shop.net" {
		t.Errorf("attached %v", bySite)
	}
	sql := strings.Join(f.stdin, "\n")
	for _, want := range []string{"CREATE USER 'acme_wp'@'localhost' IDENTIFIED BY PASSWORD '*0123456789ABCDEF0123456789ABCDEF01234567';", "GRANT ALL PRIVILEGES ON `acme_shop`.* TO 'acme_shop'@'localhost';",
		"CREATE DATABASE `acme_wp` CHARACTER SET utf8mb4"} {
		if !strings.Contains(sql, want) {
			t.Errorf("no %q in\n%s", want, sql)
		}
	}
	for _, st := range s.Sites() {
		if st.User == "shop" && st.DBName != "acme_shop" {
			t.Errorf("site record %+v", st)
		}
	}
	if res.Mail.Skipped == "" || res.Cron != 1 {
		t.Errorf("mail %+v cron %d", res.Mail, res.Cron)
	}
	if !strings.Contains(sql, "#off */5 * * * * /usr/bin/php8.1 "+filepath.Join(r, "var/www/acme")+"/public/wp-cron.php") {
		t.Errorf("cron not rewritten:\n%s", sql)
	}
	warn := strings.Join(res.Warnings, "\n")
	if !strings.Contains(warn, "acme.com: wp-config.php") || !strings.Contains(warn, "blog.acme.com used PHP 7.4") {
		t.Errorf("warnings:\n%s", warn)
	}

	// The same account again fails up front: the domains are taken.
	if _, err := im.Import(context.Background(), ImportArgs{ID: "0123456789abcdee", File: "/backups/backup-acme.tar.gz", Files: true}, io.Discard); err == nil {
		t.Error("imported twice")
	}
}

func TestFailedImportIsUndone(t *testing.T) {
	f := &fake{}
	s, r := targetStack(t, f)
	top := cpanelFixture(t)
	f.hook = func(c stack.Cmd, out io.Writer) error {
		switch c.Name {
		case "id", "certbot":
			return errors.New("no")
		case "tar":
			return exec.Command("cp", "-a", top, tarDir(c.Args)+"/").Run()
		case "mariadb":
			if len(c.Args) == 1 && c.Args[0] == "acme_wp" {
				return errors.New("exit status 1")
			}
			if strings.Contains(strings.Join(c.Args, " "), "mysql.user") {
				io.WriteString(out, "0\n")
			}
		}
		return nil
	}
	write(t, r+"/b/cpmove-acme.tar.gz", "x")
	im := &Importer{Dir: filepath.Join(r, "var/lib/fleet-import"), Root: r, Run: f, Stack: s}
	if _, err := im.Import(context.Background(), ImportArgs{ID: "0123456789abcdef", File: "/b/cpmove-acme.tar.gz", Files: false, Databases: true}, io.Discard); err == nil || !strings.Contains(err.Error(), "load acme_wp") {
		t.Fatalf("%v", err)
	}
	if n := len(s.Sites()); n != 0 {
		t.Errorf("%d sites left", n)
	}
	sql := strings.Join(f.stdin, "\n")
	if !strings.Contains(sql, "DROP DATABASE IF EXISTS `acme_shop`") || !strings.Contains(sql, "DROP DATABASE IF EXISTS `acme_wp`") {
		t.Errorf("databases not dropped:\n%s", sql)
	}
}

func tarDir(args []string) string {
	for i, a := range args {
		if a == "-C" {
			return args[i+1]
		}
	}
	return ""
}

func TestMailGoesToMailcowWithHashes(t *testing.T) {
	if _, err := exec.LookPath("rsync"); err != nil {
		t.Skip("rsync is not installed")
	}
	r := t.TempDir()
	pdir := filepath.Join(r, "platforms")
	write(t, pdir+"/mailcow/fleet.json", `{"id":"mailcow","domain":"mail.example.com","port":18000}`)
	write(t, pdir+"/mailcow/mailcow-dockerized/mailcow.conf", "MAILCOW_HOSTNAME=mail.example.com\nHTTP_PORT=18000\nAPI_KEY=k3y\nDBUSER=mailcow\nDBPASS=p\nDBNAME=mailcow\n")
	vmail := filepath.Join(r, "vmail")
	f := &fake{hook: func(c stack.Cmd, out io.Writer) error {
		a := strings.Join(c.Args, " ")
		switch {
		case c.Name == "docker" && strings.Contains(a, "volume inspect"):
			io.WriteString(out, vmail+"\n")
		case c.Name == "rsync":
			return exec.Command("rsync", c.Args...).Run()
		}
		return nil
	}}
	var posts []string
	pm := &platform.Manager{Dir: pdir, Root: r, Run: f, HTTP: &http.Client{Transport: rt(func(q *http.Request) (*http.Response, error) {
		if q.Header.Get("X-API-Key") != "k3y" || q.Host != "mail.example.com" {
			t.Errorf("api call %s %v", q.Host, q.Header)
		}
		body := "[{\"type\":\"success\",\"msg\":\"ok\"}]"
		if q.Method == "GET" {
			body = "{}"
		} else {
			b, _ := io.ReadAll(q.Body)
			posts = append(posts, q.URL.Path+" "+string(b))
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}}, nil
	})}}
	m, err := readCpanel(cpanelFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	im := &Importer{Run: f, Platforms: pm}
	res := &ImportResult{}
	im.importMail(context.Background(), m, res, io.Discard)
	if res.Mail.Skipped != "" || res.Mail.Boxes != 2 || res.Mail.Forwards != 2 || len(res.Mail.New) != 1 || res.Mail.New["sales@acme.com"] == "" {
		t.Fatalf("%+v %v", res.Mail, res.Warnings)
	}
	all := strings.Join(posts, "\n")
	for _, want := range []string{"/api/v1/add/domain {\"active\":\"1\"", "/api/v1/add/mailbox ", `"local_part":"info"`, `"quota":"500"`, `/api/v1/add/alias {"active":"1","address":"boss@acme.com","goto":"ceo@gmail.com,info@acme.com"}`} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in\n%s", want, all)
		}
	}
	sql := strings.Join(f.stdin, "\n")
	if !strings.Contains(sql, "UPDATE mailbox SET password='{SHA512-CRYPT}$6$salt$hash' WHERE username='info@acme.com';") || strings.Contains(sql, "sales@acme.com") {
		t.Errorf("sql %s", sql)
	}
	if !exists(filepath.Join(vmail, "acme.com", "info", "cur", "1.eml")) {
		t.Error("mail not copied")
	}
	calls := strings.Join(f.calls, "\n")
	if !strings.Contains(calls, "chown -R 5000:5000 "+filepath.Join(vmail, "acme.com")) || !strings.Contains(calls, "doveadm force-resync -u info@acme.com *") {
		t.Errorf("calls %s", calls)
	}
}
