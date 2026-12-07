package migrate

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denny-bold/fleet-console/agent/internal/stack"
)

func TestDirectAdminManifest(t *testing.T) {
	root := t.TempDir()
	da := root + "/usr/local/directadmin/data/users/bob"
	write(t, da+"/user.conf", "domain=bob.com\nusertype=user\n")
	write(t, da+"/domains.list", "bob.com\nshop.bob.com\n")
	write(t, da+"/domains/bob.com.pointers", "bobby.com=alias\n")
	write(t, root+"/home/bob/domains/bob.com/public_html/index.php", "<?php")
	write(t, root+"/etc/virtual/bob.com/passwd", "info:$6$salt$hash:1:2::/home/bob/imap/bob.com/info:/bin/false\n")
	write(t, root+"/etc/virtual/bob.com/aliases", "sales: info@bob.com,ext@gmail.com\n")
	write(t, root+"/home/bob/imap/bob.com/info/Maildir/cur/1", "mail")
	write(t, root+"/usr/local/directadmin/conf/mysql.conf", "user=da_admin\npasswd=secret\n")
	f := &fake{}
	f.hook = func(c stack.Cmd, out io.Writer) error {
		q := strings.Join(c.Args, " ")
		switch {
		case c.Name == "mysql" && strings.Contains(q, "SHOW DATABASES"):
			io.WriteString(out, "bob_wp\n")
		case c.Name == "mysql" && strings.Contains(q, "mysql.db"):
			io.WriteString(out, "bob_wpuser\n")
		case c.Name == "mysql" && strings.Contains(q, "mysql.user"):
			io.WriteString(out, "*0123456789ABCDEF0123456789ABCDEF01234567\n")
		case c.Name == "mysqldump":
			if len(c.Env) != 1 || c.Env[0] != "MYSQL_PWD=secret" {
				t.Errorf("env %v", c.Env)
			}
			io.WriteString(out, "-- dump\n")
		case c.Name == "crontab":
			io.WriteString(out, "0 * * * * php /home/bob/domains/bob.com/public_html/cron.php\n")
		}
		return nil
	}
	e := &Exporter{Dir: filepath.Join(root, "export"), Root: root, Run: f, Kind: func() string { return "directadmin" }}
	staging := t.TempDir()
	m, trees, err := e.directAdmin(context.Background(), "bob", staging, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Domains) != 2 || !m.Domains[0].Main || m.Domains[0].Aliases[0] != "www.bob.com" || m.Domains[0].Aliases[1] != "bobby.com" {
		t.Fatalf("%+v", m.Domains)
	}
	if trees["files/bob.com"] != root+"/home/bob/domains/bob.com/public_html" || trees["files/shop.bob.com"] != "" {
		t.Fatalf("%v", trees)
	}
	if len(m.Databases) != 1 || m.Databases[0].Users[0].Name != "bob_wpuser" || m.Databases[0].Users[0].Hash == "" {
		t.Fatalf("%+v", m.Databases)
	}
	if len(m.Mail) != 1 || m.Mail[0].Boxes[0].Hash != "{SHA512-CRYPT}$6$salt$hash" || m.Mail[0].Forwards[0].From != "sales@bob.com" || len(m.Mail[0].Forwards[0].To) != 2 {
		t.Fatalf("%+v", m.Mail)
	}
	if b, err := os.ReadFile(filepath.Join(staging, "db/bob_wp.sql")); err != nil || string(b) != "-- dump\n" {
		t.Fatal(string(b), err)
	}
	var back Manifest
	b, _ := os.ReadFile(filepath.Join(staging, "manifest.json"))
	if json.Unmarshal(b, &back) != nil || back.Panel != "directadmin" || !strings.Contains(back.Cron, "cron.php") {
		t.Fatalf("%s", b)
	}
	if _, _, err := e.directAdmin(context.Background(), "nobody", staging, io.Discard); err == nil {
		t.Fatal("unknown user accepted")
	}
}

func TestHestiaManifest(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/usr/local/hestia/bin/v-list-users", "")
	write(t, root+"/home/ann/web/ann.dev/public_html/index.html", "hi")
	write(t, root+"/home/ann/conf/mail/ann.dev/passwd", "hello:{MD5}$1$x$y:ann:mail::/home/ann:0\n")
	f := &fake{}
	f.hook = func(c stack.Cmd, out io.Writer) error {
		switch filepath.Base(c.Name) {
		case "v-list-web-domains":
			io.WriteString(out, `{"ann.dev":{"ALIAS":"www.ann.dev,old-ann.dev"}}`)
		case "v-list-mail-domains":
			io.WriteString(out, `{"ann.dev":{}}`)
		case "v-list-mail-accounts":
			io.WriteString(out, `{"hello":{"FWD":""}}`)
		case "v-list-databases":
			io.WriteString(out, `{"ann_app":{"TYPE":"mysql"},"ann_pg":{"TYPE":"pgsql"}}`)
		case "mysqldump":
			io.WriteString(out, "-- dump\n")
		}
		return nil
	}
	e := &Exporter{Dir: filepath.Join(root, "export"), Root: root, Run: f, Kind: func() string { return "hestia" }}
	m, trees, err := e.hestia(context.Background(), "ann", t.TempDir(), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Domains) != 1 || strings.Join(m.Domains[0].Aliases, ",") != "www.ann.dev,old-ann.dev" || trees["files/ann.dev"] == "" {
		t.Fatalf("%+v %v", m.Domains, trees)
	}
	if len(m.Databases) != 1 || m.Databases[0].Name != "ann_app" {
		t.Fatalf("%+v", m.Databases)
	}
	if len(m.Mail) != 1 || m.Mail[0].Boxes[0].Hash != "{MD5}$1$x$y" {
		t.Fatalf("%+v", m.Mail)
	}
}
