package security

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, path, body string, mode os.FileMode) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	os.Chmod(full, mode)
}

func fakeExec(answers map[string]struct {
	out  string
	code int
}) Exec {
	return func(_ context.Context, name string, args ...string) (string, int) {
		if a, ok := answers[strings.TrimSpace(name+" "+strings.Join(args, " "))]; ok {
			return a.out, a.code
		}
		return "", 3
	}
}

func TestScan(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/os-release", "ID=ubuntu\nID_LIKE=debian\n", 0o644)
	write(t, root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\nana:x:1000:1000::/home/ana:/bin/bash\n", 0o644)
	write(t, root, "/etc/shadow", "root:$6$abc:1::::::\nana::1::::::\n", 0o644)
	write(t, root, "/etc/ssh/sshd_config", "Port 22\n", 0o600)
	write(t, root, "/etc/crontab", "", 0o644)
	write(t, root, "/etc/cron.d/oops", "* * * * * root x\n", 0o666)
	for k, v := range map[string]string{"net/ipv4/ip_forward": "0", "net/ipv4/conf/all/accept_redirects": "1", "net/ipv4/conf/default/accept_redirects": "0",
		"net/ipv4/tcp_syncookies": "1", "net/ipv4/conf/all/send_redirects": "0", "kernel/randomize_va_space": "2", "fs/suid_dumpable": "2"} {
		write(t, root, "/proc/sys/"+k, v+"\n", 0o644)
	}
	// 0.0.0.0:5432 and 127.0.0.1:6379 and :::443 listening
	write(t, root, "/proc/net/tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
		"   0: 00000000:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   113        0 1111 1\n"+
		"   1: 0100007F:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   113        0 2222 1\n", 0o644)
	write(t, root, "/proc/net/tcp6", "  sl  local_address remote_address st\n"+
		"   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 3333 1\n", 0o644)
	write(t, root, "/var/www/shop/.env", "APP_KEY=base64:x\n", 0o644)
	write(t, root, "/var/www/shop/.env.example", "APP_KEY=\n", 0o644)
	write(t, root, "/var/www/shop/public/index.php", "<?php", 0o644)
	write(t, root, "/var/www/shop/public/db.sql.gz", "x", 0o644)
	write(t, root, "/var/www/shop/public/cert.pem", "-----BEGIN CERTIFICATE-----", 0o644)
	write(t, root, "/var/www/shop/public/site.key", "-----BEGIN PRIVATE KEY-----", 0o644)
	write(t, root, "/var/www/shop/.git/HEAD", "ref: refs/heads/main", 0o644)
	write(t, root, "/var/www/shop/vendor/x/.env", "X=1", 0o644)
	write(t, root, "/var/www/shop/public/wp-config.php.bak", "x", 0o644)

	s := &Scanner{Root: root, Exec: fakeExec(map[string]struct {
		out  string
		code int
	}{
		"sshd -T":                             {"port 22\npermitrootlogin yes\npasswordauthentication no\npermitemptypasswords no\nmaxauthtries 6\nx11forwarding no\nclientaliveinterval 0\n", 0},
		"ufw status":                          {"Status: active", 0},
		"systemctl is-active --quiet chronyd": {"", 0},
		"systemctl is-active --quiet avahi-daemon": {"", 0},
	})}
	rep := s.Scan(context.Background(), []string{"/var/www/shop/public"})
	got := map[string]Check{}
	for _, c := range rep.Checks {
		got[c.ID] = c
	}
	for id, want := range map[string]string{
		"ssh.root_login": "fail", "ssh.password_auth": "pass", "ssh.max_auth_tries": "fail", "ssh.idle_timeout": "fail", "acct.uid0": "fail", "acct.empty_password": "fail",
		"perm.shadow": "fail", "perm.passwd": "pass", "perm.crontab": "fail", "net.redirects": "fail", "net.syncookies": "pass", "kernel.suid_dumpable": "fail",
		"svc.firewall": "pass", "svc.time_sync": "pass", "svc.auditd": "fail", "svc.legacy": "fail", "svc.auto_updates": "fail", "net.send_redirects": "pass",
	} {
		if got[id].Status != want {
			t.Errorf("%s = %s (%s), want %s", id, got[id].Status, got[id].Detail, want)
		}
	}
	if strings.Join(got["acct.uid0"].Items, ",") != "toor" || strings.Join(got["acct.empty_password"].Items, ",") != "ana" || strings.Join(got["svc.legacy"].Items, ",") != "avahi-daemon" {
		t.Errorf("items: %+v %+v %+v", got["acct.uid0"], got["acct.empty_password"], got["svc.legacy"])
	}
	if got["net.redirects"].Items[0] != "net.ipv4.conf.all.accept_redirects = 1" {
		t.Errorf("redirects: %+v", got["net.redirects"])
	}

	kinds := map[string]bool{}
	for _, f := range rep.Files {
		kinds[f.Kind+" "+f.Path+" "+map[bool]string{true: "site", false: "web"}[f.Site]] = true
	}
	for _, want := range []string{"env /var/www/shop/.env web", "git /var/www/shop/.git web", "dump /var/www/shop/public/db.sql.gz site", "key /var/www/shop/public/site.key site", "backup /var/www/shop/public/wp-config.php.bak site"} {
		if !kinds[want] {
			t.Errorf("missing %q in %v", want, kinds)
		}
	}
	if len(rep.Files) != 5 {
		t.Errorf("files: %+v", rep.Files)
	}
	if rep.WWCount != 1 || rep.WorldWritable[0] != "/etc/cron.d/oops" {
		t.Errorf("world-writable: %v %d", rep.WorldWritable, rep.WWCount)
	}
	if len(rep.Listening) != 2 || rep.Listening[0].Port != 443 || rep.Listening[1].Port != 5432 || !rep.Listening[1].Risky || rep.Listening[1].Service != "PostgreSQL" || rep.Listening[1].Addr != "*" {
		t.Errorf("listening: %+v", rep.Listening)
	}
}
