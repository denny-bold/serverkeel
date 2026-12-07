package sysadmin

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"
)

type answer struct {
	out    string
	code   int
	stderr string
}

type fakeOS struct {
	files map[string]string
	modes map[string]os.FileMode
	owner map[string][2]int
	progs map[string]bool
	ans   map[string]answer // keyed by command-line prefix; longest match wins
	calls []string
	stdin map[string]string
	after func(line string)
}

func newOS(progs ...string) *fakeOS {
	f := &fakeOS{files: map[string]string{}, modes: map[string]os.FileMode{}, owner: map[string][2]int{}, progs: map[string]bool{}, ans: map[string]answer{}, stdin: map[string]string{}}
	for _, p := range progs {
		f.progs[p] = true
	}
	return f
}

type fi struct {
	name string
	size int64
	dir  bool
	mod  time.Time
}

func (x fi) Name() string               { return x.name }
func (x fi) Size() int64                { return x.size }
func (x fi) Mode() fs.FileMode          { return 0o644 }
func (x fi) ModTime() time.Time         { return x.mod }
func (x fi) IsDir() bool                { return x.dir }
func (x fi) Sys() any                   { return nil }
func (x fi) Type() fs.FileMode          { return 0 }
func (x fi) Info() (fs.FileInfo, error) { return x, nil }

func (f *fakeOS) sys() *System {
	return &System{
		Run: func(_ context.Context, c Cmd) (Result, error) {
			line := strings.TrimSpace(c.Name + " " + strings.Join(c.Args, " "))
			f.calls = append(f.calls, line)
			if c.Stdin != nil {
				b, _ := io.ReadAll(c.Stdin)
				f.stdin[line] = string(b)
			}
			best := ""
			for k := range f.ans {
				if strings.HasPrefix(line, k) && len(k) > len(best) {
					best = k
				}
			}
			a := f.ans[best]
			if f.after != nil {
				f.after(line)
			}
			if c.Stdout != nil {
				_, _ = io.WriteString(c.Stdout, a.out)
			}
			return Result{Code: a.code, Stderr: a.stderr}, nil
		},
		Look: func(n string) bool { return f.progs[n] },
		ReadFile: func(p string) ([]byte, error) {
			if v, ok := f.files[p]; ok {
				return []byte(v), nil
			}
			return nil, os.ErrNotExist
		},
		WriteFile: func(p string, d []byte, m os.FileMode, uid, gid int) error {
			f.files[p], f.modes[p], f.owner[p] = string(d), m, [2]int{uid, gid}
			return nil
		},
		Stat: func(p string) (os.FileInfo, error) {
			if v, ok := f.files[p]; ok {
				return fi{name: p, size: int64(len(v)), mod: time.Unix(1764300000, 0)}, nil
			}
			return nil, os.ErrNotExist
		},
		ReadDir: func(p string) ([]os.DirEntry, error) {
			var out []os.DirEntry
			for k := range f.files {
				if rest, ok := strings.CutPrefix(k, p+"/"); ok && !strings.Contains(rest, "/") {
					out = append(out, fi{name: rest})
				}
			}
			if out == nil {
				return nil, os.ErrNotExist
			}
			return out, nil
		},
		MkdirAll: func(string, os.FileMode, int, int) error { return nil },
		Now:      func() time.Time { return time.Unix(1764300000, 0) },
	}
}

func (f *fakeOS) called(prefix string) bool {
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func TestAptUpdates(t *testing.T) {
	f := newOS("apt-get", "unattended-upgrade")
	f.ans["apt list --upgradable"] = answer{out: "Listing... Done\nopenssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.14]\ncurl/jammy-updates 7.81.0-1ubuntu1.18 amd64 [upgradable from: 7.81.0-1ubuntu1.16]\n"}
	f.ans["apt-mark showhold"] = answer{out: "linux-image-generic\n"}
	f.ans["uname -r"] = answer{out: "5.15.0-91-generic\n"}
	f.files["/var/run/reboot-required"] = "*** System restart required ***\n"
	f.files["/var/run/reboot-required.pkgs"] = "linux-base\nlinux-base\n"
	f.files["/etc/apt/apt.conf.d/20auto-upgrades"] = "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n"
	f.files["/etc/os-release"] = "PRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\n"
	u, err := f.sys().CheckUpdates(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if !f.called("apt-get update") {
		t.Fatal("no refresh")
	}
	if len(u.Packages) != 2 || u.Packages[0].Name != "openssl" || !u.Packages[0].Security || u.Packages[0].Current != "3.0.2-0ubuntu1.14" || u.Security != 1 {
		t.Fatalf("%+v", u.Packages)
	}
	if !u.Reboot || len(u.RebootWhy) != 1 || u.Held[0] != "linux-image-generic" || u.Auto == nil || !*u.Auto || u.OS != "Ubuntu 22.04.4 LTS" {
		t.Fatalf("%+v", u)
	}

	// Security only installs just those, non-interactively.
	var out bytes.Buffer
	if err := f.sys().ApplyUpdates(context.Background(), nil, true, &out); err != nil {
		t.Fatal(err)
	}
	last := f.calls[len(f.calls)-1]
	if !strings.HasPrefix(last, "apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install --only-upgrade openssl") || strings.Contains(last, "curl") {
		t.Fatalf("%s", last)
	}
	if err := f.sys().ApplyUpdates(context.Background(), []string{"bad;rm"}, false, &out); !errors.Is(err, ErrInvalid) {
		t.Fatalf("%v", err)
	}
	f.ans["apt-get -y"] = answer{code: 100, stderr: "E: Could not get lock /var/lib/dpkg/lock-frontend"}
	if err := f.sys().ApplyUpdates(context.Background(), nil, false, &out); err == nil || !strings.Contains(err.Error(), "Could not get lock") {
		t.Fatalf("%v", err)
	}
}

func TestDnfUpdates(t *testing.T) {
	f := newOS("dnf", "needs-restarting")
	f.ans["dnf -q check-update"] = answer{code: 100, out: "\nopenssl-libs.x86_64      1:3.0.7-25.el9_3      baseos\nvim-minimal.x86_64       2:8.2.2637-20.el9_1   baseos\nObsoleting Packages\nfoo.x86_64 1 bar\n"}
	f.ans["dnf -q updateinfo"] = answer{out: "RHSA-2024:0001 Important/Sec. openssl-libs-1:3.0.7-25.el9_3.x86_64\n"}
	f.ans["needs-restarting -r"] = answer{code: 1}
	u, err := f.sys().CheckUpdates(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(u.Packages) != 2 || !u.Packages[0].Security || u.Packages[0].Name != "openssl-libs" || u.Security != 1 || !u.Reboot {
		t.Fatalf("%+v", u)
	}
}

func TestReboot(t *testing.T) {
	f := newOS("systemd-run", "systemctl")
	at, err := f.sys().ScheduleReboot(context.Background(), 0)
	if err != nil || at.Unix() != 1764300015 {
		t.Fatalf("%v %v", at, err)
	}
	if !f.called("systemd-run --unit=fleet-reboot --on-active=15") {
		t.Fatalf("%v", f.calls)
	}
	if _, err := f.sys().ScheduleReboot(context.Background(), 5000); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if d, err := parseSystemdSpan("1h 2min 3.5s"); err != nil || d != time.Hour+2*time.Minute+3500*time.Millisecond {
		t.Fatalf("%v %v", d, err)
	}
}

func TestCron(t *testing.T) {
	f := newOS("crontab", "systemctl")
	f.files["/etc/passwd"] = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\ndenny:x:1000:1000:Denny:/home/denny:/bin/bash\n"
	f.files["/var/spool/cron/crontabs/denny"] = "x"
	f.files["/etc/crontab"] = "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n"
	f.files["/etc/cron.d/certbot"] = "0 */12 * * * root certbot -q renew\n"
	f.ans["crontab -l -u root"] = answer{out: "# m h dom mon dow command\n0 3 * * * /usr/local/bin/backup.sh\n"}
	f.ans["crontab -l -u denny"] = answer{out: "*/5 * * * * php /var/www/app/artisan schedule:run\n"}
	f.ans["systemctl list-units"] = answer{out: "apt-daily.timer loaded active waiting Daily apt download activities\nlogrotate.timer loaded active waiting Daily rotation\n"}
	f.ans["systemctl show"] = answer{out: "Id=apt-daily.timer\nUnit=apt-daily.service\nDescription=Daily apt download activities\nActiveState=active\nNextElapseUSecRealtime=Sat 2026-11-28 10:00:00 UTC\nLastTriggerUSec=n/a\n\nId=logrotate.timer\nUnit=logrotate.service\nDescription=Daily rotation\nActiveState=active\nNextElapseUSecRealtime=Sun 2026-11-29 00:00:00 UTC\nLastTriggerUSec=Sat 2026-11-28 00:00:01 UTC\n"}
	c, err := f.sys().ListCron(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Crontabs) != 2 || c.Crontabs[0].User != "denny" || c.Crontabs[1].User != "root" || len(c.Files) != 2 || len(c.Timers) != 2 {
		t.Fatalf("%+v", c)
	}
	if c.Timers[0].Activates != "apt-daily.service" || c.Timers[0].Next != 1795860000 || c.Timers[0].Last != 0 || c.Timers[1].Last == 0 {
		t.Fatalf("%+v", c.Timers)
	}
	if strings.Join(c.Users, ",") != "root,denny" {
		t.Fatalf("%v", c.Users)
	}

	// Saving over a stale read is refused; a fresh one installs via stdin.
	err = f.sys().SaveCrontab(context.Background(), "root", "0 4 * * * /x\n", "stale")
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("%v", err)
	}
	if err := f.sys().SaveCrontab(context.Background(), "root", "0 4 * * * /x", c.Crontabs[1].SHA256); err != nil {
		t.Fatal(err)
	}
	if f.stdin["crontab -u root -"] != "0 4 * * * /x\n" {
		t.Fatalf("%q", f.stdin)
	}
	f.ans["crontab -u root -"] = answer{code: 1, stderr: `"-":1: bad minute`}
	if err := f.sys().SaveCrontab(context.Background(), "root", "61 * * * * x\n", ""); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "bad minute") {
		t.Fatalf("%v", err)
	}
	if err := f.sys().SaveCrontab(context.Background(), "nobody", "", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v", err)
	}
}

func TestUFW(t *testing.T) {
	f := newOS("ufw", "ss", "sshd")
	f.ans["ufw status verbose"] = answer{out: "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n"}
	f.ans["ufw status numbered"] = answer{out: "Status: active\n\n     To                         Action      From\n     --                         ------      ----\n[ 1] 22/tcp                     ALLOW IN    Anywhere                   # SSH\n[ 2] 80,443/tcp                 ALLOW IN    Anywhere\n[ 3] 5432                       ALLOW IN    10.0.0.0/8\n[ 4] 22/tcp (v6)                ALLOW IN    Anywhere (v6)              # SSH\n"}
	f.ans["ss -Htlnup"] = answer{out: "tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\ntcp LISTEN 0 4096 127.0.0.1:5432 0.0.0.0:* users:((\"postgres\",pid=2,fd=3))\ntcp LISTEN 0 4096 [::]:443 [::]:* users:((\"caddy\",pid=3,fd=3))\n"}
	f.ans["sshd -T"] = answer{out: "port 2222\npermitrootlogin prohibit-password\n"}
	st, err := f.sys().FirewallStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Active || st.Incoming != "deny" || len(st.Rules) != 4 || st.SSHPort != 2222 {
		t.Fatalf("%+v", st)
	}
	r := st.Rules[0]
	if r.Num != 1 || r.To != "22/tcp" || r.Action != "ALLOW" || r.Dir != "IN" || r.From != "Anywhere" || r.Comment != "SSH" || !st.Rules[3].V6 || st.Rules[2].From != "10.0.0.0/8" {
		t.Fatalf("%+v", st.Rules)
	}
	if len(st.Listening) != 3 || !st.Listening[0].Public || st.Listening[len(st.Listening)-1].Public || st.Listening[0].Process != "sshd" {
		t.Fatalf("%+v", st.Listening)
	}

	if err := f.sys().AddRule(context.Background(), RuleSpec{Action: "allow", Port: "8080", Proto: "tcp", From: "203.0.113.4", Comment: "office"}); err != nil {
		t.Fatal(err)
	}
	if !f.called("ufw allow from 203.0.113.4 to any port 8080 proto tcp comment office") {
		t.Fatalf("%v", f.calls)
	}
	for _, bad := range []RuleSpec{{Action: "allow", Port: "70000"}, {Action: "allow", Port: "1:2"}, {Action: "allow", Port: "22", From: "1.2.3.4; rm"}, {Action: "nuke", Port: "1"}, {Action: "allow", Port: "22", Comment: "a'b"}} {
		if err := f.sys().AddRule(context.Background(), bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%+v: %v", bad, err)
		}
	}
	// Delete checks the rule text, so a renumbered list can't delete the wrong rule.
	if err := f.sys().DeleteRule(context.Background(), 3, st.Rules[2].Raw); err != nil {
		t.Fatal(err)
	}
	if !f.called("ufw --force delete 3") {
		t.Fatal("not deleted")
	}
	if err := f.sys().DeleteRule(context.Background(), 2, st.Rules[2].Raw); !errors.Is(err, ErrConflict) {
		t.Fatalf("%v", err)
	}

	// Turning it on keeps SSH open first.
	f.calls = nil
	if err := f.sys().SetFirewall(context.Background(), true, true); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) < 4 || !strings.HasPrefix(f.calls[1], "ufw allow 2222/tcp") || f.calls[len(f.calls)-1] != "ufw --force enable" {
		t.Fatalf("%v", f.calls)
	}
}

func TestFail2ban(t *testing.T) {
	f := newOS("fail2ban-client", "journalctl")
	f.ans["fail2ban-client status"] = answer{out: "Status\n|- Number of jail:\t1\n`- Jail list:\tsshd\n"}
	f.ans["fail2ban-client status sshd"] = answer{out: "Status for the jail: sshd\n|- Filter\n|  |- Currently failed:\t2\n|  |- Total failed:\t40\n|  `- File list:\t/var/log/auth.log\n`- Actions\n   |- Currently banned:\t2\n   |- Total banned:\t9\n   `- Banned IP list:\t198.51.100.7 203.0.113.9\n"}
	f.ans["fail2ban-client get sshd bantime"] = answer{out: "600\n"}
	f.ans["fail2ban-client get sshd maxretry"] = answer{out: "5\n"}
	f.ans["fail2ban-client get sshd ignoreip"] = answer{out: "These IP addresses/networks are ignored:\n|- 127.0.0.0/8\n`- ::1\n"}
	st, err := f.sys().Fail2banStatus(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	j := st.Jails[0]
	if !st.Running || j.CurrentlyBanned != 2 || j.TotalFailed != 40 || len(j.Banned) != 2 || j.BanTime != "600" || j.MaxRetry != "5" || len(st.IgnoreIP) != 2 {
		t.Fatalf("%+v %+v", st, j)
	}
	if err := f.sys().Ban(context.Background(), "sshd", "198.51.100.7", false); err != nil || !f.called("fail2ban-client set sshd unbanip 198.51.100.7") {
		t.Fatal(err)
	}
	if err := f.sys().Ban(context.Background(), "sshd", "1.2.3.4 && rm", true); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := f.sys().SetFail2ban(context.Background(), true, 3, "10m", "1d", []string{"203.0.113.0/24"}); err != nil {
		t.Fatal(err)
	}
	w := f.files[Fail2banDropIn]
	if !strings.Contains(w, "ignoreip = 127.0.0.1/8 ::1 203.0.113.0/24") || !strings.Contains(w, "maxretry = 3") || !strings.Contains(w, "backend = systemd") {
		t.Fatalf("%s", w)
	}
	// A config fail2ban rejects is taken back.
	f.ans["fail2ban-client -t"] = answer{code: 1, stderr: "ERROR bad"}
	if err := f.sys().SetFail2ban(context.Background(), true, 4, "10m", "1h", nil); err == nil {
		t.Fatal("no error")
	}
	if f.files[Fail2banDropIn] != w {
		t.Fatal("not restored")
	}
}

const edKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl denny@laptop"

func TestUsersAndKeys(t *testing.T) {
	f := newOS("useradd", "usermod", "chpasswd", "gpasswd", "userdel")
	f.files["/etc/passwd"] = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\ndenny:x:1000:1000:Denny:/home/denny:/bin/bash\nci:x:1001:1001::/home/ci:/bin/bash\n"
	f.files["/etc/group"] = "root:x:0:\nsudo:x:27:denny\ndenny:x:1000:\nci:x:1001:\n"
	f.files["/etc/shadow"] = "root:*:19000::::::\ndenny:$6$abc$def:19000::::::\nci:!$6$x$y:19000::::::\n"
	f.files["/root/.ssh/authorized_keys"] = "# office\n" + edKey + "\nno-pty,command=\"echo hi there\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f backup\n"
	users, err := f.sys().Users(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 3 || users[0].Name != "root" || !users[0].Sudo || users[0].Password != "none" {
		t.Fatalf("%+v", users)
	}
	if !users[1].Sudo || users[1].Password != "set" || users[2].Password != "locked" || users[2].Sudo {
		t.Fatalf("%+v", users[1:])
	}
	if len(users[0].Keys) != 2 || users[0].Keys[0].Fingerprint != "SHA256:"+fpOf(t, edKey) || users[0].Keys[1].Options != `no-pty,command="echo hi there"` || users[0].Keys[0].Comment != "denny@laptop" {
		t.Fatalf("%+v", users[0].Keys)
	}

	ctx := context.Background()
	k, err := f.sys().AddKey(ctx, "denny", edKey)
	if err != nil || k.Type != "ssh-ed25519" {
		t.Fatal(err)
	}
	if f.files["/home/denny/.ssh/authorized_keys"] != edKey+"\n" || f.modes["/home/denny/.ssh/authorized_keys"] != 0o600 || f.owner["/home/denny/.ssh/authorized_keys"] != [2]int{1000, 1000} {
		t.Fatalf("%q %v %v", f.files["/home/denny/.ssh/authorized_keys"], f.modes, f.owner)
	}
	if _, err := f.sys().AddKey(ctx, "denny", edKey); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if _, err := f.sys().AddKey(ctx, "denny", "not a key"); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := f.sys().AddKey(ctx, "www-data", edKey); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if err := f.sys().RemoveKey(ctx, "root", k.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if got := f.files["/root/.ssh/authorized_keys"]; strings.Contains(got, "denny@laptop") || !strings.Contains(got, "# office") || !strings.Contains(got, "backup") {
		t.Fatalf("%q", got)
	}

	if err := f.sys().SetPassword(ctx, "denny", "Long-enough-pw"); err != nil || f.stdin["chpasswd"] != "denny:Long-enough-pw\n" {
		t.Fatal(err, f.stdin)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "Long-enough-pw") {
			t.Fatal("password on a command line")
		}
	}
	if err := f.sys().SetLocked(ctx, "root", true); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if err := f.sys().DeleteUser(ctx, "root", true); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if err := f.sys().SetSudo(ctx, "ci", true); err != nil || !f.called("usermod -aG sudo ci") {
		t.Fatal(err)
	}
	if err := f.sys().CreateUser(ctx, "Bad Name", false, "", ""); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	f.after = func(line string) {
		if strings.HasPrefix(line, "useradd") {
			f.files["/etc/passwd"] += "deploy:x:1002:1002::/home/deploy:/bin/sh\n"
		}
	}
	if err := f.sys().CreateUser(ctx, "deploy", true, "", edKey); err != nil {
		t.Fatal(err)
	}
	if !f.called("useradd -m -s /bin/sh deploy") || !f.called("usermod -aG sudo deploy") || f.files["/home/deploy/.ssh/authorized_keys"] != edKey+"\n" {
		t.Fatalf("%v", f.calls)
	}
}

func fpOf(t *testing.T, line string) string {
	k, ok := ParseKey(line)
	if !ok {
		t.Fatal("parse")
	}
	return strings.TrimPrefix(k.Fingerprint, "SHA256:")
}

func TestSSHDSettings(t *testing.T) {
	f := newOS("sshd", "systemctl")
	f.files["/etc/ssh/sshd_config"] = "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n"
	f.ans["sshd -T"] = answer{out: "port 22\npermitrootlogin no\npasswordauthentication no\npubkeyauthentication yes\n"}
	st, err := f.sys().SetSSHD(context.Background(), "no", "no")
	if err != nil {
		t.Fatal(err)
	}
	if st.PermitRootLogin != "no" || !strings.Contains(f.files[SSHDDropIn], "PasswordAuthentication no") || !f.called("systemctl reload ssh") {
		t.Fatalf("%+v %v", st, f.calls)
	}
	f.ans["sshd -t"] = answer{code: 255, stderr: "/etc/ssh/sshd_config.d/00-fleet-console.conf line 2: bad"}
	prev := f.files[SSHDDropIn]
	if _, err := f.sys().SetSSHD(context.Background(), "yes", ""); err == nil {
		t.Fatal("no error")
	}
	if f.files[SSHDDropIn] != prev {
		t.Fatal("not restored")
	}
	if _, err := f.sys().SetSSHD(context.Background(), "maybe", ""); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	f.files["/etc/ssh/sshd_config"] = "PermitRootLogin yes\n"
	if _, err := f.sys().SetSSHD(context.Background(), "no", ""); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
}
