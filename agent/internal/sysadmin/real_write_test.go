package sysadmin

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
)

// TestRealWrites changes this (throwaway) machine: crontab, ufw, users, keys, sshd, fail2ban.
// FLEET_SYS_WRITE=1 go test ./internal/sysadmin -run RealWrites -v
func TestRealWrites(t *testing.T) {
	if os.Getenv("FLEET_SYS_WRITE") == "" {
		t.Skip("set FLEET_SYS_WRITE=1 on a throwaway machine")
	}
	s := &System{}
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// crontab
	c, err := s.ListCron(ctx)
	must(err)
	var root Crontab
	for _, x := range c.Crontabs {
		if x.User == "root" {
			root = x
		}
	}
	must(s.SaveCrontab(ctx, "root", root.Content+"*/5 * * * * /bin/true # fleet test\n", root.SHA256))
	if err := s.SaveCrontab(ctx, "root", "61 * * * * x\n", ""); err == nil {
		t.Fatal("bad crontab accepted")
	} else {
		t.Logf("bad crontab: %v", err)
	}
	c, _ = s.ListCron(ctx)
	t.Logf("crontab now: %q", c.Crontabs[len(c.Crontabs)-1].Content)

	// ufw (may be refused in a container without netfilter rights)
	if err := s.AddRule(ctx, RuleSpec{Action: "allow", Port: "8080", Proto: "tcp", From: "10.0.0.0/8", Comment: "fleet test"}); err != nil {
		t.Logf("ufw add: %v", err)
	}
	if err := s.SetFirewall(ctx, true, true); err != nil {
		t.Logf("ufw enable: %v", err)
	}
	f, err := s.FirewallStatus(ctx)
	must(err)
	t.Logf("ufw active=%v in=%s rules=%+v", f.Active, f.Incoming, f.Rules)
	for i := len(f.Rules) - 1; i >= 0; i-- {
		if f.Rules[i].Comment == "fleet test" && f.Rules[i].Num > 0 {
			must(s.DeleteRule(ctx, f.Rules[i].Num, f.Rules[i].Raw))
			break
		}
	}
	_ = s.SetFirewall(ctx, false, true)

	// users and keys
	_ = s.DeleteUser(ctx, "fleettest", true)
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test@fleet"
	must(s.CreateUser(ctx, "fleettest", true, "A-long-test-password-1", key))
	us, _ := s.Users(ctx)
	for _, u := range us {
		if u.Name == "fleettest" {
			t.Logf("user %+v", u)
			if !u.Sudo || u.Password != "set" || len(u.Keys) != 1 {
				t.Fatal("user not as expected")
			}
		}
	}
	st, _ := os.Stat("/home/fleettest/.ssh/authorized_keys")
	t.Logf("keys file mode %v", st.Mode())
	must(s.SetLocked(ctx, "fleettest", true))
	must(s.SetSudo(ctx, "fleettest", false))
	must(s.RemoveKey(ctx, "fleettest", us[len(us)-1].Keys[0].Fingerprint))
	us, _ = s.Users(ctx)
	t.Logf("after: %+v", us[len(us)-1])
	must(s.DeleteUser(ctx, "fleettest", true))

	// sshd
	if sd, err := s.SetSSHD(ctx, "prohibit-password", "no"); err != nil {
		t.Logf("sshd: %v", err)
	} else {
		t.Logf("sshd now root=%s password=%s managed=%v", sd.PermitRootLogin, sd.PasswordAuthentication, sd.Managed)
	}
	_ = os.Remove(SSHDDropIn)

	// fail2ban (needs the server running)
	_, _, _ = s.code(ctx, "systemctl", "start", "fail2ban")
	if err := s.SetFail2ban(ctx, true, 4, "10m", "1h", []string{"203.0.113.0/24"}); err != nil {
		t.Logf("fail2ban set: %v", err)
	}
	fb, _ := s.Fail2banStatus(ctx)
	t.Logf("fail2ban %+v", fb)

	// updates apply of one package, streamed
	var out strings.Builder
	if err := s.ApplyUpdates(ctx, []string{"libasound2-data"}, false, io.MultiWriter(&out)); err != nil {
		t.Logf("apply: %v", err)
	}
	t.Logf("apply output tail: %s", lastLine(out.String()))
}
