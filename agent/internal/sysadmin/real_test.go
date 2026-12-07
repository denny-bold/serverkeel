package sysadmin

import (
	"context"
	"encoding/json"
	"os"
	"testing"
)

// TestRealReadOnly reads this machine (nothing is changed).
// FLEET_SYS_IT=1 go test ./internal/sysadmin -run Real -v
func TestRealReadOnly(t *testing.T) {
	if os.Getenv("FLEET_SYS_IT") == "" {
		t.Skip("set FLEET_SYS_IT=1")
	}
	s := &System{}
	ctx := context.Background()
	show := func(name string, v any, err error) {
		b, _ := json.Marshal(v)
		if len(b) > 600 {
			b = append(b[:600], "…"...)
		}
		t.Logf("%s: err=%v %s", name, err, b)
	}
	u, err := s.CheckUpdates(ctx, false)
	show("updates", u, err)
	c, err := s.ListCron(ctx)
	show("cron", c, err)
	f, err := s.FirewallStatus(ctx)
	show("firewall", f, err)
	us, err := s.Users(ctx)
	show("users", us, err)
	sd, err := s.SSHDSettings(ctx)
	show("sshd", sd, err)
	fb, err := s.Fail2banStatus(ctx)
	show("fail2ban", fb, err)
}
