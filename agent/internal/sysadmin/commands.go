package sysadmin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs the OS commands. system: false in agent.yaml refuses them all.
//
//	updates.check {refresh}  updates.apply {packages(JSON), security}  updates.reboot {minutes}
//	updates.cancel_reboot  updates.auto {on}  sys.install {name}
//	cron.list  cron.save {user, content(base64), expect}
//	firewall.status  firewall.add {action, port, proto, from, comment}  firewall.delete {num, raw}  firewall.set {on, keep_ssh}
//	f2b.status  f2b.ban {jail, ip, ban}  f2b.set {enabled, maxretry, findtime, bantime, ignore(JSON)}
//	users.list  users.create {name, sudo, password, key}  users.delete {name, remove_home}  users.password {name, password}
//	users.lock {name, locked}  users.sudo {name, on}  users.key_add {user, key}  users.key_remove {user, fingerprint}
//	ssh.set {root_login, password_auth}
//	tunnel.status  tunnel.install {token, replace}  tunnel.uninstall
//	hw.health  ups.status {ups}  power.shutdown {minutes}
//	power.wake {mac, broadcast}  ipmi.power {host, user, password, action}
func RegisterCommands(d *dispatch.Dispatcher, s *System, enabled bool) {
	reg := func(kind string, h func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult) {
		d.Register(kind, func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
			if !enabled {
				return fail("disabled", "OS management is turned off on this server (system: false in agent.yaml).")
			}
			return h(ctx, cmd.GetArgs(), out)
		})
	}
	is := func(v string) bool { return v == "true" || v == "1" }

	reg("updates.check", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		u, err := s.CheckUpdates(ctx, is(a["refresh"]))
		if err != nil {
			return failErr(err)
		}
		emit(out, u)
		return ok(map[string]string{"count": strconv.Itoa(len(u.Packages)), "security": strconv.Itoa(u.Security), "reboot": strconv.FormatBool(u.Reboot)})
	})
	reg("updates.apply", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		var pkgs []string
		if a["packages"] != "" {
			if err := json.Unmarshal([]byte(a["packages"]), &pkgs); err != nil {
				return fail("invalid", "packages is a JSON list")
			}
		}
		w := streamer(out)
		err := s.ApplyUpdates(ctx, pkgs, is(a["security"]), w)
		w.Flush()
		if err != nil {
			return failErr(err)
		}
		reboot := s.exists("/var/run/reboot-required")
		return ok(map[string]string{"reboot": strconv.FormatBool(reboot)})
	})
	reg("updates.reboot", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		m, _ := strconv.Atoi(a["minutes"])
		at, err := s.ScheduleReboot(ctx, m)
		if err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"at": strconv.FormatInt(at.Unix(), 10)})
	})
	reg("hw.health", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		h, err := s.Health(ctx)
		if err != nil {
			return failErr(err)
		}
		emit(out, h)
		return ok(map[string]string{"disks": strconv.Itoa(len(h.Disks)), "pools": strconv.Itoa(len(h.Pools)), "ups": strconv.Itoa(len(h.UPS))})
	})
	reg("ups.status", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		u, err := s.UPSStatus(ctx, a["ups"])
		if err != nil {
			return failErr(err)
		}
		emit(out, u)
		return ok(map[string]string{"count": strconv.Itoa(len(u))})
	})
	reg("power.shutdown", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		m, _ := strconv.Atoi(a["minutes"])
		at, err := s.SchedulePowerOff(ctx, m)
		if err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"at": strconv.FormatInt(at.Unix(), 10)})
	})
	reg("power.wake", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(s.Wake(ctx, a["mac"], a["broadcast"]))
	})
	reg("ipmi.power", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		st, err := s.IPMIPower(ctx, a["host"], a["user"], a["password"], a["action"])
		if err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"status": st})
	})
	reg("updates.cancel_reboot", func(ctx context.Context, _ map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(s.CancelReboot(ctx))
	})
	reg("updates.auto", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := streamer(out)
		defer w.Flush()
		return result(s.SetAutoUpdates(ctx, is(a["on"]), w))
	})
	reg("sys.install", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := streamer(out)
		defer w.Flush()
		return result(s.Install(ctx, a["name"], w))
	})

	reg("tunnel.status", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		st := s.TunnelStatus(ctx)
		emit(out, st)
		return ok(map[string]string{"tunnel_id": st.TunnelID, "active": strconv.FormatBool(st.Active)})
	})
	reg("tunnel.install", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := streamer(out)
		rw := &redactWriter{w: w, secret: a["token"]}
		st, err := s.InstallTunnel(ctx, a["token"], is(a["replace"]), rw)
		w.Flush()
		if err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"tunnel_id": st.TunnelID, "active": strconv.FormatBool(st.Active), "version": st.Version})
	})
	reg("tunnel.uninstall", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		w := streamer(out)
		defer w.Flush()
		return result(s.UninstallTunnel(ctx, w))
	})

	reg("cron.list", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		c, err := s.ListCron(ctx)
		if err != nil {
			return failErr(err)
		}
		emit(out, c)
		return ok(nil)
	})
	reg("cron.save", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		content, err := base64.StdEncoding.DecodeString(a["content"])
		if err != nil {
			return fail("invalid", "content is base64")
		}
		if err := s.SaveCrontab(ctx, a["user"], string(content), a["expect"]); err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"sha256": sum(string(content) + map[bool]string{true: "", false: "\n"}[len(content) == 0 || strings.HasSuffix(string(content), "\n")])})
	})

	reg("firewall.status", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		f, err := s.FirewallStatus(ctx)
		if err != nil {
			return failErr(err)
		}
		emit(out, f)
		return ok(map[string]string{"tool": f.Tool, "active": strconv.FormatBool(f.Active)})
	})
	reg("firewall.add", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(s.AddRule(ctx, RuleSpec{Action: a["action"], Port: a["port"], Proto: a["proto"], From: a["from"], Comment: a["comment"]}))
	})
	reg("firewall.delete", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		n, _ := strconv.Atoi(a["num"])
		return result(s.DeleteRule(ctx, n, a["raw"]))
	})
	reg("firewall.set", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(s.SetFirewall(ctx, is(a["on"]), a["keep_ssh"] != "false"))
	})

	reg("f2b.status", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		f, err := s.Fail2banStatus(ctx)
		if err != nil {
			return failErr(err)
		}
		emit(out, f)
		return ok(nil)
	})
	reg("f2b.ban", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(s.Ban(ctx, a["jail"], a["ip"], is(a["ban"])))
	})
	reg("f2b.set", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		var ignore []string
		if a["ignore"] != "" {
			if err := json.Unmarshal([]byte(a["ignore"]), &ignore); err != nil {
				return fail("invalid", "ignore is a JSON list")
			}
		}
		n, _ := strconv.Atoi(a["maxretry"])
		return result(s.SetFail2ban(ctx, a["enabled"] != "false", n, a["findtime"], a["bantime"], ignore))
	})

	reg("users.list", func(ctx context.Context, _ map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		users, err := s.Users(ctx)
		if err != nil {
			return failErr(err)
		}
		sshd, sshErr := s.SSHDSettings(ctx)
		res := map[string]any{"users": users, "sshd": sshd}
		if sshErr != nil {
			res["sshdError"] = sshErr.Error()
		}
		emit(out, res)
		return ok(map[string]string{"count": strconv.Itoa(len(users))})
	})
	reg("users.create", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(s.CreateUser(ctx, a["name"], is(a["sudo"]), a["password"], a["key"]))
	})
	reg("users.delete", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(s.DeleteUser(ctx, a["name"], is(a["remove_home"])))
	})
	reg("users.password", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(s.SetPassword(ctx, a["name"], a["password"]))
	})
	reg("users.lock", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(s.SetLocked(ctx, a["name"], is(a["locked"])))
	})
	reg("users.sudo", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(s.SetSudo(ctx, a["name"], is(a["on"])))
	})
	reg("users.key_add", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		k, err := s.AddKey(ctx, a["user"], a["key"])
		if err != nil {
			return failErr(err)
		}
		return ok(map[string]string{"fingerprint": k.Fingerprint, "type": k.Type, "comment": k.Comment})
	})
	reg("users.key_remove", func(ctx context.Context, a map[string]string, _ dispatch.Output) *fleetv1.CommandResult {
		return result(s.RemoveKey(ctx, a["user"], a["fingerprint"]))
	})
	reg("ssh.set", func(ctx context.Context, a map[string]string, out dispatch.Output) *fleetv1.CommandResult {
		st, err := s.SetSSHD(ctx, a["root_login"], a["password_auth"])
		if err != nil {
			return failErr(err)
		}
		emit(out, st)
		return ok(nil)
	})
}

// streamer sends what's written as command output, a few lines at a time.
func streamer(out dispatch.Output) *lineWriter { return &lineWriter{out: out, last: time.Now()} }

type lineWriter struct {
	out  dispatch.Output
	buf  []byte
	last time.Time
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	if len(w.buf) > 4096 || time.Since(w.last) > 500*time.Millisecond {
		if i := strings.LastIndexByte(string(w.buf), '\n'); i >= 0 {
			w.send(w.buf[:i+1])
			w.buf = append([]byte(nil), w.buf[i+1:]...)
		} else if len(w.buf) > 32<<10 {
			w.Flush()
		}
	}
	return len(p), nil
}

// Flush sends whatever is left.
func (w *lineWriter) Flush() {
	w.send(w.buf)
	w.buf = nil
}

func (w *lineWriter) send(b []byte) {
	for len(b) > 0 {
		n := min(len(b), 32<<10)
		w.out(fleetv1.CommandOutput_STREAM_STDOUT, append([]byte(nil), b[:n]...))
		b = b[n:]
	}
	w.last = time.Now()
}

func emit(out dispatch.Output, v any) {
	b, _ := json.Marshal(v)
	for len(b) > 0 {
		n := min(len(b), 32<<10)
		out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
		b = b[n:]
	}
}

func ok(data map[string]string) *fleetv1.CommandResult {
	if data == nil {
		data = map[string]string{}
	}
	return &fleetv1.CommandResult{Ok: true, Data: data}
}

func result(err error) *fleetv1.CommandResult {
	if err != nil {
		return failErr(err)
	}
	return ok(nil)
}

func fail(code, msg string) *fleetv1.CommandResult {
	return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": msg}}
}

func failErr(err error) *fleetv1.CommandResult {
	code := "failed"
	for _, e := range []error{ErrInvalid, ErrNotFound, ErrDenied, ErrConflict, ErrUnsupported} {
		if errors.Is(err, e) {
			code = e.Error()
		}
	}
	msg := err.Error()
	if code != "failed" {
		msg = strings.TrimPrefix(msg, code+": ")
	}
	return fail(code, msg)
}

// redactWriter keeps a secret out of streamed output.
type redactWriter struct {
	w      interface{ Write([]byte) (int, error) }
	secret string
}

func (r *redactWriter) Write(p []byte) (int, error) {
	if r.secret != "" && strings.Contains(string(p), r.secret) {
		_, err := r.w.Write([]byte(strings.ReplaceAll(string(p), r.secret, "[token]")))
		return len(p), err
	}
	return r.w.Write(p)
}
