package hosting

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs:
//
//	hosting.scan             report as JSON on stdout (panel "" when there is none)
//	hosting.login {user,app} one-time sign-in URL on stdout; no user = administrator;
//	                         app "files" / "backups" opens that tool (cPanel)
//	hosting.options          plans and PHP versions as JSON on stdout
//	hosting.act {action,user,domain,value,email,password}
//	                         suspend | unsuspend | plan | php | create | delete
//
// allowLogin=false (agent.yaml hosting_login: false) refuses hosting.login;
// allowActions=false (hosting_actions: false) refuses hosting.act.
func RegisterCommands(d *dispatch.Dispatcher, h *Host, allowLogin, allowActions bool) {
	d.Register("hosting.scan", func(ctx context.Context, _ *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		rep, err := h.Scan(ctx)
		if err != nil {
			return &fleetv1.CommandResult{Error: "scan_failed", Data: map[string]string{"message": err.Error(), "panel": h.Kind()}}
		}
		b, _ := json.Marshal(rep)
		for len(b) > 0 {
			n := min(len(b), 32<<10)
			out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
			b = b[n:]
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"panel": rep.Panel, "accounts": strconv.Itoa(len(rep.Accounts))}}
	})
	d.Register("hosting.login", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !allowLogin {
			return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "panel sign-in is turned off on this server (hosting_login: false in /etc/fleet-agent/agent.yaml)"}}
		}
		url, err := h.Login(ctx, cmd.GetArgs()["user"], cmd.GetArgs()["app"])
		if err != nil {
			code, msg := "login_failed", err.Error()
			switch {
			case errors.Is(err, ErrNoPanel):
				code, msg = "no_panel", "this server's panel has no one-time sign-in links"
			case err.Error() == "no_such_account":
				code, msg = "no_such_account", "that account is not on this panel any more"
			case err.Error() == "bad_user":
				code, msg = "bad_args", "not a valid account name"
			case err.Error() == "bad_app":
				code, msg = "bad_args", "unknown panel tool"
			}
			return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": msg}}
		}
		out(fleetv1.CommandOutput_STREAM_STDOUT, []byte(url))
		return &fleetv1.CommandResult{Ok: true}
	})
	d.Register("hosting.options", func(ctx context.Context, _ *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		o, err := h.Options(ctx)
		if err != nil {
			return failure(err)
		}
		b, _ := json.Marshal(o)
		out(fleetv1.CommandOutput_STREAM_STDOUT, b)
		return &fleetv1.CommandResult{Ok: true}
	})
	d.Register("hosting.act", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !allowActions {
			return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "changing panel accounts is turned off on this server (hosting_actions: false in /etc/fleet-agent/agent.yaml)"}}
		}
		a := cmd.GetArgs()
		msg, err := h.Act(ctx, ActArgs{Action: a["action"], User: a["user"], Domain: a["domain"], Value: a["value"], Email: a["email"], Password: a["password"]})
		if err != nil {
			return failure(err)
		}
		out(fleetv1.CommandOutput_STREAM_STDOUT, []byte(msg))
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"message": msg}}
	})
}

func failure(err error) *fleetv1.CommandResult {
	switch {
	case errors.Is(err, ErrNoPanel):
		return &fleetv1.CommandResult{Error: "no_panel", Data: map[string]string{"message": "no hosting panel on this server"}}
	case errors.Is(err, ErrUnsupported):
		return &fleetv1.CommandResult{Error: "unsupported", Data: map[string]string{"message": "this panel does not offer that here"}}
	}
	return &fleetv1.CommandResult{Error: "failed", Data: map[string]string{"message": err.Error()}}
}
