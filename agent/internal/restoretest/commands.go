// Package restoretest runs backup restore tests for the panel: Proxmox guest
// backups restored into a scratch guest, web-stack site and App Store app
// snapshots and WordPress backups restored into scratch folders and scratch
// databases. Nothing live is touched.
package restoretest

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/denny-bold/fleet-console/agent/internal/apps"
	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	"github.com/denny-bold/fleet-console/agent/internal/pve"
	"github.com/denny-bold/fleet-console/agent/internal/rtcheck"
	"github.com/denny-bold/fleet-console/agent/internal/stack"
	"github.com/denny-bold/fleet-console/agent/internal/wordpress"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// Deps are the managers whose backups can be tested, with their agent.yaml switches.
type Deps struct {
	PVE     *pve.PVE
	PVEOn   bool
	Apps    *apps.Manager
	AppsOn  bool
	Stack   *stack.Stack
	StackOn bool
	WP      *wordpress.WP
	WPOn    bool
}

// RegisterCommands installs:
//
//	restore.test {kind, target, backup?, spec?}   log on stdout; data result (JSON), failed
//
// kind: proxmox (target = guest id, spec = JSON pve.RTSpec), site (target =
// site user), app (target = instance), wordpress (target = site path).
// enabled=false (agent.yaml restore_tests: false) refuses it.
func RegisterCommands(d *dispatch.Dispatcher, deps Deps, enabled bool) {
	d.Register("restore.test", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return fail("disabled", "Restore tests are turned off on this server (restore_tests: false in /etc/fleet-agent/agent.yaml)")
		}
		a := cmd.GetArgs()
		w := &lines{out: out}
		defer w.flush()
		var (
			res *rtcheck.Result
			err error
		)
		switch a["kind"] {
		case "proxmox":
			if deps.PVE == nil || !deps.PVEOn {
				return fail("disabled", "Proxmox management is turned off on this server (proxmox: false in agent.yaml)")
			}
			var spec pve.RTSpec
			if s := a["spec"]; s != "" {
				if json.Unmarshal([]byte(s), &spec) != nil {
					return fail("invalid", "bad test settings")
				}
			}
			spec.VMID, _ = strconv.Atoi(a["target"])
			if b := a["backup"]; b != "" {
				spec.VolID = b
			}
			res, err = deps.PVE.RestoreTest(ctx, spec, w)
		case "site":
			if deps.Stack == nil || !deps.StackOn {
				return fail("disabled", "The web stack is turned off on this server (stack: false in agent.yaml)")
			}
			res, err = deps.Stack.RestoreTest(ctx, a["target"], a["backup"], w)
		case "app":
			if deps.Apps == nil || !deps.AppsOn {
				return fail("disabled", "Apps are turned off on this server (apps: false in agent.yaml)")
			}
			res, err = deps.Apps.RestoreTest(ctx, a["target"], a["backup"], w)
		case "wordpress":
			if deps.WP == nil || !deps.WPOn {
				return fail("disabled", "WordPress changes are turned off on this server (wordpress: false in agent.yaml)")
			}
			res, err = deps.WP.RestoreTest(ctx, a["target"], a["backup"], w)
		default:
			return fail("invalid", "unknown restore test kind")
		}
		if err != nil {
			return fail("failed", err.Error())
		}
		b, _ := json.Marshal(res)
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"result": string(b), "failed": strconv.FormatBool(res.Failed())}}
	})
}

func fail(code, msg string) *fleetv1.CommandResult {
	return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": rtcheck.Trim(msg, 1000)}}
}

// lines sends output a line at a time.
type lines struct {
	out dispatch.Output
	buf strings.Builder
}

func (l *lines) Write(p []byte) (int, error) {
	l.buf.Write(p)
	s := l.buf.String()
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		l.out(fleetv1.CommandOutput_STREAM_STDOUT, []byte(s[:i+1]))
		l.buf.Reset()
		l.buf.WriteString(s[i+1:])
	}
	return len(p), nil
}

func (l *lines) flush() {
	if l.buf.Len() > 0 {
		l.out(fleetv1.CommandOutput_STREAM_STDOUT, []byte(l.buf.String()))
		l.buf.Reset()
	}
}
