package caddy

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs the panel's web server commands:
//
//	sites.scan                                  rescan now
//	caddy.read      {server}                    config on stdout; data: path, sha256, editable
//	caddy.validate  {server, content(b64)}      validator output on stdout
//	caddy.apply     {server, content(b64), sha256}  validate, back up, write, reload (rolls back on failure)
//
// "server" is a WebServer id from the latest report. Paths never come from
// the panel: the agent writes only the config file it discovered itself.
// allowEdit=false (agent.yaml caddy_edit: false) refuses caddy.apply.
func RegisterCommands(d *dispatch.Dispatcher, m *Monitor, allowEdit bool) {
	d.Register("sites.scan", func(ctx context.Context, _ *fleetv1.Command, _ dispatch.Output) *fleetv1.CommandResult {
		m.Rescan(ctx)
		rep, _, _ := m.Take(0, 0)
		n := 0
		if rep != nil {
			n = len(rep.GetSites())
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"sites": strconv.Itoa(n)}}
	})

	d.Register("caddy.read", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		s, res := lookup(ctx, m, cmd)
		if s == nil {
			return res
		}
		b, err := s.ReadConfig(ctx)
		if err != nil {
			return fail("read_failed", err.Error())
		}
		emitChunks(out, b)
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{
			"path": s.ConfigPath, "host_path": s.HostPath, "sha256": Sum(b), "bytes": strconv.Itoa(len(b)),
			"editable": boolStr(s.Editable() && allowEdit), "not_editable_reason": notEditable(s, allowEdit), "adapter": s.Adapter,
		}}
	})

	d.Register("caddy.validate", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		s, res := lookup(ctx, m, cmd)
		if s == nil {
			return res
		}
		content, err := base64.StdEncoding.DecodeString(cmd.GetArgs()["content"])
		if err != nil {
			return fail("bad_args", "content must be base64")
		}
		text, err := s.Validate(ctx, content)
		emitChunks(out, []byte(text))
		if err != nil {
			return fail(code(err), firstOf(text, err))
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"valid": "1", "sha256": Sum(content)}}
	})

	d.Register("caddy.apply", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		s, res := lookup(ctx, m, cmd)
		if s == nil {
			return res
		}
		if !allowEdit {
			return fail("not_editable", notEditable(s, allowEdit))
		}
		content, err := base64.StdEncoding.DecodeString(cmd.GetArgs()["content"])
		if err != nil {
			return fail("bad_args", "content must be base64")
		}
		backup, text, err := s.Apply(ctx, content, cmd.GetArgs()["sha256"])
		emitChunks(out, []byte(text))
		data := map[string]string{"backup": backup}
		if err != nil {
			r := fail(code(err), firstOf(text, err))
			for k, v := range data {
				r.Data[k] = v
			}
			return r
		}
		m.Rescan(ctx) // the panel sees the new sites right away
		data["sha256"] = Sum(content)
		return &fleetv1.CommandResult{Ok: true, Data: data}
	})
}

func lookup(ctx context.Context, m *Monitor, cmd *fleetv1.Command) (*Server, *fleetv1.CommandResult) {
	id := cmd.GetArgs()["server"]
	if id == "" {
		return nil, fail("bad_args", "server is required")
	}
	s := m.Server(id)
	if s == nil {
		m.Rescan(ctx) // started or renamed since the last scan
		s = m.Server(id)
	}
	if s == nil {
		return nil, fail("unknown_server", "no running web server with id "+id)
	}
	return s, nil
}

func emitChunks(out dispatch.Output, b []byte) {
	for len(b) > 0 {
		n := min(len(b), 32<<10)
		out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
		b = b[n:]
	}
}

func code(err error) string {
	for _, e := range []error{ErrNotEditable, ErrChangedOnServer, ErrInvalid, ErrReloadFailed, ErrTooLarge} {
		if errors.Is(err, e) {
			return e.Error()
		}
	}
	return "failed"
}

func fail(code, msg string) *fleetv1.CommandResult {
	return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": msg}}
}

func firstOf(text string, err error) string {
	if text != "" {
		return logLineLast(text)
	}
	return err.Error()
}

func logLineLast(text string) string {
	for i := len(text) - 1; i >= 0; i-- {
		if text[i] == '\n' {
			return text[i+1:]
		}
	}
	return text
}

func notEditable(s *Server, allowEdit bool) string {
	if !allowEdit {
		return "editing is turned off on this server (caddy_edit: false in /etc/fleet-agent/agent.yaml)"
	}
	if s.HostPath == "" && s.NotEditableReason == "" {
		return "the config file is not reachable from the host"
	}
	return s.NotEditableReason
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}
