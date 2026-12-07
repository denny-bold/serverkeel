package localapi

import (
	"context"
	"encoding/json"
	"errors"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs:
//
//	api.call {call (JSON Call)}   the answer body on stdout; data: status, content_type, truncated
//
// enabled=false (agent.yaml local_api: false) refuses it.
func RegisterCommands(d *dispatch.Dispatcher, c *Client, enabled bool) {
	d.Register("api.call", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "Service APIs are turned off on this server (local_api: false in /etc/fleet-agent/agent.yaml)"}}
		}
		var call Call
		if err := json.Unmarshal([]byte(cmd.GetArgs()["call"]), &call); err != nil {
			return &fleetv1.CommandResult{Error: "invalid", Data: map[string]string{"message": "no call given"}}
		}
		a, err := c.Do(ctx, call)
		if err != nil {
			code := "failed"
			switch {
			case errors.Is(err, ErrInvalid):
				code = "invalid"
			case errors.Is(err, ErrRefused):
				code = "refused"
			}
			msg := strings.TrimPrefix(strings.TrimPrefix(err.Error(), "invalid: "), "refused: ")
			return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": msg}}
		}
		b := []byte(a.Body)
		for len(b) > 0 {
			n := min(len(b), 32<<10)
			out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
			b = b[n:]
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"status": strconv.Itoa(a.Status), "content_type": a.ContentType, "truncated": strconv.FormatBool(a.Truncated)}}
	})
}

// RegisterHeadscale installs:
//
//	headscale.apikey {container}   makes a Headscale API key for the panel; the key on stdout
//
// It runs "headscale apikeys create" inside that Headscale container, nothing else.
func RegisterHeadscale(d *dispatch.Dispatcher, run func(ctx context.Context, name string, args ...string) ([]byte, error), enabled bool) {
	d.Register("headscale.apikey", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "Service APIs are turned off on this server (local_api: false in /etc/fleet-agent/agent.yaml)"}}
		}
		c := cmd.GetArgs()["container"]
		if !containerRe.MatchString(c) {
			return &fleetv1.CommandResult{Error: "invalid", Data: map[string]string{"message": "bad container name"}}
		}
		if run == nil {
			run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
				return exec.CommandContext(ctx, name, args...).CombinedOutput()
			}
		}
		b, err := run(ctx, "docker", "exec", c, "headscale", "apikeys", "create", "--expiration", "3650d")
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		key := strings.TrimSpace(lines[len(lines)-1])
		if err != nil || !apiKeyRe.MatchString(key) {
			msg := strings.TrimSpace(string(b))
			if len(msg) > 300 {
				msg = msg[:300]
			}
			if msg == "" && err != nil {
				msg = err.Error()
			}
			return &fleetv1.CommandResult{Error: "failed", Data: map[string]string{"message": "headscale apikeys create failed: " + msg}}
		}
		out(fleetv1.CommandOutput_STREAM_STDOUT, []byte(key))
		return &fleetv1.CommandResult{Ok: true}
	})
}

var apiKeyRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{20,200}$`)
