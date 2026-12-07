//go:build !windows

package terminal

import (
	"os"
	"os/exec"
	"regexp"
	"strings"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

var (
	reContainer = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	reCUser     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31})?$`)
)

// containerShell runs bash when the image has it, else sh.
const containerShell = `if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi`

// containerCommand builds docker exec into a running container. It returns a
// TerminalClosed error code instead of an error so the panel can say exactly
// what is wrong.
func (m *Manager) containerCommand(c *fleetv1.ContainerTarget) (*exec.Cmd, string) {
	if !m.cfg.ContainerShell {
		return nil, "container_shell_disabled"
	}
	id, user := c.GetId(), c.GetUser()
	if !reContainer.MatchString(id) || (user != "" && !reCUser.MatchString(user)) {
		return nil, "container_not_found"
	}
	bin := m.cfg.DockerBin
	if bin == "" {
		p, err := exec.LookPath("docker")
		if err != nil {
			return nil, "no_docker"
		}
		bin = p
	}
	if m.cfg.Inspect != nil {
		if !m.cfg.Inspect(id) {
			return nil, "container_not_running"
		}
	} else if out, err := exec.Command(bin, "inspect", "-f", "{{.State.Running}}", id).Output(); err != nil {
		return nil, "container_not_found"
	} else if strings.TrimSpace(string(out)) != "true" {
		return nil, "container_not_running"
	}
	args := []string{"docker", "exec", "-it", "-e", "TERM=xterm-256color"}
	if user != "" {
		args = append(args, "-u", user)
	}
	args = append(args, id, "sh", "-c", containerShell)
	lang := os.Getenv("LANG")
	if lang == "" {
		lang = "C.UTF-8"
	}
	return &exec.Cmd{
		Path: bin,
		Args: args,
		Dir:  "/",
		Env: []string{
			"TERM=xterm-256color", "HOME=/root", "LANG=" + lang,
			"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
			"FLEET_TERMINAL=1",
		},
	}, ""
}
