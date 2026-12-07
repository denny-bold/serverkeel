// Package hostadmin is the panel's day-to-day server management: systemd
// services and files. Every command names its target explicitly, inputs are
// validated here (the panel is not trusted to have done it), and a few
// things are refused outright: stopping the agent itself, and touching the
// agent's own identity or the kernel's virtual file systems.
package hostadmin

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Unit is one systemd service as the list shows it.
type Unit struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Load        string `json:"load"`
	Active      string `json:"active"`
	Sub         string `json:"sub"`
	Enabled     string `json:"enabled"` // enabled | disabled | static | masked | indirect | generated | ""
}

var unitRe = regexp.MustCompile(`^[A-Za-z0-9@._:\\-]{1,200}$`)

// SelfUnits are never stopped, disabled or masked from the panel: doing so
// would cut the panel off from this server.
var SelfUnits = map[string]bool{"fleet-agent.service": true}

// Runner runs a program and returns its combined output; tests replace it.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

func execRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(cmd.Environ(), "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=", "LC_ALL=C")
	return cmd.CombinedOutput()
}

// Services reads and drives systemd.
type Services struct {
	Run Runner
}

func (s *Services) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if s.Run != nil {
		return s.Run(ctx, name, args...)
	}
	return execRunner(ctx, name, args...)
}

// NormalizeUnit returns "name.service" for a bare name, or an error for anything that isn't a unit name.
func NormalizeUnit(u string) (string, error) {
	u = strings.TrimSpace(u)
	if !unitRe.MatchString(u) || strings.HasPrefix(u, "-") {
		return "", fmt.Errorf("not a unit name: %q", u)
	}
	if !strings.Contains(u, ".") {
		u += ".service"
	}
	return u, nil
}

// List returns every service unit systemd knows, loaded or not.
func (s *Services) List(ctx context.Context) ([]Unit, error) {
	out, err := s.run(ctx, "systemctl", "list-units", "--type=service", "--all", "--no-legend", "--plain", "--no-pager")
	if err != nil {
		return nil, fmt.Errorf("systemctl list-units: %v: %s", err, firstLine(out))
	}
	byName := map[string]*Unit{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || !strings.HasSuffix(f[0], ".service") {
			continue
		}
		byName[f[0]] = &Unit{Name: f[0], Load: f[1], Active: f[2], Sub: f[3], Description: strings.Join(f[4:], " ")}
	}
	files, err := s.run(ctx, "systemctl", "list-unit-files", "--type=service", "--no-legend", "--plain", "--no-pager")
	if err == nil {
		sc = bufio.NewScanner(bytes.NewReader(files))
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 2 || !strings.HasSuffix(f[0], ".service") {
				continue
			}
			u := byName[f[0]]
			if u == nil {
				if strings.HasSuffix(f[0], "@.service") { // templates only exist as instances
					continue
				}
				u = &Unit{Name: f[0], Load: "loaded", Active: "inactive", Sub: "dead"}
				byName[f[0]] = u
			}
			u.Enabled = f[1]
		}
	}
	list := make([]Unit, 0, len(byName))
	for _, u := range byName {
		list = append(list, *u)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return list, nil
}

// Detail is one service with its properties and recent log.
type Detail struct {
	Unit
	Props map[string]string `json:"props"`
	Log   string            `json:"log"`
}

var showProps = []string{"Id", "Description", "LoadState", "ActiveState", "SubState", "UnitFileState", "FragmentPath", "MainPID", "ExecMainStartTimestamp",
	"ActiveEnterTimestamp", "MemoryCurrent", "CPUUsageNSec", "TasksCurrent", "NRestarts", "Restart", "User", "Group", "WorkingDirectory", "Result", "ExecStart"}

// Show returns a unit's properties and the last lines of its journal.
func (s *Services) Show(ctx context.Context, unit string, lines int) (*Detail, error) {
	unit, err := NormalizeUnit(unit)
	if err != nil {
		return nil, err
	}
	out, err := s.run(ctx, "systemctl", "show", unit, "--no-pager", "-p", strings.Join(showProps, ","))
	if err != nil {
		return nil, fmt.Errorf("systemctl show: %v: %s", err, firstLine(out))
	}
	props := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			props[k] = v
		}
	}
	if props["LoadState"] == "not-found" {
		return nil, fmt.Errorf("no unit called %s", unit)
	}
	if lines <= 0 || lines > 2000 {
		lines = 200
	}
	log, _ := s.run(ctx, "journalctl", "-u", unit, "-n", fmt.Sprint(lines), "--no-pager", "-o", "short-iso", "-q")
	return &Detail{Unit: Unit{Name: unit, Description: props["Description"], Load: props["LoadState"], Active: props["ActiveState"], Sub: props["SubState"],
		Enabled: props["UnitFileState"]}, Props: props, Log: string(log)}, nil
}

// Actions the panel may ask for.
var Actions = map[string]bool{"start": true, "stop": true, "restart": true, "reload": true, "enable": true, "disable": true, "mask": true, "unmask": true}

// Act runs one systemctl action and returns the unit's state afterwards.
func (s *Services) Act(ctx context.Context, unit, action string) (*Unit, string, error) {
	unit, err := NormalizeUnit(unit)
	if err != nil {
		return nil, "", err
	}
	if !Actions[action] {
		return nil, "", fmt.Errorf("unknown action %q", action)
	}
	if SelfUnits[unit] && action != "start" && action != "enable" && action != "unmask" {
		verb := map[string]string{"stop": "stopping", "restart": "restarting", "reload": "reloading", "disable": "disabling", "mask": "masking"}[action]
		return nil, "", fmt.Errorf("%s runs this agent: %s it from the panel would cut the panel off. Use a terminal or the upgrade button", unit, verb)
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	out, err := s.run(ctx, "systemctl", action, unit, "--no-pager")
	if err != nil {
		return nil, string(out), fmt.Errorf("systemctl %s %s failed: %s", action, unit, firstLine(out))
	}
	d, err := s.Show(ctx, unit, 1)
	if err != nil {
		return nil, string(out), err
	}
	return &d.Unit, string(out), nil
}

func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i > 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

func toJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
