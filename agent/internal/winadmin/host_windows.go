//go:build windows

package winadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"
)

func system32(name string) string {
	return filepath.Join(os.Getenv("SystemRoot"), "System32", name)
}

func powershell() string {
	return system32(`WindowsPowerShell\v1.0\powershell.exe`)
}

// run runs a program and returns its output (stderr appended on failure).
func run(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var out, errb bytes.Buffer
	c := exec.CommandContext(ctx, name, args...)
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = strings.TrimSpace(out.String())
		}
		return out.Bytes(), fmt.Errorf("%s: %v %s", filepath.Base(name), err, trim(msg, 600))
	}
	return out.Bytes(), nil
}

// ps runs a PowerShell script (written to a temp file in dir) with extra
// environment variables; stdout goes to w when given.
func ps(ctx context.Context, dir string, timeout time.Duration, script string, env []string, w io.Writer) ([]byte, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(dir, "win-*.ps1")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(script); err != nil {
		f.Close()
		return nil, err
	}
	f.Close()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var out, errb bytes.Buffer
	c := exec.CommandContext(ctx, powershell(), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", f.Name())
	c.Env = append(os.Environ(), env...)
	if w != nil {
		c.Stdout = io.MultiWriter(&out, w)
	} else {
		c.Stdout = &out
	}
	c.Stderr = &errb
	if err := c.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if i := strings.Index(msg, "\n"); i > 0 && len(msg) > 400 {
			msg = msg[:i]
		}
		return out.Bytes(), fmt.Errorf("PowerShell: %v %s", err, trim(msg, 800))
	}
	return out.Bytes(), nil
}

// ---------------------------------------------------------------- events

// Events reads the Event Log, newest first.
func Events(ctx context.Context, q EventQuery) ([]Event, error) {
	xp, err := q.XPath()
	if err != nil {
		return nil, err
	}
	n := q.Max
	if n <= 0 || n > 1000 {
		n = 200
	}
	out, err := run(ctx, 60*time.Second, system32("wevtutil.exe"), "qe", q.Log, "/q:"+xp, "/c:"+strconv.Itoa(n), "/rd:true", "/f:RenderedXml")
	if err != nil {
		if strings.Contains(err.Error(), "15007") || strings.Contains(strings.ToLower(err.Error()), "not found") {
			return nil, fmt.Errorf("%w: there's no event log called %s", ErrNotFound, q.Log)
		}
		return nil, err
	}
	return ParseEvents(out)
}

// Logs lists event logs that have records, the usual ones first.
func Logs(ctx context.Context) ([]string, error) {
	out, err := run(ctx, 30*time.Second, system32("wevtutil.exe"), "el")
	if err != nil {
		return nil, err
	}
	first := []string{"Application", "System", "Security", "Setup"}
	seen := map[string]bool{}
	list := append([]string{}, first...)
	for _, l := range first {
		seen[l] = true
	}
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || seen[l] || !logRe.MatchString(l) {
			continue
		}
		// Operational and Admin channels are the readable ones; analytic/debug logs are off by default.
		if strings.HasSuffix(l, "/Operational") || strings.HasSuffix(l, "/Admin") || !strings.Contains(l, "/") {
			list = append(list, l)
		}
	}
	return list, nil
}

// ---------------------------------------------------------------- IIS

func appcmd() string { return system32(`inetsrv\appcmd.exe`) }

// IIS lists sites and application pools; ok is false when IIS isn't installed.
func IIS(ctx context.Context) (sites []Site, pools []Pool, ok bool, err error) {
	if _, err := os.Stat(appcmd()); err != nil {
		return nil, nil, false, nil
	}
	get := func(kind string) ([]byte, error) {
		return run(ctx, 60*time.Second, appcmd(), "list", kind, "/xml")
	}
	s, err := get("site")
	if err != nil {
		return nil, nil, true, err
	}
	p, err := get("apppool")
	if err != nil {
		return nil, nil, true, err
	}
	a, _ := get("app")
	v, _ := get("vdir")
	sites, pools, err = ParseIIS(s, p, a, v)
	return sites, pools, true, err
}

func IISAction(ctx context.Context, kind, name, action string) (string, error) {
	args, err := IISArgs(kind, name, action)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(appcmd()); err != nil {
		return "", fmt.Errorf("%w: IIS isn't installed on this server", ErrNotFound)
	}
	out, err := run(ctx, 2*time.Minute, appcmd(), args...)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// ---------------------------------------------------------------- updates

type UpdateScan struct {
	Updates        []Update `json:"updates"`
	RebootRequired bool     `json:"reboot_required"`
	LastInstall    string   `json:"last_install,omitempty"`
}

func ScanUpdates(ctx context.Context, dir string) (*UpdateScan, error) {
	out, err := ps(ctx, dir, 20*time.Minute, psUpdatesScan, nil, nil)
	if err != nil {
		return nil, err
	}
	var s UpdateScan
	if err := json.Unmarshal(lastJSON(out), &s); err != nil {
		return nil, fmt.Errorf("reading the update list: %w", err)
	}
	if s.Updates == nil {
		s.Updates = []Update{}
	}
	return &s, nil
}

func InstallUpdates(ctx context.Context, dir string, ids []string, reboot string, w io.Writer) (*UpdateResult, error) {
	if err := UpdateIDs(ids); err != nil {
		return nil, err
	}
	if reboot != "if_needed" {
		reboot = "never"
	}
	out, err := ps(ctx, dir, 3*time.Hour, psUpdatesInstall, []string{"FLEET_UPDATE_IDS=" + strings.Join(ids, ","), "FLEET_REBOOT=" + reboot}, w)
	if err != nil {
		return nil, err
	}
	var r UpdateResult
	for _, l := range strings.Split(string(out), "\n") {
		if after, ok := strings.CutPrefix(strings.TrimSpace(l), "RESULT "); ok {
			_ = json.Unmarshal([]byte(after), &r)
		}
	}
	return &r, nil
}

func UpdateHistory(ctx context.Context, dir string) (json.RawMessage, error) {
	out, err := ps(ctx, dir, 5*time.Minute, psUpdatesHistory, nil, nil)
	if err != nil {
		return nil, err
	}
	b := lastJSON(out)
	if !json.Valid(b) {
		return nil, fmt.Errorf("reading the update history")
	}
	return b, nil
}

func Certs(ctx context.Context, dir string) (json.RawMessage, error) {
	out, err := ps(ctx, dir, 2*time.Minute, psCerts, nil, nil)
	if err != nil {
		return nil, err
	}
	b := lastJSON(out)
	if !json.Valid(b) {
		return nil, fmt.Errorf("reading the certificates")
	}
	return b, nil
}

// Reboot schedules a restart in minutes (0-720) with a reason.
func Reboot(ctx context.Context, minutes int, cancel bool) (string, error) {
	if cancel {
		if _, err := run(ctx, 30*time.Second, system32("shutdown.exe"), "/a"); err != nil {
			return "", err
		}
		return "Restart cancelled.", nil
	}
	if minutes < 0 || minutes > 720 {
		return "", fmt.Errorf("%w: 0 to 720 minutes", ErrInvalid)
	}
	secs := max(30, minutes*60)
	if _, err := run(ctx, 30*time.Second, system32("shutdown.exe"), "/r", "/t", strconv.Itoa(secs), "/c", "Restart from ServerKeel", "/d", "p:4:1"); err != nil {
		return "", err
	}
	return fmt.Sprintf("Restarting in %d seconds.", secs), nil
}

// lastJSON returns the last line that starts with { or [.
func lastJSON(b []byte) []byte {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if strings.HasPrefix(l, "{") || strings.HasPrefix(l, "[") {
			return []byte(l)
		}
	}
	return []byte("null")
}

// ---------------------------------------------------------------- software

// Program is an installed program (Programs and Features).
type Program struct {
	Name      string
	Version   string
	Arch      string
	Publisher string
}

// Software reads the uninstall keys (64- and 32-bit), without system
// components and updates listed under their product.
func Software() []Program {
	var out []Program
	seen := map[string]bool{}
	for _, view := range []struct {
		access uint32
		arch   string
	}{{registry.WOW64_64KEY, "x64"}, {registry.WOW64_32KEY, "x86"}} {
		root, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`, registry.ENUMERATE_SUB_KEYS|view.access)
		if err != nil {
			continue
		}
		names, _ := root.ReadSubKeyNames(-1)
		root.Close()
		for _, n := range names {
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\`+n, registry.QUERY_VALUE|view.access)
			if err != nil {
				continue
			}
			name, _, _ := k.GetStringValue("DisplayName")
			ver, _, _ := k.GetStringValue("DisplayVersion")
			pub, _, _ := k.GetStringValue("Publisher")
			sys, _, _ := k.GetIntegerValue("SystemComponent")
			parent, _, _ := k.GetStringValue("ParentKeyName")
			k.Close()
			name = strings.TrimSpace(name)
			if name == "" || sys == 1 || parent != "" || seen[name+"|"+ver] {
				continue
			}
			seen[name+"|"+ver] = true
			out = append(out, Program{Name: name, Version: ver, Arch: view.arch, Publisher: pub})
		}
	}
	return out
}
