package sysadmin

import (
	"context"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Package is one pending update.
type Package struct {
	Name      string `json:"name"`
	Current   string `json:"current,omitempty"`
	Available string `json:"available"`
	Source    string `json:"source,omitempty"`
	Security  bool   `json:"security"`
}

// Updates is the state of OS packages on the machine.
type Updates struct {
	Manager    string    `json:"manager"` // apt | dnf | yum | ""
	Packages   []Package `json:"packages"`
	Security   int       `json:"security"`
	Reboot     bool      `json:"reboot"`
	RebootWhy  []string  `json:"rebootWhy,omitempty"`
	Held       []string  `json:"held,omitempty"`
	Refreshed  int64     `json:"refreshed,omitempty"` // unix seconds the package lists were last updated
	Auto       *bool     `json:"auto,omitempty"`      // unattended security updates
	AutoTool   string    `json:"autoTool,omitempty"`
	RebootAt   int64     `json:"rebootAt,omitempty"` // a reboot this agent scheduled
	Kernel     string    `json:"kernel,omitempty"`
	OS         string    `json:"os,omitempty"`
	CheckError string    `json:"checkError,omitempty"`
}

var (
	pkgNameRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._:@-]{0,127}$`)
	aptListRe  = regexp.MustCompile(`^([^/\s]+)/(\S+)\s+(\S+)\s+(\S+)(?:\s+\[upgradable from: ([^\]]+)\])?`)
	dnfCheckRe = regexp.MustCompile(`^(\S+)\.(\S+)\s+(\S+)\s+(\S+)\s*$`)
)

// Manager is the package manager on this machine.
func (s *System) Manager() string {
	switch {
	case s.look("apt-get"):
		return "apt"
	case s.look("dnf"):
		return "dnf"
	case s.look("yum"):
		return "yum"
	}
	return ""
}

// CheckUpdates lists pending updates. refresh first downloads fresh package lists.
func (s *System) CheckUpdates(ctx context.Context, refresh bool) (*Updates, error) {
	u := &Updates{Manager: s.Manager(), Packages: []Package{}}
	if k, err := s.out(ctx, "uname", "-r"); err == nil {
		u.Kernel = strings.TrimSpace(k)
	}
	if b, err := s.read("/etc/os-release"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
				u.OS = strings.Trim(v, `"`)
			}
		}
	}
	u.RebootAt = s.scheduledReboot(ctx)
	switch u.Manager {
	case "apt":
		if refresh {
			if _, err := s.out(ctx, "apt-get", "update", "-q"); err != nil {
				u.CheckError = "apt-get update: " + firstLine(err.Error())
			}
		}
		out, err := s.out(ctx, "apt", "list", "--upgradable")
		if err != nil && out == "" {
			return nil, fmt.Errorf("apt list: %w", err)
		}
		for _, l := range lines(out) {
			m := aptListRe.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			u.Packages = append(u.Packages, Package{Name: m[1], Available: m[3], Current: m[5], Source: m[2], Security: strings.Contains(m[2], "-security")})
		}
		if b, err := s.read("/var/run/reboot-required"); err == nil {
			u.Reboot = true
			if p, err := s.read("/var/run/reboot-required.pkgs"); err == nil {
				u.RebootWhy = uniq(lines(string(p)))
			}
			_ = b
		}
		if out, err := s.out(ctx, "apt-mark", "showhold"); err == nil {
			u.Held = lines(out)
		}
		for _, p := range []string{"/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/lists/partial", "/var/cache/apt/pkgcache.bin"} {
			if st, err := s.stat(p); err == nil {
				u.Refreshed = st.ModTime().Unix()
				break
			}
		}
		u.AutoTool = "unattended-upgrades"
		on := false
		if s.look("unattended-upgrade") || s.exists("/usr/bin/unattended-upgrade") {
			if b, err := s.read("/etc/apt/apt.conf.d/20auto-upgrades"); err == nil {
				on = regexp.MustCompile(`(?m)^\s*APT::Periodic::Unattended-Upgrade\s+"1"`).Match(b)
			}
		}
		u.Auto = &on
	case "dnf", "yum":
		args := []string{"-q", "check-update"}
		if refresh {
			args = append(args, "--refresh")
		}
		out, code, err := s.code(ctx, u.Manager, args...)
		if err != nil || (code != 0 && code != 100) {
			return nil, fmt.Errorf("%s check-update failed (exit %d)", u.Manager, code)
		}
		for _, l := range lines(out) {
			if strings.HasPrefix(l, "Obsoleting") || strings.HasPrefix(l, "Security:") {
				break
			}
			if m := dnfCheckRe.FindStringSubmatch(l); m != nil {
				u.Packages = append(u.Packages, Package{Name: m[1], Available: m[3], Source: m[4]})
			}
		}
		if sec, _, err := s.code(ctx, u.Manager, "-q", "updateinfo", "list", "--security", "--available"); err == nil {
			names := map[string]bool{}
			for _, l := range lines(sec) {
				f := strings.Fields(l)
				if len(f) >= 3 {
					names[f[len(f)-1]] = true
				}
			}
			for i := range u.Packages {
				for nevra := range names {
					if strings.HasPrefix(nevra, u.Packages[i].Name+"-") {
						u.Packages[i].Security = true
					}
				}
			}
		}
		if s.look("needs-restarting") {
			if out, code, err := s.code(ctx, "needs-restarting", "-r"); err == nil && code == 1 {
				u.Reboot = true
				_ = out
			}
		}
		u.AutoTool = "dnf-automatic"
		if out, _, err := s.code(ctx, "systemctl", "is-enabled", "dnf-automatic-install.timer"); err == nil {
			on := strings.TrimSpace(out) == "enabled"
			u.Auto = &on
		}
	default:
		return u, nil
	}
	for _, p := range u.Packages {
		if p.Security {
			u.Security++
		}
	}
	sort.Slice(u.Packages, func(i, j int) bool {
		if u.Packages[i].Security != u.Packages[j].Security {
			return u.Packages[i].Security
		}
		return u.Packages[i].Name < u.Packages[j].Name
	})
	return u, nil
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range in {
		x = strings.TrimSpace(x)
		if x != "" && !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// ApplyUpdates installs updates: the named packages, the security ones, or
// all. The package manager's output streams to w.
func (s *System) ApplyUpdates(ctx context.Context, packages []string, securityOnly bool, w io.Writer) error {
	for _, p := range packages {
		if !pkgNameRe.MatchString(p) {
			return fmt.Errorf("%w: %q isn't a package name", ErrInvalid, p)
		}
	}
	mgr := s.Manager()
	var c Cmd
	switch mgr {
	case "apt":
		opts := []string{"-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}
		if securityOnly && len(packages) == 0 {
			u, err := s.CheckUpdates(ctx, false)
			if err != nil {
				return err
			}
			for _, p := range u.Packages {
				if p.Security {
					packages = append(packages, p.Name)
				}
			}
			if len(packages) == 0 {
				_, _ = io.WriteString(w, "No security updates pending.\n")
				return nil
			}
		}
		if len(packages) > 0 {
			c = Cmd{Name: "apt-get", Args: append(append(opts, "install", "--only-upgrade"), packages...)}
		} else {
			c = Cmd{Name: "apt-get", Args: append(opts, "upgrade", "--with-new-pkgs")}
		}
		c.Env = []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a", "APT_LISTCHANGES_FRONTEND=none"}
	case "dnf", "yum":
		args := []string{"-y", "upgrade"}
		if securityOnly && len(packages) == 0 {
			args = append(args, "--security")
		}
		c = Cmd{Name: mgr, Args: append(args, packages...)}
	default:
		return fmt.Errorf("%w: no apt, dnf or yum on this machine", ErrUnsupported)
	}
	c.Stdout = w
	r, err := s.run(ctx, c)
	if err != nil {
		return err
	}
	if r.Code != 0 {
		_, _ = io.WriteString(w, r.Stderr+"\n")
		return fmt.Errorf("%s exited with %d: %s", c.Name, r.Code, lastLine(r.Stderr))
	}
	if r.Stderr != "" {
		_, _ = io.WriteString(w, r.Stderr+"\n")
	}
	return nil
}

func lastLine(s string) string {
	l := lines(s)
	if len(l) == 0 {
		return ""
	}
	return strings.TrimSpace(l[len(l)-1])
}

// ScheduleReboot reboots the machine in minutes (at least 15 seconds from
// now, so this command's answer reaches the panel first).
func (s *System) ScheduleReboot(ctx context.Context, minutes int) (time.Time, error) {
	if minutes < 0 || minutes > 1440 {
		return time.Time{}, fmt.Errorf("%w: reboot in 0 to 1440 minutes", ErrInvalid)
	}
	secs := max(15, minutes*60)
	at := s.now().Add(time.Duration(secs) * time.Second)
	_ = s.CancelReboot(ctx)
	if s.look("systemd-run") {
		if _, err := s.out(ctx, "systemd-run", "--unit=fleet-reboot", "--on-active="+strconv.Itoa(secs), "--timer-property=AccuracySec=1s", "/bin/systemctl", "reboot"); err != nil {
			return time.Time{}, err
		}
		return at, nil
	}
	if _, err := s.out(ctx, "shutdown", "-r", "+"+strconv.Itoa(max(1, minutes)), "Reboot scheduled from Fleet Console"); err != nil {
		return time.Time{}, err
	}
	return at, nil
}

// CancelReboot cancels a reboot this agent scheduled.
func (s *System) CancelReboot(ctx context.Context) error {
	if s.look("systemd-run") {
		_, _, _ = s.code(ctx, "systemctl", "stop", "fleet-reboot.timer")
		_, _, _ = s.code(ctx, "systemctl", "reset-failed", "fleet-reboot.timer", "fleet-reboot.service")
	}
	_, _, _ = s.code(ctx, "shutdown", "-c")
	return nil
}

func (s *System) scheduledReboot(ctx context.Context) int64 {
	if !s.look("systemctl") {
		return 0
	}
	out, code, err := s.code(ctx, "systemctl", "show", "fleet-reboot.timer", "-p", "ActiveState", "-p", "NextElapseUSecMonotonic")
	if err != nil || code != 0 || !strings.Contains(out, "ActiveState=active") {
		return 0
	}
	up, err := s.read("/proc/uptime")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(up))
	if len(f) == 0 {
		return 0
	}
	upSecs, _ := strconv.ParseFloat(f[0], 64)
	for _, l := range lines(out) {
		if v, ok := strings.CutPrefix(l, "NextElapseUSecMonotonic="); ok {
			d, err := parseSystemdSpan(v)
			if err == nil && d.Seconds() > upSecs {
				return s.now().Add(d - time.Duration(upSecs*float64(time.Second))).Unix()
			}
		}
	}
	return 0
}

// parseSystemdSpan reads "1h 2min 3.5s" / "3min 12.003s" / "45s".
func parseSystemdSpan(v string) (time.Duration, error) {
	var total time.Duration
	units := map[string]time.Duration{"d": 24 * time.Hour, "day": 24 * time.Hour, "days": 24 * time.Hour, "h": time.Hour, "min": time.Minute, "s": time.Second, "ms": time.Millisecond, "us": time.Microsecond}
	re := regexp.MustCompile(`([\d.]+)\s*([a-z]+)`)
	found := false
	for _, m := range re.FindAllStringSubmatch(v, -1) {
		n, err := strconv.ParseFloat(m[1], 64)
		if err != nil {
			return 0, err
		}
		u, ok := units[m[2]]
		if !ok {
			return 0, fmt.Errorf("unit %q", m[2])
		}
		total += time.Duration(n * float64(u))
		found = true
	}
	if !found {
		return 0, fmt.Errorf("no span in %q", v)
	}
	return total, nil
}

// SetAutoUpdates turns unattended security updates on or off (installing
// unattended-upgrades or dnf-automatic first when it's missing).
func (s *System) SetAutoUpdates(ctx context.Context, on bool, w io.Writer) error {
	switch s.Manager() {
	case "apt":
		if on && !s.look("unattended-upgrade") && !s.exists("/usr/bin/unattended-upgrade") {
			if err := s.Install(ctx, "unattended-upgrades", w); err != nil {
				return err
			}
		}
		v := map[bool]string{true: "1", false: "0"}[on]
		content := "// Written by Fleet Console\nAPT::Periodic::Update-Package-Lists \"" + v + "\";\nAPT::Periodic::Unattended-Upgrade \"" + v + "\";\n"
		return s.write("/etc/apt/apt.conf.d/20auto-upgrades", []byte(content), 0o644, -1, -1)
	case "dnf":
		if on {
			if !s.exists("/usr/lib/systemd/system/dnf-automatic-install.timer") {
				if err := s.Install(ctx, "dnf-automatic", w); err != nil {
					return err
				}
			}
			_, err := s.out(ctx, "systemctl", "enable", "--now", "dnf-automatic-install.timer")
			return err
		}
		_, err := s.out(ctx, "systemctl", "disable", "--now", "dnf-automatic-install.timer")
		return err
	}
	return fmt.Errorf("%w: automatic updates are set up for apt and dnf systems only", ErrUnsupported)
}

// Installable is what the panel may install with Install.
var Installable = map[string]bool{"ufw": true, "fail2ban": true, "unattended-upgrades": true, "dnf-automatic": true,
	"smartmontools": true, "lm-sensors": true, "nut-client": true, "ipmitool": true,
	"clamav": true, "nfs-common": true, "cifs-utils": true}

// dnfNames are the RHEL-family names of packages that differ from Debian's.
var dnfNames = map[string]string{"lm-sensors": "lm_sensors", "clamav": "clamav clamav-update", "nfs-common": "nfs-utils"}

// epel lists packages that come from EPEL on RHEL-family systems.
var epel = map[string]bool{"fail2ban": true, "clamav": true}

// Install installs one of the Installable packages.
func (s *System) Install(ctx context.Context, name string, w io.Writer) error {
	if !Installable[name] {
		return fmt.Errorf("%w: %s can't be installed from here", ErrInvalid, name)
	}
	var c Cmd
	switch s.Manager() {
	case "apt":
		c = Cmd{Name: "apt-get", Args: []string{"-y", "-q", "install", name}, Env: []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a"}}
	case "dnf", "yum":
		if epel[name] && !s.exists("/etc/yum.repos.d/epel.repo") {
			_, _ = io.WriteString(w, name+" comes from EPEL; installing epel-release first.\n")
			if r, err := s.run(ctx, Cmd{Name: s.Manager(), Args: []string{"-y", "install", "epel-release"}, Stdout: w}); err != nil || r.Code != 0 {
				return fmt.Errorf("installing epel-release failed: %s", lastLine(r.Stderr))
			}
		}
		pkg := name
		if n, ok := dnfNames[name]; ok {
			pkg = n
		}
		c = Cmd{Name: s.Manager(), Args: append([]string{"-y", "install"}, strings.Fields(pkg)...)}
	default:
		return fmt.Errorf("%w: no apt, dnf or yum here", ErrUnsupported)
	}
	if w == nil {
		w = io.Discard
	}
	c.Stdout = w
	r, err := s.run(ctx, c)
	if err != nil {
		return err
	}
	if r.Code != 0 {
		return fmt.Errorf("installing %s failed: %s", name, lastLine(r.Stderr))
	}
	return nil
}
