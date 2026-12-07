// Package playbook runs a playbook the panel sends: an ordered list of
// steps that each describe a wanted state (a package installed, a service
// running, a file with this content, a line in a config file) instead of
// commands to type. A step that already matches does nothing, so a playbook
// can run again and again; that's what makes it safe to aim at a whole
// fleet. A dry run reports what each step would change and changes nothing.
//
// It's the panel's own small playbook format, run by the agent with no
// Ansible, Python or SSH. Same power as scripts, so it follows
// allow_scripts. Parameters arrive as a JSON object and replace ${NAME}
// inside text values after the YAML is parsed, so a value can't add steps.
package playbook

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

// MaxPlaybook is the largest playbook accepted, and MaxSteps the most steps.
const (
	MaxPlaybook = 256 << 10
	MaxSteps    = 200
)

var paramRe = regexp.MustCompile(`\$\{([A-Z_][A-Z0-9_]{0,63})\}`)

// List is a YAML value that may be one string or a list of strings.
type List []string

// UnmarshalYAML accepts "nginx" or [nginx, php-fpm].
func (l *List) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		if n.Value != "" {
			*l = List{n.Value}
		}
		return nil
	}
	var s []string
	if err := n.Decode(&s); err != nil {
		return err
	}
	*l = s
	return nil
}

// Step is one wanted state. Exactly one of the action fields is set.
type Step struct {
	Name         string `yaml:"name" json:"name"`
	When         string `yaml:"when" json:"when,omitempty"`
	IgnoreErrors bool   `yaml:"ignore_errors" json:"ignore_errors,omitempty"`
	Restart      List   `yaml:"restart" json:"restart,omitempty"`
	Reload       List   `yaml:"reload" json:"reload,omitempty"`

	Package   *Package   `yaml:"package" json:"package,omitempty"`
	Service   *Service   `yaml:"service" json:"service,omitempty"`
	File      *File      `yaml:"file" json:"file,omitempty"`
	Line      *Line      `yaml:"line" json:"line,omitempty"`
	Directory *Directory `yaml:"directory" json:"directory,omitempty"`
	Command   *Command   `yaml:"command" json:"command,omitempty"`
}

// Package: names installed (present), removed (absent) or kept up to date (latest).
type Package struct {
	Names List   `yaml:"names"`
	State string `yaml:"state"`
}

// Service: a systemd unit started, stopped, restarted or reloaded, and on or off at boot.
type Service struct {
	Name    string `yaml:"name"`
	State   string `yaml:"state"`
	Enabled *bool  `yaml:"enabled"`
}

// File: a file with exactly this content (and mode/owner), or no file (state: absent).
type File struct {
	Path    string  `yaml:"path"`
	Content *string `yaml:"content"`
	Mode    string  `yaml:"mode"`
	Owner   string  `yaml:"owner"`
	Group   string  `yaml:"group"`
	State   string  `yaml:"state"`
	Backup  bool    `yaml:"backup"`
}

// Line: one line in a file. With match, the first line matching it is replaced (or, absent, every match removed).
type Line struct {
	Path   string `yaml:"path"`
	Line   string `yaml:"line"`
	Match  string `yaml:"match"`
	State  string `yaml:"state"`
	Create bool   `yaml:"create"`
}

// Directory: a directory with this mode/owner.
type Directory struct {
	Path  string `yaml:"path"`
	Mode  string `yaml:"mode"`
	Owner string `yaml:"owner"`
	Group string `yaml:"group"`
}

// Command: a shell command, skipped when unless exits 0 or creates exists.
type Command struct {
	Run     string `yaml:"run"`
	Unless  string `yaml:"unless"`
	Creates string `yaml:"creates"`
}

// Kind names the step's action.
func (s Step) Kind() string {
	switch {
	case s.Package != nil:
		return "package"
	case s.Service != nil:
		return "service"
	case s.File != nil:
		return "file"
	case s.Line != nil:
		return "line"
	case s.Directory != nil:
		return "directory"
	case s.Command != nil:
		return "command"
	}
	return ""
}

func (s Step) actions() int {
	n := 0
	for _, set := range []bool{s.Package != nil, s.Service != nil, s.File != nil, s.Line != nil, s.Directory != nil, s.Command != nil} {
		if set {
			n++
		}
	}
	return n
}

// Title is the step's name, or a description made from what it does.
func (s Step) Title() string {
	if s.Name != "" {
		return s.Name
	}
	switch {
	case s.Package != nil:
		return fmt.Sprintf("package %s %s", strings.Join(s.Package.Names, " "), or(s.Package.State, "present"))
	case s.Service != nil:
		return fmt.Sprintf("service %s %s", s.Service.Name, s.Service.State)
	case s.File != nil:
		return "file " + s.File.Path
	case s.Line != nil:
		return "line in " + s.Line.Path
	case s.Directory != nil:
		return "directory " + s.Directory.Path
	case s.Command != nil:
		r := strings.SplitN(strings.TrimSpace(s.Command.Run), "\n", 2)[0]
		if len(r) > 60 {
			r = r[:60] + "…"
		}
		return "run " + r
	}
	return "step"
}

// Parse reads and checks a playbook, replacing ${NAME} with params in text values.
func Parse(body []byte, params map[string]string) ([]Step, error) {
	if len(body) > MaxPlaybook {
		return nil, fmt.Errorf("playbook over %d KB", MaxPlaybook>>10)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("not valid YAML: %v", err)
	}
	if len(doc.Content) == 0 {
		return nil, errors.New("the playbook has no steps")
	}
	root := doc.Content[0]
	if root.Kind == yaml.MappingNode { // a "steps:" key is fine too
		for i := 0; i+1 < len(root.Content); i += 2 {
			if root.Content[i].Value == "steps" {
				root = root.Content[i+1]
			}
		}
	}
	if root.Kind != yaml.SequenceNode {
		return nil, errors.New("a playbook is a list of steps")
	}
	expand(root, params)
	var steps []Step
	if err := root.Decode(&steps); err != nil {
		return nil, fmt.Errorf("a step has the wrong shape: %v", err)
	}
	if len(steps) == 0 {
		return nil, errors.New("the playbook has no steps")
	}
	if len(steps) > MaxSteps {
		return nil, fmt.Errorf("more than %d steps", MaxSteps)
	}
	for i, s := range steps {
		if err := check(s); err != nil {
			return nil, fmt.Errorf("step %d (%s): %v", i+1, s.Title(), err)
		}
	}
	return steps, nil
}

func expand(n *yaml.Node, params map[string]string) {
	if n.Kind == yaml.ScalarNode {
		n.Value = paramRe.ReplaceAllStringFunc(n.Value, func(m string) string {
			if v, ok := params[m[2:len(m)-1]]; ok {
				return v
			}
			return m
		})
		return
	}
	for _, c := range n.Content {
		expand(c, params)
	}
}

var (
	pkgRe  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_:-]{0,127}$`)
	unitRe = regexp.MustCompile(`^[a-zA-Z0-9@._:-]{1,128}$`)
	modeRe = regexp.MustCompile(`^0?[0-7]{3,4}$`)
)

func check(s Step) error {
	if n := s.actions(); n != 1 {
		return errors.New("each step has exactly one of package, service, file, line, directory or command")
	}
	if !in(s.When, "", "debian", "rhel") {
		return errors.New("when is debian or rhel")
	}
	for _, u := range append(append(List{}, s.Restart...), s.Reload...) {
		if !unitRe.MatchString(u) {
			return fmt.Errorf("%q isn't a service name", u)
		}
	}
	switch {
	case s.Package != nil:
		p := s.Package
		if len(p.Names) == 0 {
			return errors.New("package needs names")
		}
		for _, n := range p.Names {
			if !pkgRe.MatchString(n) {
				return fmt.Errorf("%q isn't a package name", n)
			}
		}
		if !in(p.State, "", "present", "absent", "latest") {
			return errors.New("package state is present, absent or latest")
		}
	case s.Service != nil:
		v := s.Service
		if !unitRe.MatchString(v.Name) {
			return errors.New("service needs a name")
		}
		if !in(v.State, "", "started", "stopped", "restarted", "reloaded") {
			return errors.New("service state is started, stopped, restarted or reloaded")
		}
		if v.State == "" && v.Enabled == nil {
			return errors.New("service needs a state or enabled")
		}
	case s.File != nil:
		f := s.File
		if err := absPath(f.Path); err != nil {
			return err
		}
		if !in(f.State, "", "present", "absent") {
			return errors.New("file state is present or absent")
		}
		if f.State != "absent" && f.Content == nil && f.Mode == "" && f.Owner == "" && f.Group == "" {
			return errors.New("file needs content, mode, owner or group")
		}
		if f.Mode != "" && !modeRe.MatchString(f.Mode) {
			return errors.New(`mode is octal, like "0644"`)
		}
	case s.Line != nil:
		l := s.Line
		if err := absPath(l.Path); err != nil {
			return err
		}
		if !in(l.State, "", "present", "absent") {
			return errors.New("line state is present or absent")
		}
		if strings.ContainsAny(l.Line, "\n\r") {
			return errors.New("line is one line")
		}
		if l.State != "absent" && l.Line == "" {
			return errors.New("line needs line")
		}
		if l.State == "absent" && l.Line == "" && l.Match == "" {
			return errors.New("line needs line or match")
		}
		if l.Match != "" {
			if _, err := regexp.Compile(l.Match); err != nil {
				return fmt.Errorf("match isn't a valid pattern: %v", err)
			}
		}
	case s.Directory != nil:
		d := s.Directory
		if err := absPath(d.Path); err != nil {
			return err
		}
		if d.Mode != "" && !modeRe.MatchString(d.Mode) {
			return errors.New(`mode is octal, like "0755"`)
		}
	case s.Command != nil:
		if strings.TrimSpace(s.Command.Run) == "" {
			return errors.New("command needs run")
		}
		if s.Command.Creates != "" {
			if err := absPath(s.Command.Creates); err != nil {
				return err
			}
		}
	}
	return nil
}

func absPath(p string) error {
	if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) == "/" || strings.ContainsRune(p, 0) {
		return errors.New("path is an absolute path to a file")
	}
	return nil
}

// Result of one step.
type Result struct {
	N       int    `json:"n"`
	Title   string `json:"title"`
	Kind    string `json:"kind"`
	Status  string `json:"status"` // ok | changed | failed | skipped
	Message string `json:"message,omitempty"`
}

// Exec runs a program and returns its combined output and exit code.
type Exec func(ctx context.Context, env []string, out io.Writer, name string, args ...string) (int, error)

// Runner runs playbooks.
type Runner struct {
	Enabled   bool
	Exec      Exec   // nil = real programs
	OSRelease string // "" = /etc/os-release
	Check     bool   // dry run
	Env       []string

	family   string
	aptFresh bool
}

func realExec(ctx context.Context, env []string, out io.Writer, name string, args ...string) (int, error) {
	c := exec.Command(name, args...)
	c.Env = env
	c.Dir = "/"
	c.Stdout, c.Stderr = out, out
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := c.Start(); err != nil {
		return -1, err
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case err := <-done:
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), nil
		}
		if err != nil {
			return -1, err
		}
		return 0, nil
	case <-ctx.Done():
		_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
		<-done
		return -1, ctx.Err()
	}
}

func (r *Runner) run(ctx context.Context, out io.Writer, name string, args ...string) (int, string, error) {
	var buf bytes.Buffer
	w := io.Writer(&buf)
	if out != nil {
		w = io.MultiWriter(&buf, out)
	}
	ex := r.Exec
	if ex == nil {
		ex = realExec
	}
	env := r.Env
	if env == nil {
		env = BaseEnv(nil)
	}
	code, err := ex(ctx, env, w, name, args...)
	return code, strings.TrimSpace(buf.String()), err
}

// BaseEnv is the environment steps run with, plus the playbook's parameters.
func BaseEnv(params map[string]string) []string {
	env := []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "USER=root", "LOGNAME=root", "SHELL=/bin/bash",
		"LANG=C.UTF-8", "DEBIAN_FRONTEND=noninteractive", "FLEET_CONSOLE=1"}
	for k, v := range params {
		env = append(env, k+"="+v)
	}
	return env
}

// Family is debian, rhel or "" (other).
func (r *Runner) Family() string {
	if r.family != "" {
		return r.family
	}
	p := r.OSRelease
	if p == "" {
		p = "/etc/os-release"
	}
	b, _ := os.ReadFile(p)
	ids := ""
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok && (k == "ID" || k == "ID_LIKE") {
			ids += " " + strings.ToLower(strings.Trim(v, `"'`))
		}
	}
	switch {
	case containsWord(ids, "debian", "ubuntu"):
		r.family = "debian"
	case containsWord(ids, "rhel", "fedora", "centos", "rocky", "almalinux"):
		r.family = "rhel"
	default:
		r.family = "other"
	}
	return r.family
}

// Report is what a run returns.
type Report struct {
	Steps   []Result `json:"steps"`
	OK      int      `json:"ok"`
	Changed int      `json:"changed"`
	Failed  int      `json:"failed"`
	Skipped int      `json:"skipped"`
}

// Run applies the steps in order, stopping at the first failure (unless the
// step ignores errors), then restarts or reloads services whose steps changed.
// log gets one line per step; command output goes to it as well.
func (r *Runner) Run(ctx context.Context, steps []Step, log io.Writer) Report {
	var rep Report
	restart, reload := []string{}, []string{}
	stopped := false
	for i, s := range steps {
		res := Result{N: i + 1, Title: s.Title(), Kind: s.Kind()}
		switch {
		case stopped:
			res.Status, res.Message = "skipped", "an earlier step failed"
		case ctx.Err() != nil:
			res.Status, res.Message = "skipped", "stopped"
		case s.When != "" && s.When != r.Family():
			res.Status, res.Message = "skipped", "only on "+s.When
		default:
			changed, msg, err := r.apply(ctx, s, log)
			res.Message = msg
			switch {
			case err != nil:
				res.Status, res.Message = "failed", err.Error()
				if !s.IgnoreErrors {
					stopped = true
				}
			case changed:
				res.Status = "changed"
				restart = appendNew(restart, s.Restart...)
				reload = appendNew(reload, s.Reload...)
			default:
				res.Status = "ok"
			}
		}
		rep.add(res)
		fmt.Fprintln(log, line(res, r.Check))
	}
	for _, u := range restart {
		rep.add(r.handler(ctx, len(rep.Steps)+1, u, "restart", stopped, log))
	}
	for _, u := range reload {
		if !contains(restart, u) {
			rep.add(r.handler(ctx, len(rep.Steps)+1, u, "reload", stopped, log))
		}
	}
	fmt.Fprintf(log, "\n%d ok, %d %s, %d failed, %d skipped\n", rep.OK, rep.Changed, map[bool]string{true: "would change", false: "changed"}[r.Check], rep.Failed, rep.Skipped)
	return rep
}

func (rep *Report) add(res Result) {
	rep.Steps = append(rep.Steps, res)
	switch res.Status {
	case "ok":
		rep.OK++
	case "changed":
		rep.Changed++
	case "failed":
		rep.Failed++
	default:
		rep.Skipped++
	}
}

func (r *Runner) handler(ctx context.Context, n int, unit, verb string, stopped bool, log io.Writer) Result {
	res := Result{N: n, Title: verb + " " + unit + " (a step changed it)", Kind: "service"}
	switch {
	case stopped:
		res.Status, res.Message = "skipped", "an earlier step failed"
	case r.Check:
		res.Status = "changed"
	default:
		if code, out, err := r.run(ctx, nil, "systemctl", verb, unit); err != nil || code != 0 {
			res.Status, res.Message = "failed", fail(out, err)
		} else {
			res.Status = "changed"
		}
	}
	fmt.Fprintln(log, line(res, r.Check))
	return res
}

func line(r Result, check bool) string {
	label := map[string]string{"ok": "ok     ", "changed": "changed", "failed": "FAILED ", "skipped": "skipped"}[r.Status]
	if check && r.Status == "changed" {
		label = "would  "
	}
	s := fmt.Sprintf("%s  %d. %s", label, r.N, r.Title)
	if r.Message != "" {
		s += " — " + r.Message
	}
	return s
}

func (r *Runner) apply(ctx context.Context, s Step, log io.Writer) (bool, string, error) {
	switch {
	case s.Package != nil:
		return r.pkg(ctx, s.Package)
	case s.Service != nil:
		return r.service(ctx, s.Service)
	case s.File != nil:
		return r.file(s.File)
	case s.Line != nil:
		return r.line(s.Line)
	case s.Directory != nil:
		return r.dir(s.Directory)
	case s.Command != nil:
		return r.command(ctx, s.Command, log)
	}
	return false, "", errors.New("unknown step")
}

// --- packages ---

func (r *Runner) installed(ctx context.Context, name string) (string, bool) {
	if r.Family() == "debian" {
		code, out, _ := r.run(ctx, nil, "dpkg-query", "-W", "-f=${Status}|${Version}", name)
		st, ver, _ := strings.Cut(out, "|")
		return ver, code == 0 && strings.HasSuffix(st, " installed")
	}
	code, out, _ := r.run(ctx, nil, "rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", name)
	return out, code == 0
}

func (r *Runner) upgradable(ctx context.Context, name string) bool {
	if r.Family() == "debian" {
		_, out, _ := r.run(ctx, nil, "apt-cache", "policy", name)
		inst, cand := "", ""
		for _, l := range strings.Split(out, "\n") {
			l = strings.TrimSpace(l)
			if v, ok := strings.CutPrefix(l, "Installed:"); ok {
				inst = strings.TrimSpace(v)
			} else if v, ok := strings.CutPrefix(l, "Candidate:"); ok {
				cand = strings.TrimSpace(v)
			}
		}
		return cand != "" && cand != "(none)" && cand != inst
	}
	code, _, _ := r.run(ctx, nil, "dnf", "-q", "check-update", name)
	return code == 100
}

func (r *Runner) pkg(ctx context.Context, p *Package) (bool, string, error) {
	fam := r.Family()
	if fam != "debian" && fam != "rhel" {
		return false, "", errors.New("packages need apt (Debian, Ubuntu) or dnf (RHEL, Alma, Rocky)")
	}
	state := or(p.State, "present")
	var todo []string
	for _, n := range p.Names {
		_, ok := r.installed(ctx, n)
		switch {
		case state == "absent" && ok, state != "absent" && !ok, state == "latest" && ok && r.upgradable(ctx, n):
			todo = append(todo, n)
		}
	}
	if len(todo) == 0 {
		return false, "", nil
	}
	msg := map[string]string{"present": "install ", "latest": "install or upgrade ", "absent": "remove "}[state] + strings.Join(todo, " ")
	if r.Check {
		return true, msg, nil
	}
	var args []string
	bin := "apt-get"
	if fam == "debian" {
		if state != "absent" && !r.aptFresh {
			if code, out, err := r.run(ctx, nil, "apt-get", "update", "-q"); err != nil || code != 0 {
				return false, "", fmt.Errorf("apt-get update: %s", fail(out, err))
			}
			r.aptFresh = true
		}
		args = map[string][]string{"absent": {"remove", "-y", "-q"}}[state]
		if args == nil {
			args = []string{"install", "-y", "-q", "-o", "Dpkg::Options::=--force-confold"}
			if state == "latest" {
				args = append(args, "--only-upgrade")
			}
		}
	} else {
		bin = "dnf"
		args = map[string][]string{"present": {"install", "-y"}, "latest": {"upgrade", "-y"}, "absent": {"remove", "-y"}}[state]
	}
	if state == "latest" && fam == "debian" { // --only-upgrade skips missing ones; install those first
		var missing []string
		for _, n := range todo {
			if _, ok := r.installed(ctx, n); !ok {
				missing = append(missing, n)
			}
		}
		if len(missing) > 0 {
			if code, out, err := r.run(ctx, nil, "apt-get", append([]string{"install", "-y", "-q"}, missing...)...); err != nil || code != 0 {
				return false, "", fmt.Errorf("%s", fail(out, err))
			}
		}
	}
	if code, out, err := r.run(ctx, nil, bin, append(args, todo...)...); err != nil || code != 0 {
		return false, "", fmt.Errorf("%s", fail(out, err))
	}
	return true, msg, nil
}

// --- services ---

func (r *Runner) service(ctx context.Context, v *Service) (bool, string, error) {
	var did []string
	if v.State != "" {
		code, _, _ := r.run(ctx, nil, "systemctl", "is-active", "--quiet", v.Name)
		active := code == 0
		verb := ""
		switch {
		case v.State == "started" && !active:
			verb = "start"
		case v.State == "stopped" && active:
			verb = "stop"
		case v.State == "restarted":
			verb = "restart"
		case v.State == "reloaded":
			verb = "reload"
			if !active {
				verb = "start"
			}
		}
		if verb != "" {
			did = append(did, verb)
			if !r.Check {
				if code, out, err := r.run(ctx, nil, "systemctl", verb, v.Name); err != nil || code != 0 {
					return false, "", fmt.Errorf("systemctl %s %s: %s", verb, v.Name, fail(out, err))
				}
			}
		}
	}
	if v.Enabled != nil {
		_, out, _ := r.run(ctx, nil, "systemctl", "is-enabled", v.Name)
		on := out == "enabled" || out == "enabled-runtime" || out == "alias" || out == "static" || out == "indirect"
		if on != *v.Enabled {
			verb := map[bool]string{true: "enable", false: "disable"}[*v.Enabled]
			did = append(did, verb)
			if !r.Check {
				if code, out, err := r.run(ctx, nil, "systemctl", verb, v.Name); err != nil || code != 0 {
					return false, "", fmt.Errorf("systemctl %s %s: %s", verb, v.Name, fail(out, err))
				}
			}
		}
	}
	if len(did) == 0 {
		return false, "", nil
	}
	return true, strings.Join(did, ", "), nil
}

// --- files ---

func (r *Runner) file(f *File) (bool, string, error) {
	st, err := os.Lstat(f.Path)
	exists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return false, "", err
	}
	if exists && st.IsDir() {
		return false, "", errors.New("that path is a directory")
	}
	if f.State == "absent" {
		if !exists {
			return false, "", nil
		}
		if !r.Check {
			if f.Backup {
				if err := copyFile(f.Path, backupName(f.Path)); err != nil {
					return false, "", err
				}
			}
			if err := os.Remove(f.Path); err != nil {
				return false, "", err
			}
		}
		return true, "remove", nil
	}
	var did []string
	if f.Content != nil {
		old, _ := os.ReadFile(f.Path)
		if !exists || sha256.Sum256(old) != sha256.Sum256([]byte(*f.Content)) {
			did = append(did, map[bool]string{true: "write", false: "create"}[exists])
			if !r.Check {
				mode := os.FileMode(0o644)
				if exists {
					mode = st.Mode().Perm()
				}
				if f.Backup && exists {
					if err := copyFile(f.Path, backupName(f.Path)); err != nil {
						return false, "", err
					}
				}
				if err := writeAtomic(f.Path, []byte(*f.Content), mode, exists, st); err != nil {
					return false, "", err
				}
			}
			exists = true
		}
	} else if !exists {
		return false, "", errors.New("the file doesn't exist and the step has no content")
	}
	more, err := r.attrs(f.Path, f.Mode, f.Owner, f.Group)
	if err != nil {
		return false, "", err
	}
	did = append(did, more...)
	if len(did) == 0 {
		return false, "", nil
	}
	return true, strings.Join(did, ", "), nil
}

func backupName(p string) string {
	return p + ".fleet-" + time.Now().Format("20060102-150405") + ".bak"
}

func writeAtomic(path string, b []byte, mode os.FileMode, existed bool, old os.FileInfo) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".fleet-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if existed {
		if s, ok := old.Sys().(*syscall.Stat_t); ok {
			_ = tmp.Chown(int(s.Uid), int(s.Gid))
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o600)
}

// attrs brings mode and owner in line (a dry run only reports).
func (r *Runner) attrs(path, mode, owner, group string) ([]string, error) {
	var did []string
	st, err := os.Stat(path)
	if err != nil {
		if r.Check && os.IsNotExist(err) { // it would be created; whatever it asks for is a change
			if mode != "" {
				did = append(did, "mode "+mode)
			}
			if owner != "" || group != "" {
				did = append(did, "owner "+strings.Trim(owner+":"+group, ":"))
			}
			return did, nil
		}
		return nil, err
	}
	if mode != "" {
		m, _ := strconv.ParseUint(mode, 8, 32)
		if st.Mode().Perm()|st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != fileMode(uint32(m)) {
			did = append(did, "mode "+mode)
			if !r.Check {
				if err := os.Chmod(path, fileMode(uint32(m))); err != nil {
					return nil, err
				}
			}
		}
	}
	if owner != "" || group != "" {
		uid, gid := -1, -1
		if owner != "" {
			u, err := user.Lookup(owner)
			if err != nil {
				return nil, fmt.Errorf("no user %s", owner)
			}
			uid, _ = strconv.Atoi(u.Uid)
		}
		if group != "" {
			g, err := user.LookupGroup(group)
			if err != nil {
				return nil, fmt.Errorf("no group %s", group)
			}
			gid, _ = strconv.Atoi(g.Gid)
		}
		if s, ok := st.Sys().(*syscall.Stat_t); ok && (uid >= 0 && int(s.Uid) != uid || gid >= 0 && int(s.Gid) != gid) {
			did = append(did, "owner "+strings.Trim(owner+":"+group, ":"))
			if !r.Check {
				if err := os.Chown(path, uid, gid); err != nil {
					return nil, err
				}
			}
		}
	}
	return did, nil
}

func fileMode(m uint32) os.FileMode {
	fm := os.FileMode(m & 0o777)
	if m&0o4000 != 0 {
		fm |= os.ModeSetuid
	}
	if m&0o2000 != 0 {
		fm |= os.ModeSetgid
	}
	if m&0o1000 != 0 {
		fm |= os.ModeSticky
	}
	return fm
}

func (r *Runner) line(l *Line) (bool, string, error) {
	b, err := os.ReadFile(l.Path)
	exists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return false, "", err
	}
	if !exists {
		if l.State == "absent" {
			return false, "", nil
		}
		if !l.Create {
			return false, "", errors.New("the file doesn't exist (create: true makes it)")
		}
	}
	text := string(b)
	trail := strings.HasSuffix(text, "\n") || text == ""
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if text == "" {
		lines = nil
	}
	var re *regexp.Regexp
	if l.Match != "" {
		re = regexp.MustCompile(l.Match)
	}
	hit := func(s string) bool {
		if re != nil {
			return re.MatchString(s)
		}
		return s == l.Line
	}
	var next []string
	msg := ""
	if l.State == "absent" {
		for _, s := range lines {
			if !hit(s) {
				next = append(next, s)
			}
		}
		if len(next) == len(lines) {
			return false, "", nil
		}
		msg = fmt.Sprintf("remove %d line(s)", len(lines)-len(next))
	} else {
		for _, s := range lines {
			if s == l.Line {
				return false, "", nil
			}
		}
		next = append([]string{}, lines...)
		at := -1
		for i, s := range lines {
			if re != nil && re.MatchString(s) {
				at = i
				break
			}
		}
		if at >= 0 {
			next[at] = l.Line
			msg = "replace line " + strconv.Itoa(at+1)
		} else {
			next = append(next, l.Line)
			msg = "add line"
		}
	}
	if r.Check {
		return true, msg, nil
	}
	out := strings.Join(next, "\n")
	if len(next) > 0 && (trail || l.State != "absent") {
		out += "\n"
	}
	var st os.FileInfo
	mode := os.FileMode(0o644)
	if exists {
		st, _ = os.Stat(l.Path)
		mode = st.Mode().Perm()
	}
	if err := writeAtomic(l.Path, []byte(out), mode, exists, st); err != nil {
		return false, "", err
	}
	return true, msg, nil
}

func (r *Runner) dir(d *Directory) (bool, string, error) {
	st, err := os.Stat(d.Path)
	var did []string
	switch {
	case err == nil && !st.IsDir():
		return false, "", errors.New("that path is a file")
	case os.IsNotExist(err):
		did = append(did, "create")
		if !r.Check {
			if err := os.MkdirAll(d.Path, 0o755); err != nil {
				return false, "", err
			}
		}
	case err != nil:
		return false, "", err
	}
	more, err := r.attrs(d.Path, d.Mode, d.Owner, d.Group)
	if err != nil {
		return false, "", err
	}
	did = append(did, more...)
	if len(did) == 0 {
		return false, "", nil
	}
	return true, strings.Join(did, ", "), nil
}

func (r *Runner) command(ctx context.Context, c *Command, log io.Writer) (bool, string, error) {
	if c.Creates != "" {
		if _, err := os.Stat(c.Creates); err == nil {
			return false, c.Creates + " exists", nil
		}
	}
	if c.Unless != "" {
		if code, _, err := r.run(ctx, nil, "/bin/sh", "-c", c.Unless); err == nil && code == 0 {
			return false, "unless passed", nil
		}
	}
	if r.Check {
		return true, "would run", nil
	}
	code, out, err := r.run(ctx, log, "/bin/sh", "-c", c.Run)
	if err != nil {
		return false, "", err
	}
	if code != 0 {
		last := out
		if i := strings.LastIndex(out, "\n"); i >= 0 {
			last = out[i+1:]
		}
		return false, "", fmt.Errorf("exited with %d%s", code, map[bool]string{true: ": " + trim(last, 200), false: ""}[last != ""])
	}
	return true, "", nil
}

// --- helpers ---

func fail(out string, err error) string {
	if err != nil {
		return err.Error()
	}
	if i := strings.LastIndex(out, "\n"); i >= 0 {
		out = out[i+1:]
	}
	return trim(or(out, "failed"), 300)
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func or(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func in(s string, list ...string) bool {
	for _, x := range list {
		if s == x {
			return true
		}
	}
	return false
}

func contains(l []string, s string) bool { return in(s, l...) }

func appendNew(l []string, add ...string) []string {
	for _, a := range add {
		if !contains(l, a) {
			l = append(l, a)
		}
	}
	return l
}

func containsWord(s string, words ...string) bool {
	for _, f := range strings.Fields(s) {
		if in(f, words...) {
			return true
		}
	}
	return false
}

// DecodeArgs reads command args: playbook (base64), env (JSON), check, timeout.
func DecodeArgs(a map[string]string) ([]Step, map[string]string, bool, time.Duration, error) {
	b, err := base64.StdEncoding.DecodeString(a["playbook"])
	if err != nil || len(b) == 0 {
		return nil, nil, false, 0, errors.New("playbook is base64 and not empty")
	}
	params := map[string]string{}
	if a["env"] != "" {
		if err := json.Unmarshal([]byte(a["env"]), &params); err != nil {
			return nil, nil, false, 0, errors.New("env is a JSON object")
		}
	}
	envRe := regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	for k, v := range params {
		if !envRe.MatchString(k) || len(v) > 8192 || strings.ContainsRune(v, 0) {
			return nil, nil, false, 0, fmt.Errorf("bad parameter %q", k)
		}
	}
	steps, err := Parse(b, params)
	if err != nil {
		return nil, nil, false, 0, err
	}
	secs, _ := strconv.Atoi(a["timeout"])
	if secs <= 0 || secs > 6*3600 {
		secs = 1800
	}
	return steps, params, a["check"] == "1", time.Duration(secs) * time.Second, nil
}
