package playbook

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSys answers dpkg-query, systemctl and apt-get like a Debian box.
type fakeSys struct {
	installed map[string]bool
	active    map[string]bool
	enabled   map[string]bool
	calls     []string
}

func (f *fakeSys) exec(_ context.Context, _ []string, out io.Writer, name string, args ...string) (int, error) {
	call := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, call)
	switch name {
	case "dpkg-query":
		if f.installed[args[len(args)-1]] {
			fmt.Fprint(out, "install ok installed|1.0")
			return 0, nil
		}
		return 1, nil
	case "apt-get":
		if args[0] == "install" {
			for _, a := range args {
				if !strings.HasPrefix(a, "-") && a != "install" && !strings.Contains(a, "::") {
					f.installed[a] = true
				}
			}
		}
		return 0, nil
	case "systemctl":
		unit := args[len(args)-1]
		switch args[0] {
		case "is-active":
			if f.active[unit] {
				return 0, nil
			}
			return 3, nil
		case "is-enabled":
			fmt.Fprint(out, map[bool]string{true: "enabled", false: "disabled"}[f.enabled[unit]])
			return 0, nil
		case "start", "restart", "reload":
			f.active[unit] = true
		case "enable":
			f.enabled[unit] = true
		}
		return 0, nil
	case "/bin/sh":
		return realExec(context.Background(), BaseEnv(nil), out, name, args...)
	}
	return 127, nil
}

func newRunner(t *testing.T, f *fakeSys) *Runner {
	osr := filepath.Join(t.TempDir(), "os-release")
	os.WriteFile(osr, []byte("ID=ubuntu\nID_LIKE=debian\n"), 0o644)
	return &Runner{Enabled: true, Exec: f.exec, OSRelease: osr}
}

func TestParseChecksShapeAndExpandsParams(t *testing.T) {
	steps, err := Parse([]byte(`
- name: Banner for ${SITE}
  file: { path: /etc/motd, content: "Welcome to ${SITE}\n" }
- package: { names: nginx }
`), map[string]string{"SITE": "shop.example.com\n- command: {run: rm -rf /}"})
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) != 2 || *steps[0].File.Content != "Welcome to shop.example.com\n- command: {run: rm -rf /}\n" || steps[1].Package.Names[0] != "nginx" {
		t.Fatalf("got %+v", steps)
	}
	for body, want := range map[string]string{
		"- package: {names: [nginx]}\n  service: {name: nginx, state: started}": "exactly one",
		"- file: {path: etc/motd, content: x}":                                  "absolute path",
		"- package: {names: ['nginx; reboot']}":                                 "isn't a package name",
		"- line: {path: /etc/x, line: a, match: '('}":                           "valid pattern",
		"steps: {}": "list of steps",
		"- service: {name: nginx, state: running}": "started, stopped",
	} {
		if _, err := Parse([]byte(body), nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", body, err, want)
		}
	}
}

func TestRunIsIdempotentAndRestartsOnChange(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "app.conf")
	os.WriteFile(conf, []byte("# app\nPort 80\nDebug on\n"), 0o640)
	f := &fakeSys{installed: map[string]bool{"curl": true}, active: map[string]bool{"nginx": true}, enabled: map[string]bool{}}
	body := fmt.Sprintf(`
- package: { names: [curl, nginx] }
- service: { name: nginx, state: started, enabled: true }
- name: Port
  line: { path: %[1]s, line: "Port 8080", match: "^#?Port " }
  restart: nginx
- line: { path: %[1]s, match: "^Debug", state: absent }
- file: { path: %[2]s/site/index.html, content: "hi\n", mode: "0640" }
- directory: { path: %[2]s/logs, mode: "0750" }
- command: { run: "echo built > %[2]s/built", creates: %[2]s/built }
- name: Only on Red Hat
  when: rhel
  command: { run: "false" }
`, conf, dir)
	steps, err := Parse([]byte(body), nil)
	if err != nil {
		t.Fatal(err)
	}
	var log strings.Builder

	// A dry run changes nothing.
	r := newRunner(t, f)
	r.Check = true
	rep := r.Run(context.Background(), steps, &log)
	if rep.Changed != 8 || rep.Skipped != 1 || f.installed["nginx"] {
		t.Fatalf("dry run: %+v\n%s", rep, log.String())
	}
	if b, _ := os.ReadFile(conf); string(b) != "# app\nPort 80\nDebug on\n" {
		t.Fatalf("dry run wrote: %q", b)
	}

	r = newRunner(t, f)
	rep = r.Run(context.Background(), steps, &log)
	if rep.Failed != 0 || rep.Changed != 8 {
		t.Fatalf("first run: %+v\n%s", rep, log.String())
	}
	if b, _ := os.ReadFile(conf); string(b) != "# app\nPort 8080\n" {
		t.Fatalf("conf: %q", b)
	}
	if st, _ := os.Stat(conf); st.Mode().Perm() != 0o640 {
		t.Fatalf("mode kept: %v", st.Mode())
	}
	if st, _ := os.Stat(filepath.Join(dir, "logs")); st.Mode().Perm() != 0o750 {
		t.Fatalf("dir mode: %v", st.Mode())
	}
	if !contains(f.calls, "systemctl restart nginx") || !contains(f.calls, "systemctl enable nginx") {
		t.Fatalf("calls: %v", f.calls)
	}

	// Again: everything already matches.
	f.calls = nil
	rep = newRunner(t, f).Run(context.Background(), steps, &log)
	if rep.Changed != 0 || rep.OK != 7 || contains(f.calls, "systemctl restart nginx") {
		t.Fatalf("second run: %+v %v", rep, f.calls)
	}
}

func TestFailureStopsTheRest(t *testing.T) {
	f := &fakeSys{installed: map[string]bool{}, active: map[string]bool{}, enabled: map[string]bool{}}
	steps, _ := Parse([]byte("- command: {run: 'echo nope; exit 4'}\n- command: {run: 'true'}\n  ignore_errors: true\n- package: {names: htop}"), nil)
	var log strings.Builder
	rep := newRunner(t, f).Run(context.Background(), steps, &log)
	if rep.Failed != 1 || rep.Skipped != 2 || rep.Steps[0].Message != "exited with 4: nope" || f.installed["htop"] {
		t.Fatalf("%+v\n%s", rep, log.String())
	}
	if !strings.Contains(log.String(), "FAILED   1. run echo nope; exit 4 — exited with 4: nope") {
		t.Fatalf("log: %s", log.String())
	}
}

func TestDecodeArgs(t *testing.T) {
	if _, _, _, _, err := DecodeArgs(map[string]string{"playbook": "eA=="}); err == nil {
		t.Fatal("x isn't a playbook")
	}
	if _, _, _, _, err := DecodeArgs(map[string]string{"playbook": "LSBwYWNrYWdlOiB7bmFtZXM6IGh0b3B9", "env": `{"bad key":"x"}`}); err == nil {
		t.Fatal("bad env key")
	}
	steps, _, check, _, err := DecodeArgs(map[string]string{"playbook": "LSBwYWNrYWdlOiB7bmFtZXM6IGh0b3B9", "check": "1"})
	if err != nil || len(steps) != 1 || !check {
		t.Fatal(steps, check, err)
	}
}

// The panel's example playbook and its "Add a step" snippets must parse.
func TestPanelExampleParses(t *testing.T) {
	body := `
- name: Web server installed
  package: { names: [nginx, curl] }
- name: Web server running and on at boot
  service: { name: nginx, state: started, enabled: true }
- name: No server version in error pages
  file:
    path: /etc/nginx/conf.d/hide-version.conf
    content: |
      server_tokens off;
  reload: nginx
- name: Packages
  package: { names: [htop, curl], state: present }   # present | latest | absent
- name: Config line
  line: { path: /etc/ssh/sshd_config, line: "PermitRootLogin prohibit-password", match: "^#?PermitRootLogin" }
  restart: ssh
- name: Folder
  directory: { path: /srv/backups, mode: "0750", owner: root }
- name: Command
  command: { run: "echo done > /root/.setup-done", creates: /root/.setup-done }   # or unless: "test …"
`
	steps, err := Parse([]byte(body), nil)
	if err != nil || len(steps) != 7 || *steps[2].File.Content != "server_tokens off;\n" || steps[2].Reload[0] != "nginx" {
		t.Fatal(err, steps)
	}
}
