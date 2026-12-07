// Package ide runs a browser editor (code-server, MIT) for one project on a
// server: a folder on the server, or a working copy of an app's Git
// repository. The editor listens on a 127.0.0.1 port; the host's Caddy serves
// it on its own domain behind a long random token that the console hands to
// the people allowed in (a cookie after the first visit), so nobody else can
// even reach the editor.
//
//	ide.start {name, domain, token, folder | repo, branch, auth}   start or restart it
//	ide.stop  {name, purge}                                        stop it (purge: delete its data and working copy)
//	ide.list  {}                                                   what runs
package ide

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/caddy"
)

const (
	Image   = "codercom/code-server:4.112.0"
	PortMin = 30000
	PortMax = 30999
)

var (
	nameRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)
	domainRe = regexp.MustCompile(`^(?i)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	tokenRe  = regexp.MustCompile(`^[A-Za-z0-9]{32,64}$`)
	branchRe = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,200}$`)

	// Folders an editor never opens: the system, and the agent's own state.
	denied = []string{"/", "/etc", "/proc", "/sys", "/dev", "/boot", "/bin", "/sbin", "/lib", "/lib64", "/usr", "/run", "/var/lib/fleet-agent", "/var/lib/docker"}
)

// Runner runs a program and returns its combined output. Tests replace it.
type Runner interface {
	Run(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, name, args...)
	c.Dir = dir
	c.Env = append(os.Environ(), env...)
	c.WaitDelay = 10 * time.Second
	return c.CombinedOutput()
}

// Manager runs the editors.
type Manager struct {
	Dir    string         // /var/lib/fleet-ide
	Caddy  *caddy.Monitor // the host Caddy serves the domain
	Run    Runner
	Docker string
	Image  string
	Wait   time.Duration // how long to wait for the editor to answer; 0 = 3 minutes
	// Put and Remove write the Caddy fragment; tests replace them.
	Put    func(ctx context.Context, name string, content []byte) error
	Remove func(ctx context.Context, name string) error
	Free   func() (int, error)
	Owner  func(path string) (uid, gid int, err error)
	Chown  func(path string, uid, gid int) error
}

// Start args.
type Start struct {
	Name   string `json:"name"`
	Domain string `json:"domain"`
	Token  string `json:"token"`
	Folder string `json:"folder,omitempty"`
	Repo   string `json:"repo,omitempty"`
	Branch string `json:"branch,omitempty"`
	Auth   string `json:"auth,omitempty"` // an HTTP Authorization header for the first clone; never stored
}

// State is what runs, kept in <dir>/<name>/state.json.
type State struct {
	Name      string `json:"name"`
	Domain    string `json:"domain"`
	Folder    string `json:"folder"`
	Repo      string `json:"repo,omitempty"`
	Port      int    `json:"port"`
	UID       int    `json:"uid"`
	StartedAt string `json:"startedAt"`
	Running   bool   `json:"running"`
}

func (m *Manager) run() Runner {
	if m.Run != nil {
		return m.Run
	}
	return execRunner{}
}

func (m *Manager) docker() string {
	if m.Docker != "" {
		return m.Docker
	}
	return "docker"
}

func (m *Manager) image() string {
	if m.Image != "" {
		return m.Image
	}
	return Image
}

func container(name string) string { return "fleet-ide-" + name }

// CheckFolder refuses system folders, relative paths and anything that isn't a directory.
func CheckFolder(p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", errors.New("the folder must be an absolute path")
	}
	real, err := filepath.EvalSymlinks(filepath.Clean(p))
	if err != nil {
		return "", fmt.Errorf("%s: %w", p, err)
	}
	st, err := os.Stat(real)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return "", fmt.Errorf("%s isn't a folder", p)
	}
	for _, d := range denied {
		if real == d || (d != "/" && strings.HasPrefix(real, d+"/")) {
			return "", fmt.Errorf("%s is a system folder; an editor can't open it", real)
		}
	}
	return real, nil
}

func owner(path string) (int, int, error) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, 0, err
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("can't read the folder's owner")
	}
	return int(s.Uid), int(s.Gid), nil
}

func chownAll(path string, uid, gid int) error {
	return filepath.Walk(path, func(p string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, uid, gid)
	})
}

func freePort() (int, error) {
	for p := PortMin; p <= PortMax; p++ {
		l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(p))
		if err == nil {
			l.Close()
			return p, nil
		}
	}
	return 0, errors.New("no free port between 30000 and 30999")
}

// Fragment is the Caddy site: the token in the address sets a cookie; only the cookie gets through.
func Fragment(name, domain, token string, port int) []byte {
	cookie := "sk_ide_" + strings.ReplaceAll(name, "-", "_")
	return []byte(fmt.Sprintf(`# ServerKeel editor %[1]s. Changes here are replaced when it restarts.
%[2]s {
	@open query sk_ide=%[3]s
	handle @open {
		header Set-Cookie "%[5]s=%[3]s; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000"
		redir / 302
	}
	@in header_regexp Cookie "(^|; )%[5]s=%[3]s(;|$)"
	handle @in {
		reverse_proxy 127.0.0.1:%[4]d
	}
	handle {
		respond "Open this editor from the ServerKeel console." 403
	}
}
`, name, domain, token, port, cookie))
}

func (m *Manager) put(ctx context.Context, name string, b []byte) error {
	if m.Put != nil {
		return m.Put(ctx, name, b)
	}
	if m.Caddy == nil || m.Caddy.HostCaddy() == nil {
		return errors.New("an editor needs Caddy running on this server itself (install the web stack first)")
	}
	if msg, err := m.Caddy.HostCaddy().PutFragment(ctx, name, b); err != nil {
		return fmt.Errorf("caddy: %v %s", err, msg)
	}
	go m.Caddy.Rescan(context.WithoutCancel(ctx))
	return nil
}

func (m *Manager) remove(ctx context.Context, name string) error {
	if m.Remove != nil {
		return m.Remove(ctx, name)
	}
	if m.Caddy == nil || m.Caddy.HostCaddy() == nil {
		return nil
	}
	if msg, err := m.Caddy.HostCaddy().RemoveFragment(ctx, name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("caddy: %v %s", err, msg)
	}
	go m.Caddy.Rescan(context.WithoutCancel(ctx))
	return nil
}

// Start starts the editor, or restarts it with new settings (a new token closes old links).
func (m *Manager) Start(ctx context.Context, a Start, out io.Writer) (*State, error) {
	switch {
	case !nameRe.MatchString(a.Name):
		return nil, errors.New("bad editor name")
	case !domainRe.MatchString(a.Domain):
		return nil, errors.New("bad domain")
	case !tokenRe.MatchString(a.Token):
		return nil, errors.New("bad token")
	case (a.Folder == "") == (a.Repo == ""):
		return nil, errors.New("give a folder or a repository")
	case a.Branch != "" && (!branchRe.MatchString(a.Branch) || strings.HasPrefix(a.Branch, "-")):
		return nil, errors.New("bad branch")
	}
	if m.Caddy != nil && m.Put == nil && m.Caddy.HostCaddy() == nil {
		return nil, errors.New("an editor needs Caddy running on this server itself (install the web stack first)")
	}
	dir := filepath.Join(m.Dir, a.Name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	ownerOf, chown, free := m.Owner, m.Chown, m.Free
	if ownerOf == nil {
		ownerOf = owner
	}
	if chown == nil {
		chown = chownAll
	}
	if free == nil {
		free = freePort
	}

	var ws string
	uid, gid := 1000, 1000
	if a.Folder != "" {
		var err error
		if ws, err = CheckFolder(a.Folder); err != nil {
			return nil, err
		}
		if uid, gid, err = ownerOf(ws); err != nil {
			return nil, err
		}
	} else {
		u := a.Repo
		if !strings.HasPrefix(u, "https://") || strings.ContainsAny(u, " \n") {
			return nil, errors.New("the repository must be an https:// address")
		}
		ws = filepath.Join(dir, "workspace")
		if _, err := os.Stat(filepath.Join(ws, ".git")); errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(out, "Cloning %s into %s\n", u, ws)
			args := []string{}
			if a.Auth != "" {
				args = append(args, "-c", "http.extraHeader=Authorization: "+a.Auth)
			}
			args = append(args, "clone", "--quiet")
			if a.Branch != "" {
				args = append(args, "--branch", a.Branch)
			}
			args = append(args, "--", u, ws)
			if b, err := m.run().Run(ctx, dir, []string{"GIT_TERMINAL_PROMPT=0"}, "git", args...); err != nil {
				os.RemoveAll(ws)
				return nil, fmt.Errorf("git clone: %s", strings.TrimSpace(strings.ReplaceAll(string(b), a.Auth, "***")))
			}
		}
		if err := chown(ws, uid, gid); err != nil {
			return nil, err
		}
	}
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		return nil, err
	}
	if err := chown(data, uid, gid); err != nil {
		return nil, err
	}
	port, err := free()
	if err != nil {
		return nil, err
	}

	_, _ = m.run().Run(ctx, "", nil, m.docker(), "rm", "-f", container(a.Name))
	fmt.Fprintf(out, "Starting the editor (%s); the first start downloads it\n", m.image())
	args := []string{"run", "-d", "--name", container(a.Name), "--restart", "unless-stopped", "--user", fmt.Sprintf("%d:%d", uid, gid),
		"--label", "fleet.ide=" + a.Name, "-e", "HOME=/data", "-p", fmt.Sprintf("127.0.0.1:%d:8080", port),
		"-v", ws + ":/home/workspace", "-v", data + ":/data", m.image(),
		"--bind-addr", "0.0.0.0:8080", "--auth", "none", "--disable-telemetry", "--disable-update-check",
		"--user-data-dir", "/data/user", "--extensions-dir", "/data/extensions", "/home/workspace"}
	if b, err := m.run().Run(ctx, "", nil, m.docker(), args...); err != nil {
		return nil, fmt.Errorf("docker run: %s", strings.TrimSpace(string(b)))
	}
	if err := m.put(ctx, "ide-"+a.Name, Fragment(a.Name, strings.ToLower(a.Domain), a.Token, port)); err != nil {
		_, _ = m.run().Run(ctx, "", nil, m.docker(), "rm", "-f", container(a.Name))
		return nil, err
	}
	fmt.Fprintf(out, "Waiting for the editor to answer\n")
	if !m.answers(ctx, port) {
		return nil, errors.New("the editor started but doesn't answer; see docker logs " + container(a.Name))
	}
	st := &State{Name: a.Name, Domain: strings.ToLower(a.Domain), Folder: ws, Repo: a.Repo, Port: port, UID: uid, StartedAt: time.Now().UTC().Format(time.RFC3339), Running: true}
	b, _ := json.MarshalIndent(st, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "state.json"), b, 0o600); err != nil {
		return nil, err
	}
	fmt.Fprintf(out, "The editor is up at https://%s\n", st.Domain)
	return st, nil
}

func (m *Manager) answers(ctx context.Context, port int) bool {
	wait := m.Wait
	if wait == 0 {
		wait = 3 * time.Minute
	}
	c := &http.Client{Timeout: 3 * time.Second}
	deadline := time.Now().Add(wait)
	for {
		if r, err := c.Get(fmt.Sprintf("http://127.0.0.1:%d/healthz", port)); err == nil {
			r.Body.Close()
			if r.StatusCode < 500 {
				return true
			}
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return false
		}
		time.Sleep(time.Second)
	}
}

// Stop stops the editor; purge also deletes its settings and (for a repository) the working copy.
func (m *Manager) Stop(ctx context.Context, name string, purge bool) error {
	if !nameRe.MatchString(name) {
		return errors.New("bad editor name")
	}
	if b, err := m.run().Run(ctx, "", nil, m.docker(), "rm", "-f", container(name)); err != nil && !strings.Contains(string(b), "No such container") {
		return fmt.Errorf("docker rm: %s", strings.TrimSpace(string(b)))
	}
	if err := m.remove(ctx, "ide-"+name); err != nil {
		return err
	}
	dir := filepath.Join(m.Dir, name)
	if purge {
		return os.RemoveAll(dir)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "state.json")); err == nil {
		var st State
		if json.Unmarshal(b, &st) == nil {
			st.Running = false
			nb, _ := json.MarshalIndent(st, "", "  ")
			_ = os.WriteFile(filepath.Join(dir, "state.json"), nb, 0o600)
		}
	}
	return nil
}

// List reports the editors and whether their containers run.
func (m *Manager) List(ctx context.Context) ([]State, error) {
	entries, err := os.ReadDir(m.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return []State{}, nil
	}
	if err != nil {
		return nil, err
	}
	running := map[string]bool{}
	if b, err := m.run().Run(ctx, "", nil, m.docker(), "ps", "--filter", "label=fleet.ide", "--format", "{{.Label \"fleet.ide\"}}"); err == nil {
		for _, l := range strings.Fields(string(b)) {
			running[l] = true
		}
	}
	out := []State{}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(m.Dir, e.Name(), "state.json"))
		if err != nil {
			continue
		}
		var st State
		if json.Unmarshal(b, &st) == nil {
			st.Running = running[st.Name]
			out = append(out, st)
		}
	}
	return out, nil
}
