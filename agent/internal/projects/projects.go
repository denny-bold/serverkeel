// Package projects finds the apps and code folders on a server (git
// repositories, Compose stacks, Laravel/WordPress/Node/Go/Python projects)
// and reads their git history for the panel's work journal.
//
// Scan reports folders, never file contents. Log runs `git log` in one
// folder the scan itself would report.
package projects

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Git struct {
	Branch      string `json:"branch,omitempty"`
	Remote      string `json:"remote,omitempty"`
	Head        string `json:"head,omitempty"`
	HeadAt      int64  `json:"head_at,omitempty"` // unix seconds
	HeadSubject string `json:"head_subject,omitempty"`
	HeadAuthor  string `json:"head_author,omitempty"`
	Dirty       int    `json:"dirty"` // changed or untracked files
}

type Project struct {
	Path       string   `json:"path"`
	Name       string   `json:"name"`
	Kinds      []string `json:"kinds"` // Laravel, WordPress, Node, Go, Python, Docker Compose, PHP, Ruby, Rust, Git
	Git        *Git     `json:"git,omitempty"`
	ModifiedAt int64    `json:"modified_at,omitempty"`
}

type Commit struct {
	SHA     string `json:"sha"`
	At      int64  `json:"at"`
	Author  string `json:"author"`
	Email   string `json:"email,omitempty"`
	Subject string `json:"subject"`
}

type Log struct {
	Branch  string   `json:"branch,omitempty"`
	Commits []Commit `json:"commits"`
	Dirty   []string `json:"dirty"` // first changed files, "M app/Http/Kernel.php"
	Head    string   `json:"head,omitempty"`
}

// Runner runs git; tests replace it.
type Runner func(ctx context.Context, dir string, args ...string) ([]byte, error)

type Scanner struct {
	Roots    []string // default /var/www, /srv, /opt, /home, /root
	MaxDepth int      // default 4
	Docker   string   // "" = PATH, "-" = none
	Git      Runner
}

var skipDirs = map[string]bool{"node_modules": true, "vendor": true, ".git": true, ".cache": true, "cache": true, "storage": true,
	"tmp": true, "logs": true, ".npm": true, ".local": true, "proc": true, "sys": true, "snap": true, ".cargo": true, ".rustup": true,
	"go": true, "site-packages": true, "__pycache__": true, ".venv": true, "venv": true, "dist": true, "build": true}

func (s *Scanner) roots(ctx context.Context) []string {
	roots := s.Roots
	if len(roots) == 0 {
		roots = []string{"/var/www", "/srv", "/opt", "/home", "/root"}
	}
	out := append([]string{}, roots...)
	return append(out, composeDirs(ctx, s.Docker)...)
}

func composeDirs(ctx context.Context, bin string) []string {
	if bin == "-" {
		return nil
	}
	if bin == "" {
		p, err := exec.LookPath("docker")
		if err != nil {
			return nil
		}
		bin = p
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, bin, "ps", "--format", `{{.Label "com.docker.compose.project.working_dir"}}`).Output()
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var dirs []string
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); l != "" && filepath.IsAbs(l) && !seen[l] {
			seen[l] = true
			dirs = append(dirs, filepath.Clean(l))
		}
	}
	return dirs
}

func exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// kinds says what a folder is; nil = not a project root.
func kinds(dir string) []string {
	var k []string
	has := func(n string) bool { return exists(filepath.Join(dir, n)) }
	switch {
	case has("artisan") && has("composer.json"):
		k = append(k, "Laravel")
	case has("wp-config.php") || has("wp-login.php"):
		k = append(k, "WordPress")
	case has("composer.json"):
		k = append(k, "PHP")
	}
	if has("package.json") {
		k = append(k, "Node")
	}
	if has("go.mod") {
		k = append(k, "Go")
	}
	if has("pyproject.toml") || has("requirements.txt") || has("manage.py") {
		k = append(k, "Python")
	}
	if has("Gemfile") {
		k = append(k, "Ruby")
	}
	if has("Cargo.toml") {
		k = append(k, "Rust")
	}
	for _, f := range []string{"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"} {
		if has(f) {
			k = append(k, "Docker Compose")
			break
		}
	}
	if has(".git") {
		k = append(k, "Git")
	}
	return k
}

// Scan walks the roots and reports each project root once (it does not
// descend into a project to look for more).
func (s *Scanner) Scan(ctx context.Context) []Project {
	maxDepth := s.MaxDepth
	if maxDepth == 0 {
		maxDepth = 4
	}
	seen := map[string]bool{}
	var out []Project
	for _, root := range s.roots(ctx) {
		root = filepath.Clean(root)
		base := strings.Count(root, string(filepath.Separator))
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || ctx.Err() != nil {
				if d != nil && d.IsDir() && path != root {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.IsDir() {
				return nil
			}
			if path != root && (skipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".")) {
				return filepath.SkipDir
			}
			if strings.Count(path, string(filepath.Separator))-base > maxDepth {
				return filepath.SkipDir
			}
			k := kinds(path)
			if len(k) == 0 {
				return nil
			}
			if !seen[path] && len(out) < 500 {
				seen[path] = true
				out = append(out, s.describe(ctx, path, k))
			}
			if path != root {
				return filepath.SkipDir
			}
			return nil
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

func (s *Scanner) describe(ctx context.Context, dir string, k []string) Project {
	p := Project{Path: dir, Name: name(dir), Kinds: k}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if info, err := e.Info(); err == nil && info.ModTime().Unix() > p.ModifiedAt {
				p.ModifiedAt = info.ModTime().Unix()
			}
		}
	}
	if exists(filepath.Join(dir, ".git")) {
		p.Git = s.gitInfo(ctx, dir)
	}
	return p
}

// name: package.json / composer.json name if there is one, else the folder.
func name(dir string) string {
	for _, f := range []string{"package.json", "composer.json"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil || len(b) > 1<<20 {
			continue
		}
		var m struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(b, &m) == nil && m.Name != "" && m.Name != "laravel/laravel" {
			n := m.Name
			if i := strings.LastIndex(n, "/"); i >= 0 {
				n = n[i+1:]
			}
			return n
		}
	}
	return filepath.Base(dir)
}

func (s *Scanner) git(ctx context.Context, dir string, args ...string) ([]byte, error) {
	if s.Git != nil {
		return s.Git(ctx, dir, args...)
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	// safe.directory: the agent runs as root, repositories belong to app users.
	cmd := exec.CommandContext(ctx, "git", append([]string{"-c", "safe.directory=*", "-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "LC_ALL=C")
	var errb bytes.Buffer
	cmd.Stderr = &errb
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New(strings.TrimSpace(errb.String()))
	}
	return out, nil
}

func (s *Scanner) gitInfo(ctx context.Context, dir string) *Git {
	g := &Git{}
	if out, err := s.git(ctx, dir, "rev-parse", "--abbrev-ref", "HEAD"); err == nil {
		g.Branch = strings.TrimSpace(string(out))
	} else if b, err := os.ReadFile(filepath.Join(dir, ".git", "HEAD")); err == nil {
		g.Branch = strings.TrimPrefix(strings.TrimSpace(string(b)), "ref: refs/heads/") // no git binary
		return g
	}
	if out, err := s.git(ctx, dir, "log", "-1", "--format=%H%x1f%ct%x1f%an%x1f%s"); err == nil {
		f := strings.SplitN(strings.TrimSpace(string(out)), "\x1f", 4)
		if len(f) == 4 {
			g.Head, g.HeadAuthor, g.HeadSubject = f[0], f[2], f[3]
			g.HeadAt, _ = strconv.ParseInt(f[1], 10, 64)
		}
	}
	if out, err := s.git(ctx, dir, "remote", "get-url", "origin"); err == nil {
		g.Remote = scrubRemote(strings.TrimSpace(string(out)))
	}
	if out, err := s.git(ctx, dir, "status", "--porcelain=v1"); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			if strings.TrimSpace(l) != "" {
				g.Dirty++
			}
		}
	}
	return g
}

// scrubRemote drops credentials from https://user:token@host/... remotes.
func scrubRemote(r string) string {
	if i := strings.Index(r, "://"); i >= 0 {
		rest := r[i+3:]
		if at := strings.Index(rest, "@"); at >= 0 && at < strings.IndexAny(rest+"/", "/") {
			return r[:i+3] + rest[at+1:]
		}
	}
	return r
}

// ErrNotFound: not a git repository the scan would report.
var ErrNotFound = errors.New("not_found")

// History returns commits since a time (newest first, at most max) and the
// working tree's changed files, for a folder under the scan roots.
func (s *Scanner) History(ctx context.Context, dir string, since int64, max int) (*Log, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return nil, ErrNotFound
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil || real != dir || !exists(filepath.Join(dir, ".git")) {
		return nil, ErrNotFound
	}
	inside := false
	for _, r := range s.roots(ctx) {
		if rr, err := filepath.EvalSymlinks(filepath.Clean(r)); err == nil && (dir == rr || strings.HasPrefix(dir, rr+string(filepath.Separator))) {
			inside = true
			break
		}
	}
	if !inside {
		return nil, ErrNotFound
	}
	if max <= 0 || max > 500 {
		max = 200
	}
	l := &Log{Commits: []Commit{}, Dirty: []string{}}
	if out, err := s.git(ctx, dir, "rev-parse", "--abbrev-ref", "HEAD"); err == nil {
		l.Branch = strings.TrimSpace(string(out))
	}
	args := []string{"log", "-n", strconv.Itoa(max), "--format=%H%x1f%ct%x1f%an%x1f%ae%x1f%s%x1e"}
	if since > 0 {
		args = append(args, "--since=@"+strconv.FormatInt(since, 10))
	}
	out, err := s.git(ctx, dir, args...)
	if err != nil {
		if strings.Contains(err.Error(), "does not have any commits") {
			return l, nil
		}
		return nil, err
	}
	for _, rec := range strings.Split(string(out), "\x1e") {
		f := strings.SplitN(strings.TrimSpace(rec), "\x1f", 5)
		if len(f) != 5 {
			continue
		}
		at, _ := strconv.ParseInt(f[1], 10, 64)
		l.Commits = append(l.Commits, Commit{SHA: f[0], At: at, Author: f[2], Email: f[3], Subject: f[4]})
	}
	if len(l.Commits) > 0 {
		l.Head = l.Commits[0].SHA
	}
	if out, err := s.git(ctx, dir, "status", "--porcelain=v1"); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.TrimSpace(line) != "" && len(l.Dirty) < 50 {
				l.Dirty = append(l.Dirty, strings.TrimSpace(line))
			}
		}
	}
	return l, nil
}
