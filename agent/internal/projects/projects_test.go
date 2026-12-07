package projects

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func mk(t *testing.T, root string, files ...string) {
	t.Helper()
	for _, f := range files {
		p := filepath.Join(root, f)
		if strings.HasSuffix(f, "/") {
			_ = os.MkdirAll(p, 0o755)
			continue
		}
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte("{}"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Denny", "GIT_AUTHOR_EMAIL=d@x.test", "GIT_COMMITTER_NAME=Denny", "GIT_COMMITTER_EMAIL=d@x.test")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v %s", args, err, out)
	}
}

func TestScanFindsProjectRootsOnce(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root := t.TempDir()
	mk(t, root,
		"www/shop/artisan", "www/shop/composer.json", "www/shop/package.json", "www/shop/vendor/x/composer.json",
		"www/shop/packages/inner/package.json", // inside a project: not reported separately
		"www/blog/wp-config.php",
		"srv/crm/docker-compose.yml",
		"srv/notes/readme.txt", // not a project
		"home/denny/apps/tool/go.mod",
		"home/denny/node_modules/x/package.json",
	)
	_ = os.WriteFile(filepath.Join(root, "www/shop/package.json"), []byte(`{"name":"@bold/shop-front"}`), 0o644)
	git(t, filepath.Join(root, "www/shop"), "init", "-q", "-b", "main")
	git(t, filepath.Join(root, "www/shop"), "remote", "add", "origin", "https://denny:ghp_secret@github.com/denny-bold/shop.git")
	git(t, filepath.Join(root, "www/shop"), "add", "artisan", "composer.json")
	git(t, filepath.Join(root, "www/shop"), "commit", "-q", "-m", "First commit")
	_ = os.WriteFile(filepath.Join(root, "www/shop/artisan"), []byte("changed"), 0o644)

	s := &Scanner{Roots: []string{filepath.Join(root, "www"), filepath.Join(root, "srv"), filepath.Join(root, "home")}, Docker: "-"}
	got := s.Scan(context.Background())
	by := map[string]Project{}
	for _, p := range got {
		by[strings.TrimPrefix(p.Path, root)] = p
	}
	if len(got) != 4 {
		t.Fatalf("got %d: %v", len(got), by)
	}
	shop := by["/www/shop"]
	if shop.Name != "shop-front" || strings.Join(shop.Kinds, ",") != "Laravel,Node,Git" {
		t.Fatalf("shop = %+v", shop)
	}
	if shop.Git == nil || shop.Git.Branch != "main" || shop.Git.HeadSubject != "First commit" || shop.Git.HeadAuthor != "Denny" ||
		shop.Git.Remote != "https://github.com/denny-bold/shop.git" || shop.Git.Dirty < 2 {
		t.Fatalf("git = %+v (token must be scrubbed, artisan modified + untracked files)", shop.Git)
	}
	if k := by["/www/blog"].Kinds; strings.Join(k, ",") != "WordPress" {
		t.Fatalf("blog %v", k)
	}
	if k := by["/srv/crm"].Kinds; strings.Join(k, ",") != "Docker Compose" {
		t.Fatalf("crm %v", k)
	}
	if k := by["/home/denny/apps/tool"].Kinds; strings.Join(k, ",") != "Go" {
		t.Fatalf("tool %v", k)
	}
}

func TestHistoryAndGuards(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	root := t.TempDir()
	repo := filepath.Join(root, "www", "app")
	mk(t, root, "www/app/a.txt", "www/plain/composer.json")
	git(t, repo, "init", "-q", "-b", "dev")
	git(t, repo, "add", ".")
	git(t, repo, "commit", "-q", "-m", "one")
	_ = os.WriteFile(filepath.Join(repo, "a.txt"), []byte("2"), 0o644)
	git(t, repo, "commit", "-q", "-am", "two\x1fwith a separator")
	_ = os.WriteFile(filepath.Join(repo, "b.txt"), []byte("new"), 0o644)

	s := &Scanner{Roots: []string{filepath.Join(root, "www")}, Docker: "-"}
	l, err := s.History(context.Background(), repo, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if l.Branch != "dev" || len(l.Commits) != 2 || l.Commits[1].Subject != "one" || l.Commits[0].Author != "Denny" || len(l.Dirty) != 1 || l.Dirty[0] != "?? b.txt" {
		t.Fatalf("%+v", l)
	}
	if l2, _ := s.History(context.Background(), repo, l.Commits[0].At+10, 0); len(l2.Commits) != 0 {
		t.Fatalf("since filter: %+v", l2.Commits)
	}
	outside := t.TempDir()
	git(t, outside, "init", "-q")
	link := filepath.Join(root, "www", "link")
	_ = os.Symlink(outside, link)
	for _, bad := range []string{outside, link, filepath.Join(root, "www/plain"), repo + "/../app", "www/app"} {
		if _, err := s.History(context.Background(), bad, 0, 0); err != ErrNotFound {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestScrubRemote(t *testing.T) {
	for in, want := range map[string]string{
		"https://user:tok@github.com/a/b.git": "https://github.com/a/b.git",
		"git@github.com:a/b.git":              "git@github.com:a/b.git",
		"https://github.com/a/b":              "https://github.com/a/b",
	} {
		if got := scrubRemote(in); got != want {
			t.Errorf("%s = %s", in, got)
		}
	}
}
