package deploy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

const sha1 = "1111111111111111111111111111111111111111"
const sha2 = "2222222222222222222222222222222222222222"

type fakeEnv struct {
	calls   []string
	head    string
	images  map[string]bool
	healthy bool
	fail    map[string]bool // command prefix → fails
	running map[string]bool
	envs    [][]string
}

func newDeployer(t *testing.T, f *fakeEnv) *Deployer {
	t.Helper()
	return &Deployer{
		Dir:     t.TempDir(),
		Look:    func(string) bool { return true },
		Wait:    50 * time.Millisecond,
		Healthy: func(context.Context, int, string) bool { return f.healthy },
		Run: func(_ context.Context, dir string, env []string, out io.Writer, name string, args ...string) error {
			line := name + " " + strings.Join(args, " ")
			f.calls = append(f.calls, line)
			f.envs = append(f.envs, env)
			for k := range f.fail {
				if strings.HasPrefix(line, k) {
					return errors.New("boom")
				}
			}
			switch {
			case strings.HasPrefix(line, "git rev-parse HEAD"):
				io.WriteString(out, f.head+"\n")
			case strings.HasPrefix(line, "git log -1"):
				io.WriteString(out, "Fix the thing\n")
			case strings.HasPrefix(line, "git init"):
				os.MkdirAll(filepath.Join(dir, ".git"), 0o700)
			case strings.HasPrefix(line, "docker build"):
				for i, a := range args {
					if a == "-t" {
						f.images[args[i+1]] = true
					}
				}
			case strings.HasPrefix(line, "docker image inspect"):
				if !f.images[args[len(args)-1]] {
					return errors.New("no such image")
				}
			case strings.HasPrefix(line, "docker inspect -f {{.State.Running}}"):
				io.WriteString(out, "true\n")
			case strings.HasPrefix(line, "docker images fleet-app-"):
				for img := range f.images {
					if i := strings.LastIndex(img, ":"); i > 0 {
						io.WriteString(out, img[i+1:]+"\n")
					}
				}
			case strings.HasPrefix(line, "docker rmi "):
				delete(f.images, args[len(args)-1])
			}
			return nil
		},
	}
}

func spec() Spec {
	return Spec{App: "shop", Repo: "https://github.com/acme/shop", Ref: "main", Port: 8080, Health: "/up", Hooks: []string{"php artisan migrate --force"}, Volumes: []string{"storage:/app/storage"}}
}

func has(calls []string, prefix string) bool {
	for _, c := range calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

func TestBlueGreenDeployAndRollback(t *testing.T) {
	f := &fakeEnv{head: sha1, images: map[string]bool{}, healthy: true}
	d := newDeployer(t, f)
	var out bytes.Buffer
	st, err := d.Deploy(context.Background(), spec(), []byte("APP_KEY=x\n"), "ghp_secret", &out)
	if err != nil {
		t.Fatal(err, out.String())
	}
	if st.Sha != sha1 || st.HostPort < PortMin || !strings.HasPrefix(st.Container, "fleet-app-shop-111111111111-") {
		t.Fatalf("%+v", st)
	}
	for _, want := range []string{"git fetch --depth 50 --force origin main", "docker build --pull -t fleet-app-shop:111111111111", "docker run -d --name fleet-app-shop-111111111111", "docker exec " + st.Container + " sh -c php artisan migrate --force"} {
		if !has(f.calls, want) && !has(f.calls, "git -c http.extraHeader=") {
			t.Errorf("missing %q in %v", want, f.calls)
		}
	}
	if !has(f.calls, "git -c http.extraHeader=Authorization: Basic ") {
		t.Fatal("token not used for fetch")
	}
	run := ""
	for _, c := range f.calls {
		if strings.HasPrefix(c, "docker run") {
			run = c
		}
	}
	if !strings.Contains(run, "-v fleet-app-shop-storage:/app/storage") || !strings.Contains(run, ":8080 ") || !strings.Contains(run, "--env-file") {
		t.Fatalf("run: %s", run)
	}
	if b, _ := os.ReadFile(filepath.Join(d.Dir, "shop", "app.env")); string(b) != "APP_KEY=x\n" {
		t.Fatalf("env %q", b)
	}
	first := st.Container

	// Second release: the old container stops after the switch.
	f.head = sha2
	f.calls = nil
	st2, err := d.Deploy(context.Background(), spec(), nil, "", &out)
	if err != nil {
		t.Fatal(err)
	}
	if !has(f.calls, "docker stop --time 30 "+first) || len(st2.Releases) != 2 || st2.Releases[1].Sha != sha1 {
		t.Fatalf("calls %v releases %+v", f.calls, st2.Releases)
	}

	// Rollback reuses the first image: no fetch, no build, no hooks.
	f.calls = nil
	r := spec()
	r.Sha = sha1
	st3, err := d.Deploy(context.Background(), r, nil, "", &out)
	if err != nil {
		t.Fatal(err)
	}
	if has(f.calls, "docker build") || has(f.calls, "git ") || st3.Sha != sha1 || st3.Message != "Fix the thing" {
		t.Fatalf("calls %v state %+v", f.calls, st3)
	}
}

func TestUnhealthyReleaseIsAbandonedAndOldKeepsServing(t *testing.T) {
	f := &fakeEnv{head: sha1, images: map[string]bool{}, healthy: true}
	d := newDeployer(t, f)
	st, err := d.Deploy(context.Background(), spec(), nil, "", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	f.head, f.healthy, f.calls = sha2, false, nil
	if _, err := d.Deploy(context.Background(), spec(), nil, "", io.Discard); !errors.Is(err, ErrUnhealthy) {
		t.Fatalf("got %v", err)
	}
	if has(f.calls, "docker stop --time 30 "+st.Container) {
		t.Fatal("stopped the serving release")
	}
	if !has(f.calls, "docker rm -f fleet-app-shop-222222222222-") {
		t.Fatal("new release not removed")
	}
	cur, _ := d.Status(context.Background(), "shop")
	if cur.Sha != sha1 {
		t.Fatalf("state moved to %s", cur.Sha)
	}

	// A failing hook does the same.
	f.healthy, f.fail, f.calls = true, map[string]bool{"docker exec": true}, nil
	if _, err := d.Deploy(context.Background(), spec(), nil, "", io.Discard); err == nil || !strings.Contains(err.Error(), "hook failed") {
		t.Fatalf("got %v", err)
	}
}

func TestComposeDeployAndValidation(t *testing.T) {
	f := &fakeEnv{head: sha1, images: map[string]bool{}, healthy: true}
	d := newDeployer(t, f)
	s := Spec{App: "blog", Repo: "https://gitlab.com/acme/blog", Ref: "v1.2.0", Build: "compose", Path: "deploy", Compose: "compose.prod.yml", Port: 8088, Hooks: []string{"rails db:migrate"}, HookService: "web", TokenUser: "oauth2"}
	if _, err := d.Deploy(context.Background(), s, nil, "glpat-x", io.Discard); err != nil {
		t.Fatal(err)
	}
	if !has(f.calls, "docker compose -p fleet-app-blog -f compose.prod.yml --env-file") || !has(f.calls, "docker compose -p fleet-app-blog -f compose.prod.yml --env-file "+filepath.Join(d.Dir, "blog", "app.env")+" exec -T web sh -c rails db:migrate") {
		t.Fatalf("%v", f.calls)
	}
	for _, bad := range []Spec{
		{App: "Bad", Repo: "https://x.y/z", Ref: "main", Port: 80},
		{App: "a", Repo: "http://x.y/z", Ref: "main", Port: 80},
		{App: "a", Repo: "https://x.y/z", Ref: "main;rm", Port: 80},
		{App: "a", Repo: "https://x.y/z", Ref: "main", Port: 80, Path: "../etc"},
		{App: "a", Repo: "https://x.y/z", Ref: "main", Port: 0},
		{App: "a", Repo: "https://x.y/z", Ref: "main", Port: 80, Volumes: []string{"/etc:/x"}},
		{App: "a", Repo: "https://x.y/z", Ref: "main", Port: 80, Hooks: []string{"a\nb"}},
		{App: "a", Repo: "https://x.y/z", Ref: "main", Port: 80, Domain: "not a domain"},
	} {
		if err := bad.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestOneDeployAtATime(t *testing.T) {
	d := newDeployer(t, &fakeEnv{images: map[string]bool{}})
	unlock, _ := d.lock("shop")
	defer unlock()
	if _, err := d.Deploy(context.Background(), spec(), nil, "", io.Discard); !errors.Is(err, ErrBusy) {
		t.Fatalf("got %v", err)
	}
}

func TestTokenNeverInOutput(t *testing.T) {
	var got []byte
	w := &streamer{out: func(_ fleetv1.CommandOutput_Stream, b []byte) { got = append(got, b...) }, secret: "ghp_secret"}
	_, _ = w.Write([]byte("fatal: https://x-access-token:ghp_secret@github.com/acme denied\n"))
	w.Flush()
	if strings.Contains(string(got), "ghp_secret") || !strings.Contains(string(got), "[token]") {
		t.Fatalf("%q", got)
	}
}

func TestStackWithoutRepoWritesFilesAndPicksAPort(t *testing.T) {
	f := &fakeEnv{images: map[string]bool{}, healthy: true}
	d := newDeployer(t, f)
	s := Spec{App: "blog", Build: "compose", Compose: ".fleet/compose.yml", Health: "/",
		Files: map[string]string{".fleet/compose.yml": "services: {}\n", ".fleet/Caddyfile": ":80 {}\n"}}
	st, err := d.Deploy(context.Background(), s, []byte("A=1\n"), "", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if st.HostPort < PortMin || st.HostPort > PortMax || len(st.Sha) != 40 || st.Message != "Stack configuration" {
		t.Fatalf("%+v", st)
	}
	b, err := os.ReadFile(filepath.Join(d.Dir, "blog", "stack", ".fleet", "Caddyfile"))
	if err != nil || string(b) != ":80 {}\n" {
		t.Fatalf("%q %v", b, err)
	}
	if has(f.calls, "git ") {
		t.Fatalf("no git for a stack: %v", f.calls)
	}
	var env []string
	for i, c := range f.calls {
		if strings.Contains(c, " up -d --build") {
			env = f.envs[i]
		}
	}
	want := []string{"FLEET_PORT=" + itoa(st.HostPort), "FLEET_ENV_FILE=" + filepath.Join(d.Dir, "blog", "app.env"), "FLEET_APP=blog"}
	if strings.Join(env, "|") != strings.Join(want, "|") {
		t.Fatalf("env %v", env)
	}
	// Same files, same "commit"; the port is kept.
	st2, err := d.Deploy(context.Background(), s, nil, "", io.Discard)
	if err != nil || st2.Sha != st.Sha || st2.HostPort != st.HostPort {
		t.Fatalf("%+v %v", st2, err)
	}
	s.Files[".fleet/Caddyfile"] = ":80 { respond ok }\n"
	if st3, _ := d.Deploy(context.Background(), s, nil, "", io.Discard); st3.Sha == st.Sha {
		t.Fatal("changed files should change the release")
	}
}

func TestGeneratedFilesGoIntoTheCheckout(t *testing.T) {
	f := &fakeEnv{head: sha1, images: map[string]bool{}, healthy: true}
	d := newDeployer(t, f)
	s := Spec{App: "shop", Repo: "https://github.com/acme/shop", Ref: "main", Build: "compose", Path: "web", Compose: ".fleet/compose.yml",
		Files: map[string]string{".fleet/compose.yml": "services: {}\n", ".fleet/app.Dockerfile": "FROM scratch\n"}}
	if _, err := d.Deploy(context.Background(), s, nil, "", io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(d.Dir, "shop", "src", "web", ".fleet", "app.Dockerfile")); err != nil {
		t.Fatal(err)
	}
	if !has(f.calls, "git fetch") {
		t.Fatal("repo apps still fetch")
	}
}

func TestGeneratedFileRules(t *testing.T) {
	for _, files := range []map[string]string{
		{"compose.yml": "x"},
		{".fleet/../etc/passwd": "x"},
		{"/.fleet/x": "x"},
		{".fleet/": "x"},
		{".fleet/big": strings.Repeat("x", maxFileBytes+1)},
	} {
		s := Spec{App: "a", Build: "compose", Compose: ".fleet/compose.yml", Files: files}
		if err := s.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted %v", files)
		}
	}
	// No repository is only for compose stacks with files.
	for _, s := range []Spec{{App: "a", Build: "dockerfile", Port: 80, Files: map[string]string{".fleet/x": "y"}}, {App: "a", Build: "compose", Port: 80}} {
		if err := s.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted %+v", s)
		}
	}
	ok := Spec{App: "a", Build: "compose", Compose: ".fleet/compose.yml", Files: map[string]string{".fleet/compose.yml": "x"}}
	if err := ok.Validate(); err != nil || ok.Ref != "stack" {
		t.Fatal(err, ok.Ref)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
