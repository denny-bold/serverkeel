package ide

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeRun struct{ calls [][]string }

func (f *fakeRun) Run(_ context.Context, dir string, _ []string, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if name == "git" {
		ws := args[len(args)-1]
		os.MkdirAll(filepath.Join(ws, ".git"), 0o755)
	}
	return nil, nil
}

func listening(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return l.Addr().(*net.TCPAddr).Port
}

func manager(t *testing.T, run *fakeRun, frags map[string]string) *Manager {
	port := listening(t)
	return &Manager{Dir: t.TempDir(), Run: run, Wait: 2 * time.Second,
		Put:    func(_ context.Context, n string, b []byte) error { frags[n] = string(b); return nil },
		Remove: func(_ context.Context, n string) error { delete(frags, n); return nil },
		Free:   func() (int, error) { return port, nil },
		Owner:  func(string) (int, int, error) { return 33, 33, nil },
		Chown:  func(string, int, int) error { return nil }}
}

const tok = "abcdefghijklmnopqrstuvwxyz012345"

func TestStartFolderAndStop(t *testing.T) {
	run, frags := &fakeRun{}, map[string]string{}
	m := manager(t, run, frags)
	proj := t.TempDir()
	st, err := m.Start(context.Background(), Start{Name: "shop", Domain: "code-shop.example.com", Token: tok, Folder: proj}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if st.UID != 33 || st.Folder == "" || !st.Running {
		t.Fatalf("%+v", st)
	}
	runArgs := strings.Join(run.calls[1], " ")
	for _, want := range []string{"run -d --name fleet-ide-shop", "--user 33:33", "127.0.0.1:", proj + ":/home/workspace", "--auth none", Image} {
		if !strings.Contains(runArgs, want) {
			t.Errorf("docker run lacks %q: %s", want, runArgs)
		}
	}
	f := frags["ide-shop"]
	if !strings.Contains(f, "code-shop.example.com {") || !strings.Contains(f, "@open query sk_ide="+tok) || !strings.Contains(f, `"(^|; )sk_ide_shop=`+tok+`(;|$)"`) || !strings.Contains(f, "respond") {
		t.Fatalf("fragment:\n%s", f)
	}
	list, _ := m.List(context.Background())
	if len(list) != 1 || list[0].Domain != "code-shop.example.com" {
		t.Fatalf("list %+v", list)
	}
	if err := m.Stop(context.Background(), "shop", true); err != nil {
		t.Fatal(err)
	}
	if _, ok := frags["ide-shop"]; ok {
		t.Fatal("fragment left behind")
	}
	if _, err := os.Stat(filepath.Join(m.Dir, "shop")); !os.IsNotExist(err) {
		t.Fatal("purge left data")
	}
}

func TestStartCloneHidesTheToken(t *testing.T) {
	run, frags := &fakeRun{}, map[string]string{}
	m := manager(t, run, frags)
	if _, err := m.Start(context.Background(), Start{Name: "api", Domain: "code-api.example.com", Token: tok, Repo: "https://github.com/acme/api.git", Branch: "main", Auth: "Basic c2VjcmV0"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	git := strings.Join(run.calls[0], " ")
	if !strings.Contains(git, "http.extraHeader=Authorization: Basic c2VjcmV0") || !strings.Contains(git, "--branch main") {
		t.Fatalf("git: %s", git)
	}
	b, _ := os.ReadFile(filepath.Join(m.Dir, "api", "state.json"))
	if strings.Contains(string(b), "c2VjcmV0") {
		t.Fatal("auth stored")
	}
	// A second start keeps the working copy.
	run.calls = nil
	m.Start(context.Background(), Start{Name: "api", Domain: "code-api.example.com", Token: tok, Repo: "https://github.com/acme/api.git"}, io.Discard)
	if run.calls[0][0] == "git" {
		t.Fatal("cloned again")
	}
}

func TestRefusals(t *testing.T) {
	m := manager(t, &fakeRun{}, map[string]string{})
	cases := []Start{
		{Name: "x", Domain: "a.example.com", Token: tok, Folder: "/tmp"},
		{Name: "ok", Domain: "nodot", Token: tok, Folder: "/tmp"},
		{Name: "ok", Domain: "a.example.com", Token: "short", Folder: "/tmp"},
		{Name: "ok", Domain: "a.example.com", Token: tok},
		{Name: "ok", Domain: "a.example.com", Token: tok, Folder: "/etc"},
		{Name: "ok", Domain: "a.example.com", Token: tok, Folder: "/etc/../usr/share"},
		{Name: "ok", Domain: "a.example.com", Token: tok, Folder: "relative"},
		{Name: "ok", Domain: "a.example.com", Token: tok, Repo: "git@github.com:a/b.git"},
		{Name: "ok", Domain: "a.example.com", Token: tok, Repo: "https://x/y", Branch: "--upload-pack=x"},
	}
	for i, c := range cases {
		if _, err := m.Start(context.Background(), c, io.Discard); err == nil {
			t.Errorf("case %d accepted: %+v", i, c)
		}
	}
}
