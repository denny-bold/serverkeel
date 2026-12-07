package stack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type rt func(*http.Request) (*http.Response, error)

func (f rt) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func resp(code int, body []byte) *http.Response {
	return &http.Response{StatusCode: code, Body: io.NopCloser(bytes.NewReader(body)), Header: http.Header{}}
}

func TestParseEnv(t *testing.T) {
	kv, err := parseEnv("# comment\nDATABASE_URL=postgres://u:p@h/db?x=1\nexport SECRET=\"a b\"\n\nEMPTY=\n")
	if err != nil || len(kv) != 3 || kv[0][1] != "postgres://u:p@h/db?x=1" || kv[1] != [2]string{"SECRET", "a b"} || kv[2][1] != "" {
		t.Fatalf("%v %v", kv, err)
	}
	for _, bad := range []string{"1X=2", "NOVALUE", "A-B=c"} {
		if _, err := parseEnv(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if q := systemdEnvQuote(`pa ss"$x`); q != `"pa ss\"$x"` {
		t.Errorf("quote %s", q)
	}
	if q := systemdQuote(`node server.js --title "50%" $HOME`); q != `"node server.js --title \"50%%\" $$HOME"` {
		t.Errorf("exec quote %s", q)
	}
}

func TestInstallNodeChecksTheChecksum(t *testing.T) {
	tarball := []byte("not really a tarball")
	sum := sha256.Sum256(tarball)
	name := "node-v22.21.1-linux-" + nodeArch() + ".tar.xz"
	good := hex.EncodeToString(sum[:])
	shasums := good + "  " + name + "\n" + strings.Repeat("0", 64) + "  node-v22.21.1-darwin-arm64.tar.gz\n"
	r := root(t, noble)
	f := &fake{}
	s := &Stack{Root: r, Run: f, HTTP: &http.Client{Transport: rt(func(q *http.Request) (*http.Response, error) {
		switch q.URL.Path {
		case "/dist/latest-v22.x/SHASUMS256.txt":
			return resp(200, []byte(shasums)), nil
		case "/dist/latest-v22.x/" + name:
			return resp(200, tarball), nil
		}
		return resp(404, nil), nil
	})}}
	f.hook = map[string]func(Cmd, io.Writer) error{"tar": func(c Cmd, _ io.Writer) error {
		dst := c.Args[3]
		_ = os.MkdirAll(filepath.Join(dst, "bin"), 0o755)
		return os.WriteFile(filepath.Join(dst, "bin", "node"), nil, 0o755)
	}}
	if err := s.installNode(context.Background(), "22", io.Discard); err != nil {
		t.Fatal(err)
	}
	if got := s.nodeMajors(); len(got) != 1 || got[0] != "22" {
		t.Fatalf("majors %v", got)
	}
	if b, _ := os.ReadFile(filepath.Join(s.nodeDir(), "22", ".fleet-version")); strings.TrimSpace(string(b)) != "v22.21.1" {
		t.Errorf("version file %q", b)
	}
	var log strings.Builder
	if err := s.installNode(context.Background(), "22", &log); err != nil || !strings.Contains(log.String(), "up to date") {
		t.Errorf("second install: %v %s", err, log.String())
	}
	shasums = strings.Repeat("a", 64) + "  " + name + "\n"
	_ = os.Remove(filepath.Join(s.nodeDir(), "22", ".fleet-version"))
	if err := s.installNode(context.Background(), "22", io.Discard); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("bad checksum: %v", err)
	}
}

func nodeStack(t *testing.T) (*Stack, *fake, string) {
	s, f, r := nginxStack(t)
	s.SitesDir = filepath.Join(r, "var/www")
	_ = os.MkdirAll(filepath.Join(s.nodeDir(), "22", "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(s.nodeDir(), "22", "bin", "node"), nil, 0o755)
	_ = os.MkdirAll(filepath.Join(r, "etc/systemd/system"), 0o755)
	f.fail = map[string]error{"id": errors.New("no such user")}
	return s, f, r
}

func TestNodeSiteFromGit(t *testing.T) {
	s, f, r := nodeStack(t)
	var cloneEnv []string
	f.hook["runuser"] = func(c Cmd, out io.Writer) error {
		argv := strings.Join(c.Args, " ")
		switch {
		case strings.Contains(argv, " clone "):
			cloneEnv = c.Env
			return os.WriteFile(filepath.Join(c.Dir, "package.json"), []byte(`{"scripts":{"build":"tsc","start":"node dist/index.js"}}`), 0o644)
		case strings.Contains(argv, "rev-parse"):
			_, _ = io.WriteString(out, "0123456789abcdef0123456789abcdef01234567\n")
		}
		return nil
	}
	_ = os.MkdirAll(filepath.Join(r, "var/www/blog/app/.git"), 0o755)
	st, err := s.CreateSite(context.Background(), SiteArgs{User: "blog", Domain: "blog.example.com", Kind: "node",
		Node: NodeArgs{Version: "22", Repo: "https://github.com/acme/blog.git", Branch: "main", Token: "ghp_abcdefghijklmnop", Env: "API_KEY=s3cret value\nPORT=1"}}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if st.Kind != "node" || st.Node.Port < nodePorts || st.Node.Commit == "" {
		t.Fatalf("%+v %+v", st, st.Node)
	}
	calls := strings.Join(f.calls, "\n")
	for _, want := range []string{"runuser -u blog -- git -c http.extraHeader=Authorization: Basic ", "clone --depth 1 --branch main -- https://github.com/acme/blog.git .",
		"runuser -u blog -- /bin/sh -c npm install --include=dev", "runuser -u blog -- /bin/sh -c npm run build", "systemctl enable --now fleet-node-blog"} {
		if !strings.Contains(calls, want) {
			t.Errorf("no %q in\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "ghp_abcdefghijklmnop") {
		t.Error("token passed in plain text")
	}
	if !contains(cloneEnv, "GIT_TERMINAL_PROMPT=0") {
		t.Error("git may prompt")
	}
	unit, _ := os.ReadFile(filepath.Join(r, "etc/systemd/system/fleet-node-blog.service"))
	for _, want := range []string{"User=blog", "WorkingDirectory=" + filepath.Join(r, "var/www/blog") + "/app", `ExecStart=/bin/sh -c "npm start"`, "ProtectSystem=strict"} {
		if !strings.Contains(string(unit), want) {
			t.Errorf("unit lacks %q:\n%s", want, unit)
		}
	}
	env, _ := os.ReadFile(filepath.Join(r, "var/www/blog/.fleet/node.env"))
	if !strings.Contains(string(env), `API_KEY="s3cret value"`) || strings.Contains(string(env), "PORT=1\n") || !strings.Contains(string(env), "HOST=127.0.0.1") {
		t.Errorf("env file:\n%s", env)
	}
	conf, _ := os.ReadFile(filepath.Join(r, "etc/nginx/sites-available/fleet-node-blog.conf"))
	if !strings.Contains(string(conf), "proxy_pass http://127.0.0.1:"+itoa(st.Node.Port)) {
		t.Errorf("vhost:\n%s", conf)
	}
	// A failed build after a fetch goes back to the previous commit and
	// does not restart the app.
	f.calls = nil
	f.hook["runuser"] = func(c Cmd, out io.Writer) error {
		argv := strings.Join(c.Args, " ")
		switch {
		case strings.Contains(argv, "rev-parse"):
			_, _ = io.WriteString(out, "0123456789abcdef0123456789abcdef01234567\n")
		case strings.Contains(argv, "npm run build"):
			return errors.New("exit status 2")
		}
		return nil
	}
	if _, err := s.Deploy(context.Background(), "blog", "ghp_abcdefghijklmnop", io.Discard); err == nil || !strings.Contains(err.Error(), "build failed") {
		t.Fatalf("deploy: %v", err)
	}
	calls = strings.Join(f.calls, "\n")
	if !strings.Contains(calls, "fetch --depth 1 origin main") || !strings.Contains(calls, "git reset --hard 0123456789abcdef") || strings.Contains(calls, "systemctl restart") {
		t.Errorf("deploy calls:\n%s", calls)
	}
	if _, err := s.SetPHP(context.Background(), "blog", "8.3", io.Discard); err == nil {
		t.Error("PHP set on a Node site")
	}
}

func TestNodeSiteValidation(t *testing.T) {
	s, _, _ := nodeStack(t)
	for name, n := range map[string]NodeArgs{
		"no source":      {Version: "22"},
		"both":           {Version: "22", Repo: "https://x.test/a.git", Template: "payload"},
		"http repo":      {Version: "22", Repo: "http://x.test/a.git"},
		"password url":   {Version: "22", Repo: "https://u:p@x.test/a.git"},
		"ssh":            {Version: "22", Repo: "git@github.com:a/b.git"},
		"bad branch":     {Version: "22", Repo: "https://x.test/a.git", Branch: "--upload-pack=x"},
		"missing node":   {Version: "20", Repo: "https://x.test/a.git"},
		"multiline cmd":  {Version: "22", Repo: "https://x.test/a.git", Start: "npm start\nrm -rf /"},
		"bad template":   {Version: "22", Template: "wordpress"},
		"bad env":        {Version: "22", Repo: "https://x.test/a.git", Env: "not env"},
		"token injected": {Version: "22", Repo: "https://x.test/a.git", Token: "abc def ghi"},
	} {
		if _, err := s.CreateSite(context.Background(), SiteArgs{User: "blog", Domain: "blog.example.com", Kind: "node", Node: n}, io.Discard); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func itoa(n int) string {
	b := []byte{}
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
