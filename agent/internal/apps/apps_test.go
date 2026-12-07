package apps

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denny-bold/fleet-console/protocol/catalog"
)

type fakeRunner struct {
	mu    sync.Mutex
	calls [][]string
	fail  func(args []string) error
	say   func(args []string) string // printed before fail runs
	ps    string
}

func (f *fakeRunner) Run(_ context.Context, _ string, out io.Writer, name string, args ...string) error {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{name}, args...))
	f.mu.Unlock()
	if f.say != nil {
		_, _ = io.WriteString(out, f.say(args))
	}
	if f.fail != nil {
		if err := f.fail(args); err != nil {
			return err
		}
	}
	if len(args) > 0 && contains(args, "ps") {
		_, _ = io.WriteString(out, f.ps)
	}
	return nil
}

func (f *fakeRunner) joined() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var b strings.Builder
	for _, c := range f.calls {
		b.WriteString(strings.Join(c, " ") + "\n")
	}
	return b.String()
}

func recipe(t *testing.T, key ed25519.PrivateKey, mut func(*catalog.Recipe)) ([]byte, string) {
	r := &catalog.Recipe{
		ID: "demo", Name: "Demo", Version: "1.0", Category: "developer", Summary: "s", Website: "https://x", License: "MIT", Badge: "open",
		Web:     &catalog.Web{Service: "app", Port: 80},
		Inputs:  []catalog.Input{{Key: "ADMIN_EMAIL", Label: "Admin email", Type: "email", Required: true}},
		Secrets: []catalog.Secret{{Key: "DB_PASSWORD"}},
		Dirs:    []catalog.Dir{{Path: "data"}},
		Files:   []catalog.File{{Path: "conf/app.ini", Content: "pw=${DB_PASSWORD}\nurl=${APP_URL}\n", Template: true}},
		Hooks:   catalog.Hooks{AfterUp: []catalog.Hook{{Via: "exec", Run: []string{"app", "setup", "--email=${ADMIN_EMAIL}"}, Retries: 3, DelayS: 1}}},
		Compose: "services:\n  app:\n    image: nginx:1.27\n    ports: [\"127.0.0.1:${APP_PORT}:80\"]\n    environment: {PW: ${DB_PASSWORD}}\n    volumes: [./data:/data]\n",
		Images:  []string{"nginx:1.27"},
	}
	if mut != nil {
		mut(r)
	}
	raw, _ := r.JSON()
	return raw, base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, append([]byte(catalog.RecipeContext), raw...)))
}

func manager(t *testing.T) (*Manager, *fakeRunner, ed25519.PrivateKey) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	f := &fakeRunner{}
	return &Manager{Dir: t.TempDir(), Pub: pub, Run: f, Wait: time.Millisecond}, f, key
}

func TestInstallWritesTheAppAndRunsIt(t *testing.T) {
	m, f, key := manager(t)
	raw, sig := recipe(t, key, nil)
	st, err := m.Install(context.Background(), InstallArgs{Instance: "demo-one", Recipe: raw, Sig: sig,
		Env: map[string]string{"ADMIN_EMAIL": "a@b.test", "DB_PASSWORD": "s3cretS3cret"}, PublicIP: "203.0.113.5"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if st.Port < PortMin || st.App != "demo" || !st.Web {
		t.Fatalf("%+v", st)
	}
	dir := filepath.Join(m.Dir, "demo-one")
	env, _ := os.ReadFile(filepath.Join(dir, ".env"))
	for _, want := range []string{"DB_PASSWORD='s3cretS3cret'", "APP_URL='http://127.0.0.1:", "APP_PUBLIC_IP='203.0.113.5'", "APP_NAME='demo-one'", "APP_SCHEME='http'"} {
		if !strings.Contains(string(env), want) {
			t.Errorf(".env lacks %s:\n%s", want, env)
		}
	}
	if fi, _ := os.Stat(filepath.Join(dir, ".env")); fi.Mode().Perm() != 0o600 {
		t.Errorf(".env mode %v", fi.Mode().Perm())
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "conf/app.ini")); !strings.HasPrefix(string(b), "pw=s3cretS3cret\nurl=http://127.0.0.1:") {
		t.Errorf("template: %q", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "data")); err != nil {
		t.Error("data dir missing")
	}
	calls := f.joined()
	for _, want := range []string{"compose version", "-p fleet-demo-one", " pull --quiet", " up -d --remove-orphans", " exec -T app setup --email=a@b.test"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in\n%s", want, calls)
		}
	}
	if _, err := m.Install(context.Background(), InstallArgs{Instance: "demo-one", Recipe: raw, Sig: sig, Env: map[string]string{"ADMIN_EMAIL": "a@b.test", "DB_PASSWORD": "s3cretS3cret"}}, io.Discard); !errors.Is(err, ErrExists) {
		t.Fatalf("second install: %v", err)
	}
}

func TestInstallRefusesBadRecipesAndValues(t *testing.T) {
	m, _, key := manager(t)
	raw, sig := recipe(t, key, nil)
	env := map[string]string{"ADMIN_EMAIL": "a@b.test", "DB_PASSWORD": "s3cretS3cret"}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	_, badSig := recipe(t, other, nil)
	cases := map[string]InstallArgs{
		"signed by someone else": {Instance: "x1", Recipe: raw, Sig: badSig, Env: env},
		"tampered":               {Instance: "x2", Recipe: []byte(strings.Replace(string(raw), "nginx:1.27", "evil:1", 1)), Sig: sig, Env: env},
		"quote in value":         {Instance: "x3", Recipe: raw, Sig: sig, Env: map[string]string{"ADMIN_EMAIL": "a'b@c.test", "DB_PASSWORD": "s3cretS3cret"}},
		"newline in value":       {Instance: "x4", Recipe: raw, Sig: sig, Env: map[string]string{"ADMIN_EMAIL": "a@b.test\nX=1", "DB_PASSWORD": "s3cretS3cret"}},
		"unknown value":          {Instance: "x5", Recipe: raw, Sig: sig, Env: map[string]string{"ADMIN_EMAIL": "a@b.test", "DB_PASSWORD": "s3cretS3cret", "LD_PRELOAD": "/x"}},
		"missing secret":         {Instance: "x6", Recipe: raw, Sig: sig, Env: map[string]string{"ADMIN_EMAIL": "a@b.test"}},
		"missing required input": {Instance: "x7", Recipe: raw, Sig: sig, Env: map[string]string{"DB_PASSWORD": "s3cretS3cret"}},
		"bad instance":           {Instance: "../etc", Recipe: raw, Sig: sig, Env: env},
		"bad domain":             {Instance: "x8", Recipe: raw, Sig: sig, Env: env, Domain: "a b.test"},
		"domain without caddy":   {Instance: "x9", Recipe: raw, Sig: sig, Env: env, Domain: "app.example.test"},
	}
	for name, a := range cases {
		if _, err := m.Install(context.Background(), a, io.Discard); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(filepath.Join(m.Dir, a.Instance)); err == nil && a.Instance != "../etc" {
			t.Errorf("%s: left a folder behind", name)
		}
	}
	unsigned := &Manager{Dir: t.TempDir(), Run: &fakeRunner{}, Wait: time.Millisecond}
	if _, err := unsigned.Install(context.Background(), InstallArgs{Instance: "y1", Recipe: raw, Sig: sig, Env: env}, io.Discard); err == nil || !strings.Contains(err.Error(), "no vendor key") {
		t.Fatalf("agent without a vendor key: %v", err)
	}
	unsigned.Dev = true
	if _, err := unsigned.Install(context.Background(), InstallArgs{Instance: "y1", Recipe: raw, Sig: "", Env: env}, io.Discard); err != nil {
		t.Fatalf("dev_mode: %v", err)
	}
}

func TestFailedInstallCleansUpAndHooksRetry(t *testing.T) {
	m, f, key := manager(t)
	raw, sig := recipe(t, key, nil)
	tries := 0
	f.fail = func(args []string) error {
		if contains(args, "setup") {
			tries++
			return errors.New("not ready")
		}
		return nil
	}
	_, err := m.Install(context.Background(), InstallArgs{Instance: "demo-two", Recipe: raw, Sig: sig, Env: map[string]string{"ADMIN_EMAIL": "a@b.test", "DB_PASSWORD": "s3cretS3cret"}}, io.Discard)
	if err == nil || tries != 3 {
		t.Fatalf("err %v after %d tries", err, tries)
	}
	if _, err := os.Stat(filepath.Join(m.Dir, "demo-two")); err == nil {
		t.Fatal("folder left behind")
	}
	if !strings.Contains(f.joined(), " down --remove-orphans") {
		t.Fatal("containers not removed")
	}
}

func TestInstallFailsWhenAContainerKeepsRestarting(t *testing.T) {
	m, f, key := manager(t)
	raw, sig := recipe(t, key, nil)
	f.ps = `{"Service":"app","State":"restarting","Status":"Restarting (1) 3 seconds ago"}` + "\n" + `{"Service":"init","State":"exited","Status":"Exited (0) 1 minute ago"}`
	var log strings.Builder
	_, err := m.Install(context.Background(), InstallArgs{Instance: "crashy", Recipe: raw, Sig: sig, Env: map[string]string{"ADMIN_EMAIL": "a@b.test", "DB_PASSWORD": "s3cretS3cret"}}, &log)
	if err == nil || !strings.Contains(err.Error(), "app is restarting (1) 3 seconds ago") || strings.Contains(err.Error(), "init") {
		t.Fatalf("err %v", err)
	}
	if !strings.Contains(f.joined(), " logs --no-color --tail 25") || !strings.Contains(log.String(), "cleaning up") {
		t.Fatalf("no logs or cleanup:\n%s", log.String())
	}
	if _, err := os.Stat(filepath.Join(m.Dir, "crashy")); err == nil {
		t.Fatal("folder left behind")
	}
}

func TestPullRetriesWhenRateLimited(t *testing.T) {
	m, f, key := manager(t)
	m.PullWait = func(int) time.Duration { return time.Millisecond }
	raw, sig := recipe(t, key, nil)
	env := map[string]string{"ADMIN_EMAIL": "a@b.test", "DB_PASSWORD": "s3cretS3cret"}
	pulls := 0
	limited := 2
	f.say = func(args []string) string {
		if contains(args, "pull") && pulls < limited {
			return "toomanyrequests: You have reached your unauthenticated pull rate limit\n"
		}
		return ""
	}
	f.fail = func(args []string) error {
		if contains(args, "pull") {
			pulls++
			if pulls <= limited {
				return errors.New("exit status 1")
			}
		}
		return nil
	}
	var log strings.Builder
	if _, err := m.Install(context.Background(), InstallArgs{Instance: "limited", Recipe: raw, Sig: sig, Env: env}, &log); err != nil {
		t.Fatalf("install after two rate limits: %v", err)
	}
	if pulls != 3 || !strings.Contains(log.String(), "rate-limiting pulls; trying again") {
		t.Fatalf("pulls %d, log %s", pulls, log.String())
	}

	pulls, limited = 0, 99
	_, err := m.Install(context.Background(), InstallArgs{Instance: "limited-two", Recipe: raw, Sig: sig, Env: env}, io.Discard)
	if !errors.Is(err, ErrRateLimited) || pulls != 4 {
		t.Fatalf("err %v after %d pulls", err, pulls)
	}

	// Rate-limited, but the images are already on the server: go on with them.
	pulls = 0
	say := f.say
	f.say = func(args []string) string {
		if contains(args, "config") && contains(args, "--images") {
			return "example/app:1\n"
		}
		return say(args)
	}
	log.Reset()
	if _, err := m.Install(context.Background(), InstallArgs{Instance: "limited-local", Recipe: raw, Sig: sig, Env: env}, &log); err != nil || !strings.Contains(log.String(), "Using the images already on this server") {
		t.Fatalf("local images: %v\n%s", err, log.String())
	}
	f.say = say

	// Other pull failures are not retried.
	pulls, limited = 0, 0
	f.fail = func(args []string) error {
		if contains(args, "pull") {
			pulls++
			return errors.New("manifest unknown")
		}
		return nil
	}
	if _, err := m.Install(context.Background(), InstallArgs{Instance: "limited-three", Recipe: raw, Sig: sig, Env: env}, io.Discard); err == nil || pulls != 1 {
		t.Fatalf("err %v after %d pulls", err, pulls)
	}
}

func TestUninstallKeepsDataWhenAsked(t *testing.T) {
	m, _, key := manager(t)
	raw, sig := recipe(t, key, nil)
	env := map[string]string{"ADMIN_EMAIL": "a@b.test", "DB_PASSWORD": "s3cretS3cret"}
	if _, err := m.Install(context.Background(), InstallArgs{Instance: "keep", Recipe: raw, Sig: sig, Env: env}, io.Discard); err != nil {
		t.Fatal(err)
	}
	kept, err := m.Uninstall(context.Background(), "keep", true, io.Discard)
	if err != nil || !strings.Contains(kept, filepath.Join(".removed", "keep-")) {
		t.Fatalf("%q %v", kept, err)
	}
	if _, err := os.Stat(filepath.Join(kept, ".env")); err != nil {
		t.Fatal("data not kept")
	}
	if _, err := m.Install(context.Background(), InstallArgs{Instance: "gone", Recipe: raw, Sig: sig, Env: env}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Uninstall(context.Background(), "gone", false, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(m.Dir, "gone")); err == nil {
		t.Fatal("not deleted")
	}
	if _, err := m.Uninstall(context.Background(), "nope", false, io.Discard); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestUpdateKeepsValuesAndRefusesOtherApps(t *testing.T) {
	m, f, key := manager(t)
	raw, sig := recipe(t, key, nil)
	if _, err := m.Install(context.Background(), InstallArgs{Instance: "up", Recipe: raw, Sig: sig, Env: map[string]string{"ADMIN_EMAIL": "a@b.test", "DB_PASSWORD": "s3cretS3cret"}}, io.Discard); err != nil {
		t.Fatal(err)
	}
	raw2, sig2 := recipe(t, key, func(r *catalog.Recipe) {
		r.Version = "2.0"
		r.Secrets = append(r.Secrets, catalog.Secret{Key: "NEW_KEY"})
	})
	st, err := m.Update(context.Background(), "up", raw2, sig2, map[string]string{"NEW_KEY": "newnewnewnew", "DB_PASSWORD": "changedchanged"}, false, io.Discard)
	if err != nil || st.Version != "2.0" {
		t.Fatalf("%+v %v", st, err)
	}
	env, _ := os.ReadFile(filepath.Join(m.Dir, "up", ".env"))
	if !strings.Contains(string(env), "DB_PASSWORD='s3cretS3cret'") || !strings.Contains(string(env), "NEW_KEY='newnewnewnew'") {
		t.Fatalf("existing values must stay, new ones added:\n%s", env)
	}
	if strings.Count(f.joined(), "setup") != 1 {
		t.Fatal("install hooks must not run on update")
	}
	other, osig := recipe(t, key, func(r *catalog.Recipe) { r.ID = "other" })
	if _, err := m.Update(context.Background(), "up", other, osig, nil, false, io.Discard); err == nil {
		t.Fatal("updated to another app")
	}
}

func TestStatusParsesCompose(t *testing.T) {
	for name, in := range map[string]string{
		"lines": `{"Service":"app","State":"running","Health":"healthy","Status":"Up 2 minutes"}` + "\n" + `{"Service":"db","State":"exited","Status":"Exited (1)"}`,
		"array": `[{"Service":"app","State":"running","Status":"Up"},{"Service":"db","State":"exited","Status":"Exited"}]`,
	} {
		c := parsePS([]byte(in))
		if len(c) != 2 || c[0].Service != "app" || c[0].State != "running" || c[1].State != "exited" {
			t.Errorf("%s: %+v", name, c)
		}
	}
	m, f, key := manager(t)
	raw, sig := recipe(t, key, nil)
	_, _ = m.Install(context.Background(), InstallArgs{Instance: "st", Recipe: raw, Sig: sig, Env: map[string]string{"ADMIN_EMAIL": "a@b.test", "DB_PASSWORD": "s3cretS3cret"}}, io.Discard)
	f.ps = `{"Service":"app","State":"running","Status":"Up"}`
	st, _ := m.Status(context.Background(), "")
	if len(st) != 1 || st[0].Status != "running" || st[0].DiskBytes == 0 {
		t.Fatalf("%+v", st)
	}
}

func TestFragment(t *testing.T) {
	got := string(fragment("db.example.test", 20001, "$2b$10$abc", "v2.10.2"))
	if !strings.Contains(got, "db.example.test {") || !strings.Contains(got, "basic_auth {\n\t\tfleet $2b$10$abc") || !strings.Contains(got, "reverse_proxy 127.0.0.1:20001") {
		t.Fatal(got)
	}
	if !strings.Contains(string(fragment("a.test", 1, "h", "v2.6.2")), "basicauth {") {
		t.Fatal("Caddy before 2.8 spells it basicauth")
	}
	if strings.Contains(string(fragment("a.test", 1, "", "v2.10.0")), "basic") {
		t.Fatal("no auth unless asked")
	}
}

func TestElevatedRecipeNeedsConsent(t *testing.T) {
	m, f, key := manager(t)
	raw, sig := recipe(t, key, func(r *catalog.Recipe) {
		r.Elevated = []catalog.Elevation{{Kind: "docker-socket", Why: "reads container logs"}}
		r.Compose = strings.Replace(r.Compose, "[./data:/data]", "[./data:/data, /var/run/docker.sock:/var/run/docker.sock:ro]", 1)
	})
	env := map[string]string{"ADMIN_EMAIL": "a@b.test", "DB_PASSWORD": "s3cretS3cret"}
	if _, err := m.Install(context.Background(), InstallArgs{Instance: "logs", Recipe: raw, Sig: sig, Env: env}, io.Discard); !errors.Is(err, ErrNeedsConsent) {
		t.Fatalf("installed without consent: %v", err)
	}
	if strings.Contains(f.joined(), " up ") {
		t.Fatal("containers started without consent")
	}
	if _, err := m.Install(context.Background(), InstallArgs{Instance: "logs", Recipe: raw, Sig: sig, Env: env, Elevated: true}, io.Discard); err != nil {
		t.Fatalf("with consent: %v", err)
	}
	if _, err := m.Update(context.Background(), "logs", raw, sig, nil, false, io.Discard); !errors.Is(err, ErrNeedsConsent) {
		t.Fatalf("updated without consent: %v", err)
	}
}

func TestLocalServiceWithoutWebGetsAPort(t *testing.T) {
	m, _, key := manager(t)
	raw, sig := recipe(t, key, func(r *catalog.Recipe) {
		r.Web = nil
		r.Hooks = catalog.Hooks{}
		r.Compose = "services:\n  db:\n    image: postgres:17.12\n    ports: [\"127.0.0.1:${APP_PORT}:5432\"]\n    environment: {PW: ${DB_PASSWORD}}\n    volumes: [./data:/data]\n"
	})
	st, err := m.Install(context.Background(), InstallArgs{Instance: "pg", Recipe: raw, Sig: sig, Env: map[string]string{"ADMIN_EMAIL": "a@b.test", "DB_PASSWORD": "s3cretS3cret"}}, io.Discard)
	if err != nil || st.Port < PortMin {
		t.Fatalf("port %+v %v", st, err)
	}
}
