package upgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/denny-bold/fleet-console/protocol/release"
)

type fixture struct {
	u      *Upgrader
	srv    *httptest.Server
	priv   ed25519.PrivateKey
	exe    string
	bin    []byte
	served []byte // what the server hands out (tamper to test)
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := t.TempDir()
	exe := filepath.Join(dir, "fleet-agent")
	if err := os.WriteFile(exe, []byte("old binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	f := &fixture{priv: priv, exe: exe, bin: []byte("new binary 1.6.1")}
	f.served = f.bin
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/agent/download/1.6.1/fleet-agent-linux-"+Arch() {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(f.served)
	}))
	t.Cleanup(f.srv.Close)
	f.u = &Upgrader{PubKey: base64.RawURLEncoding.EncodeToString(pub), Version: "1.6.0", StateDir: t.TempDir(), Exe: exe,
		Client: f.srv.Client(), Systemd: func() bool { return true },
		RunVersion: func(ctx context.Context, bin string) (string, error) {
			b, _ := os.ReadFile(bin)
			if !bytes.Equal(b, f.bin) {
				return "", errors.New("exec format error")
			}
			return "fleet-agent 1.6.1 license-key-embedded: true\n", nil
		}}
	return f
}

func (f *fixture) request(t *testing.T, version string, key ed25519.PrivateKey) Request {
	t.Helper()
	sum := sha256.Sum256(f.bin)
	m := release.Manifest{Product: "fleet-agent", Version: version, Released: "2026-11-28", Files: []release.File{
		{OS: runtime.GOOS, Arch: Arch(), Name: "fleet-agent-linux-" + Arch(), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(f.bin))},
	}}
	raw, _ := m.Marshal()
	r, err := Parse(map[string]string{"manifest": base64.StdEncoding.EncodeToString(raw), "signature": release.Sign(key, raw), "url": f.srv.URL + "/"})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestApplySwapsAndKeepsPrevious(t *testing.T) {
	f := newFixture(t)
	var log bytes.Buffer
	res, err := f.u.Apply(context.Background(), f.request(t, "1.6.1", f.priv), &log)
	if err != nil {
		t.Fatal(err, log.String())
	}
	if res.From != "1.6.0" || res.To != "1.6.1" {
		t.Fatalf("result %+v", res)
	}
	if b, _ := os.ReadFile(f.exe); string(b) != "new binary 1.6.1" {
		t.Fatalf("exe = %q", b)
	}
	if b, _ := os.ReadFile(f.exe + ".prev"); string(b) != "old binary" {
		t.Fatalf("prev = %q", b)
	}
	st, _ := os.Stat(f.exe)
	if st.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", st.Mode())
	}
	if !strings.Contains(log.String(), "sha256 matches") {
		t.Fatalf("log: %s", log.String())
	}
	// No stray temp files next to the binary.
	ents, _ := os.ReadDir(filepath.Dir(f.exe))
	if len(ents) != 2 {
		t.Fatalf("dir has %d entries", len(ents))
	}
}

func TestApplyRefuses(t *testing.T) {
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	cases := map[string]func(f *fixture) (Request, string){
		"wrong key": func(f *fixture) (Request, string) { return f.request(t, "1.6.1", other), "bad_signature" },
		"not newer": func(f *fixture) (Request, string) { return f.request(t, "1.6.0", f.priv), "not_newer" },
		"older":     func(f *fixture) (Request, string) { return f.request(t, "1.5.9", f.priv), "not_newer" },
		"tampered": func(f *fixture) (Request, string) {
			f.served = []byte("evil binary 1.6.1")
			return f.request(t, "1.6.1", f.priv), "bad_hash"
		},
		"no systemd": func(f *fixture) (Request, string) {
			f.u.Systemd = func() bool { return false }
			return f.request(t, "1.6.1", f.priv), "no_systemd"
		},
		"no key": func(f *fixture) (Request, string) { f.u.PubKey = ""; return f.request(t, "1.6.1", f.priv), "no_key" },
		"won't start": func(f *fixture) (Request, string) {
			f.u.RunVersion = func(context.Context, string) (string, error) { return "", errors.New("exec format error") }
			return f.request(t, "1.6.1", f.priv), "wont_start"
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			r, want := mk(f)
			_, err := f.u.Apply(context.Background(), r, io.Discard)
			if code(err) != want {
				t.Fatalf("got %v (%s), want %s", err, code(err), want)
			}
			if b, _ := os.ReadFile(f.exe); string(b) != "old binary" {
				t.Fatalf("binary changed: %q", b)
			}
			if _, err := os.Stat(f.u.markerPath()); err == nil {
				t.Fatal("marker written on refusal")
			}
			if ents, _ := os.ReadDir(filepath.Dir(f.exe)); len(ents) != 1 {
				t.Fatalf("dir has %d entries", len(ents))
			}
		})
	}
}

func TestForceAllowsSameVersion(t *testing.T) {
	f := newFixture(t)
	f.u.Version = "1.6.1"
	r := f.request(t, "1.6.1", f.priv)
	r.Force = true
	if _, err := f.u.Apply(context.Background(), r, io.Discard); err != nil {
		t.Fatal(err)
	}
}

func TestStartupRollsBackAfterRepeatedStarts(t *testing.T) {
	f := newFixture(t)
	if _, err := f.u.Apply(context.Background(), f.request(t, "1.6.1", f.priv), io.Discard); err != nil {
		t.Fatal(err)
	}
	next := &Upgrader{Version: "1.6.1", StateDir: f.u.StateDir}
	for i := 1; i <= MaxStarts; i++ {
		pending, rolled, err := next.Startup()
		if err != nil || !pending || rolled {
			t.Fatalf("start %d: pending=%v rolled=%v err=%v", i, pending, rolled, err)
		}
	}
	_, rolled, err := next.Startup()
	if err != nil || !rolled {
		t.Fatalf("expected rollback, rolled=%v err=%v", rolled, err)
	}
	if b, _ := os.ReadFile(f.exe); string(b) != "old binary" {
		t.Fatalf("exe = %q", b)
	}
	if _, err := os.Stat(filepath.Join(f.u.StateDir, "upgrade-rolled-back.txt")); err != nil {
		t.Fatal("no rollback note")
	}
	// The old agent starting afterwards ignores nothing and finds no marker.
	if p, r, err := (&Upgrader{Version: "1.6.0", StateDir: f.u.StateDir}).Startup(); p || r || err != nil {
		t.Fatalf("old agent: %v %v %v", p, r, err)
	}
}

func TestConfirmedKeepsTheUpgrade(t *testing.T) {
	f := newFixture(t)
	if _, err := f.u.Apply(context.Background(), f.request(t, "1.6.1", f.priv), io.Discard); err != nil {
		t.Fatal(err)
	}
	next := &Upgrader{Version: "1.6.1", StateDir: f.u.StateDir}
	if p, _, _ := next.Startup(); !p {
		t.Fatal("expected pending")
	}
	next.Confirmed()
	if next.Pending() {
		t.Fatal("still pending after confirm")
	}
	if p, r, _ := next.Startup(); p || r {
		t.Fatal("marker survived confirm")
	}
}

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.6.1", "1.6.0", 1}, {"1.6.0", "1.6.0", 0}, {"1.10.0", "1.9.9", 1}, {"2.0.0", "10.0.0", -1},
		{"1.6.1-rc1", "1.6.1", -1}, {"1.6.1", "1.6.1-rc1", 1}, {"1.6.1", "dev", 1},
	} {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%s,%s)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestParse(t *testing.T) {
	for _, a := range []map[string]string{
		{"manifest": "!!", "signature": "x", "url": "https://c"},
		{"manifest": "e30=", "signature": "x", "url": "ftp://c"},
		{"manifest": "e30=", "signature": "", "url": "https://c"},
	} {
		if _, err := Parse(a); err == nil {
			t.Errorf("accepted %v", a)
		}
	}
}
