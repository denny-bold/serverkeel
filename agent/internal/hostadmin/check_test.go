package hostadmin

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestChecksBeforeAndAfter(t *testing.T) {
	dir := t.TempDir()
	var calls []string
	f := &Files{Check: Checker{
		Look: func(string) bool { return true },
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			switch name {
			case "php":
				b, _ := os.ReadFile(args[1])
				if strings.Contains(string(b), "syntax error") {
					return []byte("PHP Parse error: syntax error, unexpected end of file in " + args[1] + " on line 3"), errors.New("exit 255")
				}
				return []byte("No syntax errors detected"), nil
			}
			return nil, nil
		},
	}}
	// before: php -l on the new content, old file untouched
	p := filepath.Join(dir, "index.php")
	os.WriteFile(p, []byte("<?php echo 1;"), 0o644)
	_, err := f.WriteChecked(context.Background(), p, []byte("<?php syntax error"), "replace", "", 0, true)
	if !errors.Is(err, ErrCheck) || !strings.Contains(err.Error(), "line 3") || !strings.Contains(err.Error(), "php -l") || strings.Contains(err.Error(), dir) {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "<?php echo 1;" {
		t.Fatal(string(b))
	}
	if _, err := f.WriteChecked(context.Background(), p, []byte("<?php echo 2;"), "replace", "", 0, true); err != nil {
		t.Fatal(err)
	}
	// JSON and YAML need no tools
	j := filepath.Join(dir, "a.json")
	if _, err := f.WriteChecked(context.Background(), j, []byte("{\n\"a\": 1,\n}"), "create", "", 0, true); !errors.Is(err, ErrCheck) || !strings.Contains(err.Error(), "line 3") {
		t.Fatal(err)
	}
	if _, err := os.Stat(j); !os.IsNotExist(err) {
		t.Fatal("created a bad file")
	}
	y := filepath.Join(dir, "c.yaml")
	if _, err := f.WriteChecked(context.Background(), y, []byte("a: 1\n---\nb: [2\n"), "create", "", 0, true); !errors.Is(err, ErrCheck) {
		t.Fatal(err)
	}
	if _, err := f.WriteChecked(context.Background(), y, []byte("a: 1\n---\nb: [2]\n"), "create", "", 0, true); err != nil {
		t.Fatal(err)
	}
	// check off: anything goes
	if _, err := f.WriteChecked(context.Background(), j, []byte("not json"), "create", "", 0, false); err != nil {
		t.Fatal(err)
	}
	// after: whole-config test with the old file put back
	if c := f.Check.For("/etc/nginx/sites-enabled/x"); c == nil || c.After == nil || c.Name != "nginx -t" {
		t.Fatal(c)
	}
	n := filepath.Join(dir, "site.conf")
	os.WriteFile(n, []byte("server { listen 80; }"), 0o640)
	if err := writeAfterTest(t, n); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ path, name string }{{"/etc/sudoers.d/deploy", "visudo -c"}, {"/srv/Caddyfile", "caddy validate"}, {"/etc/systemd/system/app.service", "systemd-analyze verify"}, {"/etc/ssh/sshd_config", "sshd -t"}, {"/etc/apache2/sites-available/a.conf", "apache2ctl configtest"}} {
		if got := f.Check.For(c.path); got == nil || got.Name != c.name {
			t.Fatal(c.path, got)
		}
	}
	if f.Check.For("/srv/readme.txt") != nil {
		t.Fatal("txt has no check")
	}
	if len(calls) == 0 {
		t.Fatal("no tool ran")
	}
}

// writeAfterTest drives the After hook (normally only for /etc/nginx and Apache) on a temp path.
func writeAfterTest(t *testing.T, p string) error {
	t.Helper()
	failing := Checker{Look: func(string) bool { return true }, Run: func(context.Context, string, ...string) ([]byte, error) {
		return []byte("nginx: [emerg] unexpected }"), errors.New("exit 1")
	}}
	orig := checkOverride
	checkOverride = func(string) *Check { return &Check{Name: "nginx -t", After: failing.whole("nginx", "-t")} }
	defer func() { checkOverride = orig }()
	f := &Files{}
	_, err := f.WriteChecked(context.Background(), p, []byte("server { broken"), "replace", "", 0, true)
	if !errors.Is(err, ErrCheck) || !strings.Contains(err.Error(), "old file was put back") {
		t.Fatalf("%v", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "server { listen 80; }" {
		t.Fatalf("not restored: %q", b)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v", fi.Mode())
	}
	return nil
}
