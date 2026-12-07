package wordpress

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/rtcheck"
)

func TestRestoreTestLeavesTheSiteAlone(t *testing.T) {
	rtcheck.LookPath = func(n string) (string, error) { return n, nil }
	root := t.TempDir()
	path := filepath.Join(root, "www", "shop.example.com")
	site(t, path)
	fx := &fakeExec{}
	var created, dropped bool
	w := &WP{BackupDir: filepath.Join(root, "backups"), OwnerOf: func(string) string { return "shop" }, Now: func() time.Time { return time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC) }}
	w.Exec = func(ctx context.Context, o ExecOpts, name string, args ...string) ([]byte, error) {
		line := strings.Join(args, " ")
		if (name == "mariadb" || name == "mysql") && o.Stdin == nil {
			switch {
			case strings.Contains(line, "CREATE DATABASE"):
				created = true
			case strings.Contains(line, "DROP DATABASE"):
				dropped = true
			case strings.Contains(line, "information_schema"):
				return []byte("1\n"), nil
			}
			return nil, nil
		}
		return fx.run(ctx, o, name, args...)
	}
	if _, err := w.MakeBackup(context.Background(), path, "nightly", 3, io.Discard); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path + "/index.php")
	r, err := w.RestoreTest(context.Background(), path, "", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	levels := map[string]string{}
	for _, c := range r.Checks {
		levels[c.Name] = c.Level
	}
	if levels["unpacks"] != "ok" || levels["WordPress files"] != "ok" || levels["wp-content"] != "ok" || levels["database loads"] != "ok" || levels["database complete"] != "warn" {
		t.Fatalf("%+v", r.Checks)
	}
	if !created || !dropped || !strings.Contains(fx.loaded, "CREATE TABLE wp_posts") || r.Failed() || !r.Cleaned || r.Files == 0 || r.BackupTime == 0 {
		t.Fatalf("created %v dropped %v loaded %q %+v", created, dropped, fx.loaded, r)
	}
	if after, _ := os.ReadFile(path + "/index.php"); string(after) != string(before) {
		t.Fatal("the live site changed")
	}
	if left, _ := filepath.Glob(filepath.Join(w.siteBackups(path), ".restore-test-*")); len(left) != 0 {
		t.Fatal(left)
	}
	if _, err := w.RestoreTest(context.Background(), path, "20990101-000000-x.tar.gz", io.Discard); err == nil {
		t.Fatal("unknown backup accepted")
	}
}
