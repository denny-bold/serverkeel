package wordpress

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func put(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// site makes a small WordPress tree under dir.
func site(t *testing.T, dir string) {
	put(t, dir+"/wp-includes/version.php", "<?php\n$wp_version = '6.5.2';\n")
	put(t, dir+"/wp-config.php", "<?php\ndefine( 'DB_NAME', 'shop_wp' );\ndefine('DB_USER', 'shop');\ndefine('DB_PASSWORD', 'p\\'w\"1');\ndefine('DB_HOST', 'localhost:3307');\ndefine('WP_DEBUG', true);\n$table_prefix = 'wp_';\n")
	put(t, dir+"/wp-content/plugins/akismet/akismet.php", "<?php\n/**\n * Plugin Name: Akismet Anti-spam\n * Version: 5.3\n */\n")
	put(t, dir+"/wp-content/plugins/akismet/class.php", "<?php // no header\n")
	put(t, dir+"/wp-content/plugins/hello.php", "<?php\n/*\nPlugin Name: Hello Dolly\nVersion: 1.7.2\n*/\n")
	put(t, dir+"/wp-content/plugins/index.php", "<?php // Silence\n")
	put(t, dir+"/wp-content/themes/twentytwentyfour/style.css", "/*\nTheme Name: Twenty Twenty-Four\nVersion: 1.1\n*/\n")
	put(t, dir+"/wp-content/cache/big.bin", strings.Repeat("c", 1000))
	put(t, dir+"/index.php", "<?php // v1\n")
}

func TestFindAndRead(t *testing.T) {
	root := t.TempDir()
	a := filepath.Join(root, "vhosts", "shop.example.com", "httpdocs")
	site(t, a)
	// One folder up holds the config for this one.
	b := filepath.Join(root, "u2", "public_html")
	put(t, b+"/wp-includes/version.php", "<?php $wp_version = '6.4';")
	put(t, filepath.Join(root, "u2", "wp-config.php"), "<?php define('WP_HOME', 'https://blog.example.net/'); define('MULTISITE', true);")
	// Not sites.
	put(t, filepath.Join(root, "x", "node_modules", "wp", "wp-includes", "version.php"), "")
	put(t, filepath.Join(root, "x", "node_modules", "wp", "wp-config.php"), "")
	put(t, filepath.Join(root, "y", "wp-includes", "version.php"), "")

	w := &WP{Roots: []string{root}, OwnerOf: func(string) string { return "shop" }}
	found := w.Find(10)
	if len(found) != 2 || found[0] != b || found[1] != a {
		t.Fatalf("%v", found)
	}
	s := w.Read(a)
	if s.Version != "6.5.2" || s.URL != "https://shop.example.com" || s.DBName != "shop_wp" || !s.Debug || s.Owner != "shop" {
		t.Fatalf("%+v", s)
	}
	if len(s.Plugins) != 2 || s.Plugins[0].Slug != "akismet" || s.Plugins[0].Version != "5.3" || s.Plugins[1].Slug != "hello" || s.Plugins[1].Name != "Hello Dolly" {
		t.Fatalf("%+v", s.Plugins)
	}
	if len(s.Themes) != 1 || s.Themes[0].Version != "1.1" {
		t.Fatalf("%+v", s.Themes)
	}
	s2 := w.Read(b)
	if s2.URL != "https://blog.example.net" || !s2.Multisite || s2.Version != "6.4" {
		t.Fatalf("%+v", s2)
	}
	c := readConfig(a)
	if c.DBPassword != `p'w"1` || c.DBHost != "localhost:3307" {
		t.Fatalf("%+v", c)
	}
	if _, err := checkPath(a + "/../x"); err == nil {
		t.Fatal("unclean path accepted")
	}
}

// fakeExec runs tar for real and plays the database tools and WP-CLI.
type fakeExec struct {
	mu      bytes.Buffer
	cli     func(args []string, o ExecOpts) ([]byte, error)
	loaded  string
	cnf     string
	cliArgs [][]string
}

func (f *fakeExec) run(ctx context.Context, o ExecOpts, name string, args ...string) ([]byte, error) {
	switch filepath.Base(name) {
	case "tar":
		cmd := exec.CommandContext(ctx, "tar", args...)
		out, err := cmd.CombinedOutput()
		return out, err
	case "mysqldump", "mariadb-dump":
		b, _ := os.ReadFile(strings.TrimPrefix(args[0], "--defaults-extra-file="))
		f.cnf = string(b)
		_, _ = io.WriteString(o.Stdout, "-- dump of "+args[len(args)-1]+"\nCREATE TABLE wp_posts (id int);\n")
		return nil, nil
	case "mysql", "mariadb":
		b, _ := io.ReadAll(o.Stdin)
		f.loaded = string(b)
		return nil, nil
	case "runuser":
		i := 0
		for i < len(args) && !strings.HasPrefix(args[i], "--skip-themes") {
			i++
		}
		rest := args[i+1:]
		f.cliArgs = append(f.cliArgs, rest)
		if f.cli != nil {
			return f.cli(rest, o)
		}
		return nil, nil
	}
	return nil, nil
}

func pinFakeCLI(t *testing.T, dir string) {
	t.Helper()
	body := []byte("<?php // fake wp-cli")
	sum := sha512.Sum512(body)
	old, oldURL := cliSHA512, cliURL
	cliSHA512 = hex.EncodeToString(sum[:])
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	cliURL = srv.URL + "/wp-cli.phar"
	t.Cleanup(func() { cliSHA512, cliURL = old, oldURL; srv.Close() })
	_ = dir
}

func TestBackupRestoreAndRetention(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "www", "shop.example.com")
	site(t, path)
	fx := &fakeExec{}
	n := 0
	w := &WP{BackupDir: filepath.Join(root, "backups"), Exec: fx.run, OwnerOf: func(string) string { return "shop" },
		Now: func() time.Time { n++; return time.Date(2026, 11, 30, 10, 0, n, 0, time.UTC) }}
	var log bytes.Buffer
	b, err := w.MakeBackup(context.Background(), path, "manual", 2, &log)
	if err != nil {
		t.Fatal(err, log.String())
	}
	if !strings.Contains(fx.cnf, `password="p'w\"1"`) || !strings.Contains(fx.cnf, "port=3307") || !strings.Contains(fx.cnf, `host="localhost"`) {
		t.Fatal(fx.cnf)
	}
	list, _ := exec.Command("tar", "-tzf", filepath.Join(w.siteBackups(path), b.Name)).Output()
	if !strings.Contains(string(list), "fleet-db.sql") || !strings.Contains(string(list), "./index.php") || strings.Contains(string(list), "wp-content/cache") {
		t.Fatal(string(list))
	}
	// Change the site, then put it back.
	put(t, path+"/index.php", "<?php // v2 broken\n")
	put(t, path+"/new.php", "x")
	if err := w.Restore(context.Background(), path, b.Name, &log); err != nil {
		t.Fatal(err, log.String())
	}
	if got, _ := os.ReadFile(path + "/index.php"); string(got) != "<?php // v1\n" {
		t.Fatal(string(got))
	}
	if _, err := os.Stat(path + "/new.php"); err == nil {
		t.Fatal("new file survived the restore")
	}
	if _, err := os.Stat(path + "/fleet-db.sql"); err == nil {
		t.Fatal("dump left in the site")
	}
	if !strings.Contains(fx.loaded, "CREATE TABLE wp_posts") {
		t.Fatal(fx.loaded)
	}
	leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".fleet-*"))
	if len(leftovers) != 0 {
		t.Fatal(leftovers)
	}
	// Only the newest two are kept.
	for i := 0; i < 3; i++ {
		if _, err := w.MakeBackup(context.Background(), path, "manual", 2, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	all, _ := w.Backups(path)
	if len(all) != 2 || all[0].Name <= all[1].Name {
		t.Fatalf("%+v", all)
	}
	if err := w.DeleteBackup(path, "../../etc/passwd"); err == nil {
		t.Fatal("bad name accepted")
	}
	if err := w.Restore(context.Background(), path, "20990101-000000-x.tar.gz", io.Discard); err == nil {
		t.Fatal("missing backup restored")
	}
}

func TestUpdateRollsBackWhenTheSiteBreaks(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "www", "shop.example.com")
	site(t, path)
	pinFakeCLI(t, root)
	var broken atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		b, _ := os.ReadFile(path + "/index.php")
		if strings.Contains(string(b), "v3") {
			broken.Store(true)
			w.WriteHeader(200) // WordPress shows its error page with 200 behind some caches
			_, _ = w.Write([]byte("<p>There has been a critical error on this website.</p>"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	fx := &fakeExec{}
	fx.cli = func(args []string, o ExecOpts) ([]byte, error) {
		if strings.Join(args, " ") == "plugin update akismet" {
			put(t, path+"/index.php", "<?php // v3 fatal\n")
			_, _ = io.WriteString(o.Stdout, "Success: Updated 1 of 1 plugins.\n")
		}
		return nil, nil
	}
	w := &WP{BackupDir: filepath.Join(root, "backups"), ToolDir: filepath.Join(root, "tools"), Exec: fx.run, PHP: "/usr/bin/php",
		OwnerOf: func(string) string { return "shop" }, HTTP: srv.Client()}
	var log bytes.Buffer
	res, err := w.Update(context.Background(), UpdateArgs{Path: path, URL: srv.URL, Plugins: "akismet", Backup: true, Keep: 3}, &log)
	if err != nil {
		t.Fatal(err, log.String())
	}
	if !broken.Load() || !res.RolledBack || res.Before != 200 || res.After != 200 || res.Backup == "" {
		t.Fatalf("%+v\n%s", res, log.String())
	}
	if got, _ := os.ReadFile(path + "/index.php"); string(got) != "<?php // v1\n" {
		t.Fatal(string(got))
	}
	// WP-CLI ran without loading plugin or theme code, as the owner.
	if !w.HaveCLI() {
		t.Fatal("WP-CLI not installed")
	}

	// A healthy update keeps the result.
	fx.cli = func(args []string, o ExecOpts) ([]byte, error) {
		if args[0] == "core" && args[1] == "update" {
			put(t, path+"/wp-includes/version.php", "<?php $wp_version = '6.5.5';")
		}
		return nil, nil
	}
	res, err = w.Update(context.Background(), UpdateArgs{Path: path, URL: srv.URL, Core: "minor", Backup: false}, &log)
	if err != nil || res.RolledBack || res.Backup != "" {
		t.Fatalf("%+v %v", res, err)
	}
	if w.Read(path).Version != "6.5.5" {
		t.Fatal("core not updated")
	}
	last := fx.cliArgs[len(fx.cliArgs)-2:]
	if strings.Join(last[0], " ") != "core update --minor" || strings.Join(last[1], " ") != "core update-db" {
		t.Fatal(last)
	}
	for _, bad := range []UpdateArgs{
		{Path: path, Plugins: "akismet;rm -rf /"},
		{Path: path, Core: "nightly"},
		{Path: path},
		{Path: path, Plugins: "all", URL: "file:///etc/passwd"},
	} {
		if _, err := w.Update(context.Background(), bad, io.Discard); err == nil {
			t.Fatalf("%+v accepted", bad)
		}
	}
}

func TestNeverRunsSiteCodeAsRoot(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "site")
	site(t, path)
	pinFakeCLI(t, root)
	fx := &fakeExec{}
	w := &WP{ToolDir: filepath.Join(root, "tools"), Exec: fx.run, PHP: "/usr/bin/php", OwnerOf: func(string) string { return "root" }}
	if err := w.PluginAction(context.Background(), path, "akismet", "deactivate"); err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatal(err)
	}
	if len(fx.cliArgs) != 0 {
		t.Fatal("ran WP-CLI")
	}
	s := w.Read(path)
	w.enrich(context.Background(), s)
	if s.CLI || !strings.Contains(s.Note, "root") {
		t.Fatalf("%+v", s)
	}
}

func TestEnrichAndChecks(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "site")
	site(t, path)
	pinFakeCLI(t, root)
	fx := &fakeExec{}
	fx.cli = func(args []string, _ ExecOpts) ([]byte, error) {
		switch strings.Join(args[:2], " ") {
		case "option get":
			return []byte("https://shop.example.com/\n"), nil
		case "plugin list":
			return []byte("PHP Notice: something\n[{\"name\":\"akismet\",\"status\":\"active\",\"version\":\"5.3\",\"update_version\":\"5.4\",\"auto_update\":\"on\"},{\"name\":\"hello\",\"status\":\"inactive\",\"version\":\"1.7.2\",\"update_version\":\"\",\"auto_update\":\"off\"},{\"name\":\"object-cache.php\",\"status\":\"dropin\",\"version\":\"\",\"update_version\":\"\",\"auto_update\":\"off\"}]"), nil
		case "theme list":
			return []byte(`[{"name":"twentytwentyfour","status":"active","version":"1.1","update_version":"1.2","auto_update":"off"}]`), nil
		case "core verify-checksums":
			return []byte("Warning: File doesn't verify against checksum: wp-includes/load.php\n"), &exec.ExitError{}
		case "plugin verify-checksums":
			return []byte("plugin_name,file,message\nakismet,akismet.php,\"Checksum does not match\"\n"), nil
		}
		return nil, nil
	}
	w := &WP{ToolDir: filepath.Join(root, "tools"), Exec: fx.run, PHP: "/usr/bin/php", OwnerOf: func(string) string { return "shop" }}
	if err := w.EnsureCLI(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := w.Read(path)
	w.enrich(context.Background(), s)
	if !s.CLI || s.URL != "https://shop.example.com" || len(s.Plugins) != 3 {
		t.Fatalf("%+v", s)
	}
	if p := s.Plugins[0]; p.Slug != "akismet" || p.Status != "active" || p.Update != "5.4" || !p.Auto {
		t.Fatalf("%+v", p)
	}
	if s.Themes[0].Update != "1.2" || s.Themes[0].Status != "active" {
		t.Fatalf("%+v", s.Themes)
	}
	r, err := w.Check(context.Background(), path)
	if err != nil || r.CoreOK || len(r.Core) != 1 || r.Core[0] != "wp-includes/load.php" || len(r.Plugins) != 1 || r.Plugins[0] != "akismet" {
		t.Fatalf("%+v %v", r, err)
	}
	// A download that does not match the pin is never installed.
	cliSHA512 = strings.Repeat("0", 128)
	w2 := &WP{ToolDir: filepath.Join(root, "tools2")}
	if err := w2.EnsureCLI(context.Background()); err == nil || w2.HaveCLI() {
		t.Fatal("mismatching download accepted")
	}
}
