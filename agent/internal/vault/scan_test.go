package vault

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) (root string, s *Scanner) {
	root = t.TempDir()
	write(t, filepath.Join(root, "www/shop/.env"), `APP_NAME=Shop
APP_KEY=base64:abc
DB_CONNECTION=mysql
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=shop
DB_USERNAME=shop_user
DB_PASSWORD="s3cr3t pass"
MAIL_HOST=smtp.example.com
MAIL_USERNAME=noreply@example.com
MAIL_PASSWORD=null
REDIS_PASSWORD=
STRIPE_SECRET=sk_live_123 # inline comment
export CLOUDFLARE_API_TOKEN='cf-token'
FLEET_INSTALL_SECRET=abc123def456
COOKIE_SIGNING_SECRET=zzz
`)
	write(t, filepath.Join(root, "www/shop/.env.example"), "DB_PASSWORD=example-should-be-ignored\n")
	write(t, filepath.Join(root, "www/shop/vendor/pkg/.env"), "DB_PASSWORD=vendor-should-be-ignored\n")
	write(t, filepath.Join(root, "www/blog/wp-config.php"), `<?php
define( 'DB_NAME', 'wp_blog' );
define( 'DB_USER', 'wp' );
define( 'DB_PASSWORD', 'it\'s-wp' );
define( 'DB_HOST', 'db.internal:3307' );
`)
	write(t, filepath.Join(root, "srv/stack/docker-compose.yml"), `name: crm
services:
  db:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD: pg-pass
      POSTGRES_DB: crm
  mysql:
    image: mysql:8
    environment:
      - MYSQL_ROOT_PASSWORD=root-pass
      - MYSQL_USER=crm
      - MYSQL_PASSWORD=${MYSQL_PASSWORD}
  app:
    image: crm
    environment:
      SMTP_PASSWORD: smtp-pass
      JWT_SECRET: not-a-login
`)
	return root, &Scanner{Roots: []string{filepath.Join(root, "www"), filepath.Join(root, "srv")}, Docker: "-"}
}

func TestScanFindsLoginsWithoutValues(t *testing.T) {
	root, s := fixture(t)
	found := s.Scan(context.Background())
	b, _ := json.Marshal(found)
	for _, secret := range []string{"s3cr3t", "sk_live", "cf-token", "it's-wp", "pg-pass", "root-pass", "smtp-pass", "example-should", "vendor-should"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("scan output contains %q: %s", secret, b)
		}
	}
	by := map[string]Finding{}
	for _, f := range found {
		by[strings.TrimPrefix(f.Path, root)+" "+f.Key] = f
	}
	want := map[string]Finding{
		"/www/shop/.env DB_PASSWORD":                              {Label: "Database (MySQL)", Category: "databases", Username: "shop_user", Host: "127.0.0.1", Port: "3306", Database: "shop", App: "shop"},
		"/www/shop/.env STRIPE_SECRET":                            {Label: "STRIPE_SECRET", Category: "cloud"},
		"/www/shop/.env CLOUDFLARE_API_TOKEN":                     {Label: "CLOUDFLARE_API_TOKEN", Category: "cloud"},
		"/www/blog/wp-config.php DB_PASSWORD":                     {Label: "WordPress database (MySQL)", Username: "wp", Host: "db.internal", Port: "3307", Database: "wp_blog"},
		"/srv/stack/docker-compose.yml db.POSTGRES_PASSWORD":      {Label: "PostgreSQL", Username: "postgres", Database: "crm", App: "crm/db"},
		"/srv/stack/docker-compose.yml mysql.MYSQL_ROOT_PASSWORD": {Label: "MySQL root", Username: "root"},
		"/srv/stack/docker-compose.yml app.SMTP_PASSWORD":         {Label: "SMTP_PASSWORD"},
	}
	for k, w := range want {
		f, ok := by[k]
		if !ok {
			t.Fatalf("missing %s in %v", k, keys(by))
		}
		if f.Label != w.Label || (w.Category != "" && f.Category != w.Category) || f.Username != w.Username ||
			(w.Host != "" && f.Host != w.Host) || f.Port != w.Port || f.Database != w.Database || (w.App != "" && f.App != w.App) {
			t.Fatalf("%s = %+v", k, f)
		}
	}
	if len(found) != len(want) {
		t.Fatalf("extra findings (placeholders, APP_KEY, JWT_SECRET or ${VAR} must be skipped): %v", keys(by))
	}
}

func keys(m map[string]Finding) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestFetchOnlyRecognizedFilesUnderRoots(t *testing.T) {
	root, s := fixture(t)
	ctx := context.Background()
	env := filepath.Join(root, "www/shop/.env")
	if v, err := s.Fetch(ctx, env, "DB_PASSWORD"); err != nil || v != "s3cr3t pass" {
		t.Fatalf("fetch = %q %v", v, err)
	}
	if v, err := s.Fetch(ctx, filepath.Join(root, "www/blog/wp-config.php"), "DB_PASSWORD"); err != nil || v != "it's-wp" {
		t.Fatalf("wp = %q %v", v, err)
	}
	if v, err := s.Fetch(ctx, filepath.Join(root, "srv/stack/docker-compose.yml"), "db.POSTGRES_PASSWORD"); err != nil || v != "pg-pass" {
		t.Fatalf("compose = %q %v", v, err)
	}

	outside := filepath.Join(t.TempDir(), ".env")
	write(t, outside, "DB_PASSWORD=outside\n")
	link := filepath.Join(root, "www/linked/.env")
	_ = os.MkdirAll(filepath.Dir(link), 0o755)
	_ = os.Symlink(outside, link)
	cases := []struct{ path, key string }{
		{env, "APP_KEY"},       // not a login
		{env, "APP_NAME"},      // not a secret
		{env, "MAIL_PASSWORD"}, // placeholder, never reported
		{filepath.Join(root, "www/shop/.env.example"), "DB_PASSWORD"}, // not a file we read
		{outside, "DB_PASSWORD"},                         // outside the roots
		{link, "DB_PASSWORD"},                            // symlink pointing outside
		{root + "/www/shop/../shop/.env", "DB_PASSWORD"}, // not a clean path
		{"/etc/shadow", "root"},
		{"www/shop/.env", "DB_PASSWORD"}, // relative
	}
	for _, c := range cases {
		if v, err := s.Fetch(ctx, c.path, c.key); err != ErrNotFound {
			t.Errorf("fetch %s %s = %q %v, want not_found", c.path, c.key, v, err)
		}
	}
}
