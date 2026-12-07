package hosting

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func touch(t *testing.T, root, p string) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, nil, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mkdirs(t *testing.T, root string, dirs ...string) {
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func fixture(t *testing.T, name string) []byte {
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type call struct {
	name string
	args []string
}

func TestNoPanel(t *testing.T) {
	h := &Host{Root: t.TempDir(), Run: func(context.Context, string, ...string) ([]byte, error) {
		t.Fatal("must not run anything")
		return nil, nil
	}}
	rep, err := h.Scan(context.Background())
	if err != nil || rep.Panel != "" || len(rep.Accounts) != 0 {
		t.Fatalf("%+v %v", rep, err)
	}
	if _, err := h.Login(context.Background(), "x", ""); !errors.Is(err, ErrNoPanel) {
		t.Fatal(err)
	}
}

func TestCpanelScanAndLogin(t *testing.T) {
	root := t.TempDir()
	touch(t, root, "/usr/local/cpanel/cpanel")
	touch(t, root, "/usr/local/cpanel/bin/whmapi1")
	mkdirs(t, root, "/home/shopco/mail/shop.example.com/info", "/home/shopco/mail/shop.example.com/sales",
		"/home/shopco/mail/shop.example.com/.hidden", "/home/shopco/mail/.Sent", "/home/shopco/mail/cur",
		"/home/shopco/mail/addon.example.net/bob")
	var calls []call
	h := &Host{Root: root, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, call{filepath.Base(name), args})
		if name == "hostname" {
			return []byte("server1.example.com\n"), nil
		}
		switch args[1] {
		case "version":
			return []byte(`{"data":{"version":"11.124.0.21"},"metadata":{"result":1}}`), nil
		case "listaccts":
			return fixture(t, "listaccts.json"), nil
		case "php_get_vhost_versions":
			return fixture(t, "php_vhosts.json"), nil
		case "accountsummary":
			if args[2] == "user=shopco" {
				return []byte(`{"data":{"acct":[{"user":"shopco"}]},"metadata":{"result":1}}`), nil
			}
			return []byte(`{"metadata":{"result":0,"reason":"Account does not exist."}}`), nil
		case "get_available_tiers":
			return []byte(`{"data":{"11.124":"11.124.0.25","release":"11.124.0.25","stable":"11.124.0.21","lts":"11.118.0.40"},"metadata":{"result":1}}`), nil
		case "create_user_session":
			return []byte(`{"data":{"url":"https://server1.example.com:2083/cpsess1/login/?session=x"},"metadata":{"result":1}}`), nil
		}
		return nil, errors.New("unexpected " + args[1])
	}}
	ctx := context.Background()
	rep, err := h.Scan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Panel != "cpanel" || rep.Version != "11.124.0.21" || rep.URL != "https://server1.example.com:2087" || len(rep.Accounts) != 2 {
		t.Fatalf("%+v", rep)
	}
	if rep.Update == nil || !rep.Update.Available || rep.Update.Latest != "11.124.0.25" || rep.Update.Tier != "release" {
		t.Fatalf("update = %+v", rep.Update)
	}
	blog, shop := rep.Accounts[0], rep.Accounts[1] // sorted by domain
	if shop.Username != "shopco" || shop.LoginAs != "shopco" || shop.DiskUsedMB != 1536 || shop.DiskLimitMB == nil || *shop.DiskLimitMB != 10240 ||
		shop.PHP != "8.2" || shop.PHPHandler != "ea-php82" || shop.Suspended || shop.Mailboxes == nil || *shop.Mailboxes != 3 ||
		shop.Created != "2023-11-14" || shop.Plan != "Business 10GB" {
		t.Fatalf("shop = %+v", shop)
	}
	if !blog.Suspended || blog.DiskLimitMB != nil || blog.DiskUsedMB != 14 || blog.PHP != "5.6" || blog.Owner != "resell1" || blog.Mailboxes != nil {
		t.Fatalf("blog = %+v (mailboxes: home2 does not exist)", blog)
	}
	for _, c := range calls {
		if c.name == "whmapi1" && c.args[0] != "--output=json" {
			t.Fatalf("json output not requested: %v", c.args)
		}
	}

	mkdirs(t, root, "/etc")
	_ = os.WriteFile(filepath.Join(root, "etc/cpupdate.conf"), []byte("CPANEL=stable\nRPMUP=daily\n"), 0o644)
	if rep2, _ := h.Scan(ctx); rep2.Update == nil || rep2.Update.Available || rep2.Update.Tier != "stable" {
		t.Fatalf("stable tier: %+v", rep2.Update)
	}

	calls = nil
	url, err := h.Login(ctx, "shopco", "")
	if err != nil || !strings.HasPrefix(url, "https://server1.example.com:2083/") {
		t.Fatal(url, err)
	}
	if got := calls[len(calls)-1].args; strings.Join(got[1:], " ") != "create_user_session user=shopco service=cpaneld" {
		t.Fatalf("%v", got)
	}
	calls = nil
	if _, err := h.Login(ctx, "shopco", "files"); err != nil || strings.Join(calls[len(calls)-1].args[1:], " ") != "create_user_session user=shopco service=cpaneld app=FileManager_Home" {
		t.Fatalf("files link: %v %v", calls, err)
	}
	for _, bad := range [][2]string{{"shopco", "terminal"}, {"", "files"}} {
		if _, err := h.Login(ctx, bad[0], bad[1]); err == nil || err.Error() != "bad_app" {
			t.Fatalf("%v: %v", bad, err)
		}
	}
	calls = nil
	if _, err := h.Login(ctx, "", ""); err != nil || strings.Join(calls[0].args[1:], " ") != "create_user_session user=root service=whostmgrd" {
		t.Fatalf("admin login: %v %v", calls, err)
	}
	if _, err := h.Login(ctx, "ghost", ""); err == nil || err.Error() != "no_such_account" {
		t.Fatal(err)
	}
	for _, bad := range []string{"-x", "a b", "root;id", "--output=yaml", strings.Repeat("a", 65)} {
		if _, err := h.Login(ctx, bad, ""); err == nil || err.Error() != "bad_user" {
			t.Fatalf("%q: %v", bad, err)
		}
	}
}

func TestPleskScanFallbackAndLogin(t *testing.T) {
	root := t.TempDir()
	touch(t, root, "/usr/local/psa/version")
	touch(t, root, "/usr/sbin/plesk")
	full := true
	h := &Host{Root: root, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "hostname" {
			return []byte("plesk1.example.com\n"), nil
		}
		switch args[0] {
		case "version":
			return []byte("Product version: Plesk Obsidian 18.0.61.5\n    OS version: Ubuntu 22.04 x86_64\n"), nil
		case "db":
			if strings.Contains(args[2], "SubscriptionProperties") && !full {
				return nil, errors.New("plesk: exit status 1: ERROR 1146: Table 'psa.SubscriptionProperties' doesn't exist")
			}
			rows := "acme.test\t0\t524288000\tjdoe\tJohn Doe\tclient\tacme_ftp\tplesk-php82-fpm\tUnlimited\t4\t2147483648\tj@acme.test\t2024-03-02\n" +
				"legacy.test\t16\t1048576\tadmin\tAdministrator\tadmin\tlegacy\tplesk-php74-fastcgi\t\t0\t-1\t\tNULL\n"
			if !full {
				rows = "acme.test\t0\t524288000\tjdoe\tJohn Doe\tclient\tacme_ftp\tplesk-php82-fpm\t\t-1\t-1\tj@acme.test\t2024-03-02\n"
			}
			return []byte(rows), nil
		case "listupgrade":
			return []byte("Plesk Obsidian 18.0.62.1 (release)\nPlesk Obsidian 18.0.63.4 (current)\n"), nil
		case "login":
			if len(args) > 1 && args[1] == "ghost" {
				return nil, errors.New("plesk: exit status 1: Unable to find user ghost")
			}
			return []byte("https://plesk1.example.com:8443/login?secret=abc\nhttps://203.0.113.5:8443/login?secret=abc\n"), nil
		}
		return nil, errors.New("unexpected")
	}}
	ctx := context.Background()
	rep, err := h.Scan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Panel != "plesk" || rep.Product != "Plesk Obsidian" || rep.Version != "18.0.61.5" || rep.URL != "https://plesk1.example.com:8443" || len(rep.Accounts) != 2 || rep.Partial != "" {
		t.Fatalf("%+v", rep)
	}
	if rep.Update == nil || !rep.Update.Available || rep.Update.Latest != "18.0.63.4" {
		t.Fatalf("plesk update = %+v", rep.Update)
	}
	acme, legacy := rep.Accounts[0], rep.Accounts[1]
	if acme.LoginAs != "jdoe" || acme.Username != "acme_ftp" || acme.DiskUsedMB != 500 || *acme.DiskLimitMB != 2048 || *acme.Mailboxes != 4 ||
		acme.PHP != "8.2" || acme.Plan != "Unlimited" || acme.Suspended || acme.Created != "2024-03-02" {
		t.Fatalf("acme = %+v", acme)
	}
	if !legacy.Suspended || legacy.Owner != "admin" || legacy.LoginAs != "admin" || legacy.DiskLimitMB != nil || legacy.PHP != "7.4" || legacy.Created != "" {
		t.Fatalf("legacy = %+v", legacy)
	}
	b, _ := json.Marshal(rep)
	if !strings.Contains(string(b), `"disk_limit_mb":null`) {
		t.Fatalf("unlimited must be null: %s", b)
	}

	full = false
	rep, err = h.Scan(ctx)
	if err != nil || len(rep.Accounts) != 1 || !strings.Contains(rep.Partial, "SubscriptionProperties") || rep.Accounts[0].Mailboxes != nil {
		t.Fatalf("fallback: %+v %v", rep, err)
	}

	if url, err := h.Login(ctx, "jdoe", ""); err != nil || url != "https://plesk1.example.com:8443/login?secret=abc" {
		t.Fatal(url, err)
	}
	if _, err := h.Login(ctx, "ghost", ""); err == nil || err.Error() != "no_such_account" {
		t.Fatal(err)
	}
}

func TestPHPVersion(t *testing.T) {
	for in, want := range map[string]string{"ea-php81": "8.1", "alt-php74": "7.4", "plesk-php82-fpm": "8.2", "php-8.3": "8.3",
		"ea-php80": "8.0", "fpm": "", "module": "", "plesk-php56-fastcgi": "5.6", "inherit": ""} {
		if got := phpVersion(in); got != want {
			t.Errorf("%s = %q, want %q", in, got, want)
		}
	}
}
