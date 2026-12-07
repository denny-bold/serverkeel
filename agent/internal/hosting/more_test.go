package hosting

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, p, content string) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func stub(t *testing.T, root string, answer func(name string, args []string) ([]byte, error)) (*Host, *[]call) {
	var calls []call
	return &Host{Root: root, Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name == "hostname" {
			return []byte("srv.example.com\n"), nil
		}
		calls = append(calls, call{filepath.Base(name), args})
		return answer(filepath.Base(name), args)
	}}, &calls
}

func TestCyberPanelScan(t *testing.T) {
	root := t.TempDir()
	touch(t, root, cyberpanelBin)
	mkdirs(t, root, "/usr/local/CyberCP")
	write(t, root, "/usr/local/CyberCP/version.txt", `{"version":"2.3","build":7}`)
	write(t, root, "/usr/local/lsws/conf/vhosts/shop.example.com/vhost.conf", "extprocessor x {\n path /usr/local/lsws/lsphp81/bin/lsphp\n}\n")
	h, _ := stub(t, root, func(name string, args []string) ([]byte, error) {
		if args[0] == "listWebsitesJson" {
			// CyberPanel wraps its JSON in a JSON string.
			return []byte(`"[{\"id\": 1, \"domain\": \"shop.example.com\", \"adminEmail\": \"a@b.co\", \"ipAddress\": \"1.2.3.4\", \"admin\": \"admin\", \"package\": \"Default\", \"state\": \"Active\"}, {\"domain\": \"old.example.com\", \"admin\": \"res1\", \"state\": \"Suspended\"}]"`), nil
		}
		return nil, errors.New("unexpected")
	})
	if h.Kind() != "cyberpanel" {
		t.Fatal(h.Kind())
	}
	rep, err := h.Scan(context.Background())
	if err != nil || rep.Version != "2.3.7" || rep.URL != "https://srv.example.com:8090" || len(rep.Accounts) != 2 {
		t.Fatalf("%+v %v", rep, err)
	}
	a := rep.Accounts[1]
	if a.Domain != "shop.example.com" || a.PHP != "8.1" || a.Plan != "Default" || a.Suspended || a.LoginAs != "admin" {
		t.Fatalf("%+v", a)
	}
	if !rep.Accounts[0].Suspended || rep.Accounts[0].Owner != "res1" {
		t.Fatalf("%+v", rep.Accounts[0])
	}
}

func TestCloudPanelAndAaPanelScan(t *testing.T) {
	root := t.TempDir()
	touch(t, root, "/usr/bin/clpctl")
	write(t, root, "/etc/nginx/sites-enabled/blog.example.org.conf", "server {\n  listen 443;\n  server_name blog.example.org www.blog.example.org;\n  root /home/blog/htdocs/blog.example.org;\n}\n")
	write(t, root, "/etc/nginx/sites-enabled/default.conf", "server { server_name _; root /var/www/html; }\n")
	write(t, root, "/etc/php/8.3/fpm/pool.d/blog.example.org.conf", "[blog]\n")
	write(t, root, "/home/blog/htdocs/blog.example.org/index.php", strings.Repeat("x", 3<<20))
	h, _ := stub(t, root, func(name string, args []string) ([]byte, error) {
		if name == "dpkg-query" {
			return []byte("2.5.0-3+clp-noble"), nil
		}
		return []byte("CloudPanel CLI 6.0.8 (env: prod)\n"), nil // clpctl --version: its CLI library, never CloudPanel's version
	})
	rep, err := h.Scan(context.Background())
	if err != nil || rep.Panel != "cloudpanel" || rep.Version != "2.5.0" || len(rep.Accounts) != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
	write(t, root, "/home/clp/htdocs/app/files/.env", "APP_ENV=prod\nAPP_VERSION='2.5.4'\n")
	if rep, _ := h.Scan(context.Background()); rep.Version != "2.5.4" {
		t.Fatalf("version from .env: %q", rep.Version)
	}
	if a := rep.Accounts[0]; a.Domain != "blog.example.org" || a.Username != "blog" || a.PHP != "8.3" || a.DiskUsedMB != 3 {
		t.Fatalf("%+v", a)
	}

	root = t.TempDir()
	mkdirs(t, root, "/www/server/panel/class")
	write(t, root, "/www/server/panel/class/common.py", "g.version = '7.0.11'\n")
	write(t, root, "/www/server/panel/data/port.pl", "7800\n")
	write(t, root, "/www/server/panel/data/admin_path.pl", "/abc123\n")
	write(t, root, "/www/server/panel/vhost/nginx/shop.example.com.conf", "server\n{\n    server_name shop.example.com www.shop.example.com extra.example.com;\n    root /www/wwwroot/shop.example.com;\n    include enable-php-82.conf;\n}\n")
	write(t, root, "/www/server/panel/vhost/nginx/stopped.example.com.conf", "server {\n server_name stopped.example.com;\n root /www/server/stop;\n include enable-php-74.conf;\n}\n")
	write(t, root, "/www/server/panel/vhost/nginx/phpfpm_status.conf", "server { server_name 127.0.0.1; }\n")
	h, _ = stub(t, root, func(string, []string) ([]byte, error) { return nil, errors.New("none") })
	rep, err = h.Scan(context.Background())
	if err != nil || rep.Panel != "aapanel" || rep.Version != "7.0.11" || rep.URL != "http://srv.example.com:7800/abc123" || len(rep.Accounts) != 2 {
		t.Fatalf("%+v %v", rep, err)
	}
	if a := rep.Accounts[0]; a.Domain != "shop.example.com" || a.PHP != "8.2" || a.Suspended || len(a.Addons) != 1 {
		t.Fatalf("%+v", a)
	}
	if a := rep.Accounts[1]; !a.Suspended || a.PHP != "7.4" {
		t.Fatalf("%+v", a)
	}
}

const virtualminOut = `alpha.example.com
    ID: 1
    Type: Top-level server
    Username: alpha
    Plan: Business
    Contact email: ops@alpha.example.com
    IP address: 10.0.0.5
    PHP version: 8.2
    PHP execution mode: fpm
    Server byte quota used: 52428800
    Server byte quota: 1073741824
    Created timestamp: 1700000000
sub.alpha.example.com
    Type: Sub-server
    Parent domain: alpha.example.com
    Username: alpha
beta.example.net
    Type: Top-level server
    Username: beta
    Disabled: For non-payment
`

func TestVirtualminScanAndAct(t *testing.T) {
	root := t.TempDir()
	touch(t, root, "/usr/sbin/virtualmin")
	write(t, root, "/usr/share/webmin/virtual-server/module.info", "desc=Virtualmin\nversion=7.30.4\n")
	h, calls := stub(t, root, func(name string, args []string) ([]byte, error) {
		switch args[0] {
		case "list-domains":
			return []byte(virtualminOut), nil
		case "list-plans":
			return []byte("Business\nStarter\n"), nil
		case "list-php-versions":
			return []byte("8.1\n8.2\n"), nil
		}
		return []byte("ok"), nil
	})
	rep, err := h.Scan(context.Background())
	if err != nil || rep.Panel != "virtualmin" || rep.Version != "7.30.4" || len(rep.Accounts) != 2 {
		t.Fatalf("%+v %v", rep, err)
	}
	a := rep.Accounts[0]
	if a.Domain != "alpha.example.com" || a.PHP != "8.2" || a.DiskUsedMB != 50 || *a.DiskLimitMB != 1024 || a.Created != "2023-11-14" || len(a.Addons) != 1 || a.Suspended {
		t.Fatalf("%+v", a)
	}
	if !rep.Accounts[1].Suspended {
		t.Fatal("beta is disabled")
	}
	if _, err := h.Act(context.Background(), ActArgs{Action: "suspend", Domain: "beta.example.net"}); err != nil {
		t.Fatal(err)
	}
	last := (*calls)[len(*calls)-1]
	if strings.Join(last.args, " ") != "disable-domain --domain beta.example.net" {
		t.Fatal(last)
	}
	o, err := h.Options(context.Background())
	if err != nil || len(o.Plans) != 2 || len(o.PHP) != 2 || o.PHP[1].ID != "8.2" {
		t.Fatalf("%+v %v", o, err)
	}
	if _, err := h.Act(context.Background(), ActArgs{Action: "create", Domain: "x.example.com"}); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
}

func TestISPConfigAndFroxlorReadTheirDatabase(t *testing.T) {
	root := t.TempDir()
	write(t, root, ispconfigConf, "<?php\ndefine('ISPC_APP_VERSION', '3.2.12');\n$conf['db_host'] = 'localhost';\n$conf['db_database'] = 'dbispconfig';\n$conf['db_user'] = 'ispconfig';\n$conf['db_password'] = 's3cr\"et';\n")
	var cnf string
	h, calls := stub(t, root, func(name string, args []string) ([]byte, error) {
		if name != "mysql" && name != "mariadb" {
			return nil, errors.New("unexpected " + name)
		}
		b, _ := os.ReadFile(strings.TrimPrefix(args[0], "--defaults-extra-file="))
		cnf = string(b)
		return []byte("www.client.de\ty\tweb1\t2048\tPHP 8.2\tphp-fpm\tclient1\tAnna Client\tanna@client.de\t*\nold.client.de\tn\tweb2\t-1\t\tfast-cgi\t\t\t\t\n"), nil
	})
	rep, err := h.Scan(context.Background())
	if err != nil || rep.Panel != "ispconfig" || rep.Version != "3.2.12" || len(rep.Accounts) != 2 {
		t.Fatalf("%+v %v", rep, err)
	}
	if !strings.Contains(cnf, `user="ispconfig"`) || !strings.Contains(cnf, `password="s3cr\"et"`) {
		t.Fatal(cnf)
	}
	for _, c := range *calls {
		if strings.Contains(strings.Join(c.args, " "), "s3cr") {
			t.Fatal("password on the command line")
		}
	}
	a := rep.Accounts[1]
	if a.Domain != "www.client.de" || a.PHP != "8.2" || *a.DiskLimitMB != 2048 || a.LoginAs != "client1" || a.Suspended {
		t.Fatalf("%+v", a)
	}
	if b := rep.Accounts[0]; !b.Suspended || b.LoginAs != "admin" || b.DiskLimitMB != nil {
		t.Fatalf("%+v", b)
	}

	root = t.TempDir()
	write(t, root, "/var/www/froxlor/lib/userdata.inc.php", "<?php\n$sql['user'] = 'froxlor';\n$sql['password'] = 'pw';\n$sql['db'] = 'froxlor';\n$sql['host'] = 'localhost';\n")
	mkdirs(t, root, "/var/www/froxlor/lib/Froxlor")
	h, _ = stub(t, root, func(name string, args []string) ([]byte, error) {
		if strings.Contains(args[len(args)-2], "panel_settings") {
			return []byte("2.1.9\n"), nil
		}
		return []byte("shop.de\tweb1\tMax Muster\t\tmax@shop.de\t0\t1048576\t524288\t0\n"), nil
	})
	rep, err = h.Scan(context.Background())
	if err != nil || rep.Panel != "froxlor" || rep.Version != "2.1.9" || len(rep.Accounts) != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
	if a := rep.Accounts[0]; a.OwnerName != "Max Muster" || a.DiskUsedMB != 512 || *a.DiskLimitMB != 1024 || a.Suspended {
		t.Fatalf("%+v", a)
	}
}

func TestKeyHelpScan(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "/home/keyhelp/www/keyhelp", "/home/users/kunde1/www/b.example.com", "/home/users/kunde1/www/a.example.com", "/home/users/kunde1/www/logs", "/home/users/empty/www")
	h, _ := stub(t, root, func(string, []string) ([]byte, error) { return nil, nil })
	rep, err := h.Scan(context.Background())
	if err != nil || rep.Panel != "keyhelp" || len(rep.Accounts) != 1 || rep.Accounts[0].Domain != "a.example.com" || len(rep.Accounts[0].Addons) != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
}

func TestDirectAdminLoginAndActions(t *testing.T) {
	var got []url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "admin" || p != "tmpkey" {
			http.Error(w, "no", 401)
			return
		}
		b, _ := io.ReadAll(r.Body)
		v, _ := url.ParseQuery(string(b))
		v.Set("_cmd", strings.TrimPrefix(r.URL.Path, "/"))
		got = append(got, v)
		if v.Get("package") == "Nope" {
			_, _ = w.Write([]byte("error=1&text=Cannot%20change&details=No%20such%20package"))
			return
		}
		_, _ = w.Write([]byte("error=0&text=Done"))
	}))
	defer srv.Close()
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]

	root := t.TempDir()
	touch(t, root, daBin)
	mkdirs(t, root, "/usr/local/directadmin/data/users/fred")
	write(t, root, "/usr/local/directadmin/data/users/fred/user.conf", "domain=fred.example.com\nusertype=user\n")
	write(t, root, "/usr/local/directadmin/data/admin/ip.list", "203.0.113.7\n")
	write(t, root, "/usr/local/directadmin/data/users/admin/packages.list", "gold\nsilver\n")
	h, calls := stub(t, root, func(name string, args []string) ([]byte, error) {
		switch args[0] {
		case "login-url":
			return []byte("URL: https://srv.example.com:2222/CMD_LOGIN_URL?hash=abc\n"), nil
		case "api-url":
			return []byte("http://admin:tmpkey@srv.example.com:" + port + "\n"), nil
		}
		return []byte(""), nil
	})
	h.HTTP = srv.Client()

	u, err := h.Login(context.Background(), "fred", "")
	if err != nil || u != "https://srv.example.com:2222/CMD_LOGIN_URL?hash=abc" {
		t.Fatal(u, err)
	}
	if c := (*calls)[0]; strings.Join(c.args, " ") != "login-url --expiry=10m --user=fred" {
		t.Fatal(c)
	}
	if _, err := h.Login(context.Background(), "ghost", ""); err == nil || err.Error() != "no_such_account" {
		t.Fatal(err)
	}
	if _, err := h.Act(context.Background(), ActArgs{Action: "suspend", User: "fred"}); err != nil {
		t.Fatal(err)
	}
	if c := (*calls)[len(*calls)-1]; strings.Join(c.args, " ") != "suspend-user --user=fred --reason=other" {
		t.Fatal(c)
	}
	if _, err := h.Act(context.Background(), ActArgs{Action: "plan", User: "fred", Value: "gold"}); err != nil {
		t.Fatal(err)
	}
	if v := got[0]; v.Get("_cmd") != "CMD_API_MODIFY_USER" || v.Get("package") != "gold" || v.Get("user") != "fred" {
		t.Fatal(v)
	}
	if _, err := h.Act(context.Background(), ActArgs{Action: "plan", User: "fred", Value: "Nope"}); err == nil || !strings.Contains(err.Error(), "No such package") {
		t.Fatal(err)
	}
	if _, err := h.Act(context.Background(), ActArgs{Action: "create", User: "newbie", Domain: "newbie.example.com", Email: "n@example.com", Password: "Very-long-pass-1", Value: "silver"}); err != nil {
		t.Fatal(err)
	}
	if v := got[2]; v.Get("_cmd") != "CMD_API_ACCOUNT_USER" || v.Get("ip") != "203.0.113.7" || v.Get("passwd2") != "Very-long-pass-1" || v.Get("package") != "silver" {
		t.Fatal(v)
	}
	if _, err := h.Act(context.Background(), ActArgs{Action: "delete", User: "fred"}); err != nil || got[3].Get("select0") != "fred" || got[3].Get("confirmed") != "Confirm" {
		t.Fatal(err, got[3])
	}
	o, err := h.Options(context.Background())
	if err != nil || strings.Join(o.Plans, ",") != "gold,silver" {
		t.Fatal(o, err)
	}
	if _, err := h.Act(context.Background(), ActArgs{Action: "php", User: "fred", Domain: "fred.example.com", Value: "8.2"}); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
}

func TestCpanelPleskHestiaActions(t *testing.T) {
	root := t.TempDir()
	touch(t, root, "/usr/local/cpanel/cpanel")
	touch(t, root, "/usr/local/cpanel/bin/whmapi1")
	h, calls := stub(t, root, func(name string, args []string) ([]byte, error) {
		switch args[1] {
		case "listpkgs":
			return []byte(`{"data":{"pkg":[{"name":"Basic"},{"name":"Pro"}]},"metadata":{"result":1}}`), nil
		case "php_get_installed_versions":
			return []byte(`{"data":{"versions":["ea-php81","ea-php83"]},"metadata":{"result":1}}`), nil
		case "removeacct":
			return []byte(`{"metadata":{"result":0,"reason":"no such user"}}`), nil
		}
		return []byte(`{"metadata":{"result":1}}`), nil
	})
	ctx := context.Background()
	for _, tc := range []struct {
		a    ActArgs
		want string
	}{
		{ActArgs{Action: "suspend", User: "shopco"}, "--output=json suspendacct user=shopco reason=Suspended from the fleet console"},
		{ActArgs{Action: "unsuspend", User: "shopco"}, "--output=json unsuspendacct user=shopco"},
		{ActArgs{Action: "plan", User: "shopco", Value: "Pro"}, "--output=json changepackage user=shopco pkg=Pro"},
		{ActArgs{Action: "php", User: "shopco", Domain: "shop.example.com", Value: "ea-php83"}, "--output=json php_set_vhost_versions version=ea-php83 vhost=shop.example.com"},
		{ActArgs{Action: "create", User: "newco", Domain: "new.example.com", Password: "Long-enough-pw9", Email: "a@b.co", Value: "Basic"}, "--output=json createacct username=newco domain=new.example.com password=Long-enough-pw9 plan=Basic contactemail=a@b.co"},
	} {
		if _, err := h.Act(ctx, tc.a); err != nil {
			t.Fatal(tc.a.Action, err)
		}
		if got := strings.Join((*calls)[len(*calls)-1].args, " "); got != tc.want {
			t.Fatalf("%s: %s", tc.a.Action, got)
		}
	}
	if _, err := h.Act(ctx, ActArgs{Action: "delete", User: "shopco"}); err == nil || !strings.Contains(err.Error(), "no such user") {
		t.Fatal(err)
	}
	o, err := h.Options(ctx)
	if err != nil || len(o.Plans) != 2 || o.PHP[1].Label != "PHP 8.3 (ea-php83)" {
		t.Fatalf("%+v %v", o, err)
	}
	// Bad input never reaches the panel.
	n := len(*calls)
	for _, a := range []ActArgs{
		{Action: "plan", User: "shopco", Value: "-x"},
		{Action: "suspend", User: "-rf"},
		{Action: "php", Domain: "a.com; rm", Value: "ea-php83"},
		{Action: "create", User: "u1", Domain: "u1.example.com", Password: "short"},
		{Action: "wipe", User: "u1"},
		{Action: "plan", User: "shopco"},
	} {
		if _, err := h.Act(ctx, a); err == nil {
			t.Fatalf("%+v accepted", a)
		}
	}
	if len(*calls) != n {
		t.Fatal("ran something for bad input")
	}

	root = t.TempDir()
	touch(t, root, "/usr/local/psa/version")
	touch(t, root, "/usr/sbin/plesk")
	h, calls = stub(t, root, func(name string, args []string) ([]byte, error) {
		if args[0] == "db" {
			if strings.Contains(args[2], "IP_Addresses") {
				return []byte("198.51.100.4\n"), nil
			}
			return []byte("Default Domain\nUnlimited\n"), nil
		}
		if len(args) > 1 && args[1] == "php_handler" {
			return []byte("               id:   display name:  full version:  status:\n  plesk-php82-fpm   8.2.20  FPM application  enabled\n  plesk-php74-fpm   7.4.33  FPM application  disabled\n  module  5.4  Apache module  enabled\n"), nil
		}
		return []byte("SUCCESS"), nil
	})
	if _, err := h.Act(ctx, ActArgs{Action: "suspend", Domain: "shop.example.com"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join((*calls)[len(*calls)-1].args, " "); got != "bin subscription --webspace-off shop.example.com" {
		t.Fatal(got)
	}
	if _, err := h.Act(ctx, ActArgs{Action: "create", Domain: "new.example.com", User: "newsys", Password: "Long-enough-pw9", Value: "Default Domain"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join((*calls)[len(*calls)-1].args, " "); got != "bin subscription --create new.example.com -owner admin -ip 198.51.100.4 -login newsys -passwd Long-enough-pw9 -service-plan Default Domain" {
		t.Fatal(got)
	}
	if _, err := h.Act(ctx, ActArgs{Action: "php", Domain: "shop.example.com", Value: "plesk-php82-fpm"}); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join((*calls)[len(*calls)-1].args, " "); got != "bin domain -u shop.example.com -php_handler_id plesk-php82-fpm" {
		t.Fatal(got)
	}
	o, err = h.Options(ctx)
	if err != nil || len(o.Plans) != 2 || len(o.PHP) != 1 || o.PHP[0].ID != "plesk-php82-fpm" || o.PHP[0].Label != "PHP 8.2.20 (plesk-php82-fpm)" {
		t.Fatalf("%+v %v", o, err)
	}

	root = t.TempDir()
	touch(t, root, "/usr/local/hestia/bin/v-list-users")
	h, calls = stub(t, root, func(name string, args []string) ([]byte, error) {
		switch name {
		case "v-list-user-packages":
			return []byte(`{"default":{},"gold":{}}`), nil
		case "v-list-web-templates-backend":
			return []byte(`["default","PHP-8_2","PHP-8_3"]`), nil
		}
		return nil, nil
	})
	if _, err := h.Act(ctx, ActArgs{Action: "create", User: "alice", Domain: "alice.example.com", Email: "a@a.co", Password: "Long-enough-pw9"}); err != nil {
		t.Fatal(err)
	}
	if c := (*calls)[len(*calls)-2]; c.name != "v-add-user" || strings.Join(c.args, " ") != "alice Long-enough-pw9 a@a.co default" {
		t.Fatal(c)
	}
	if c := (*calls)[len(*calls)-1]; c.name != "v-add-web-domain" {
		t.Fatal(c)
	}
	o, err = h.Options(ctx)
	if err != nil || strings.Join(o.Plans, ",") != "default,gold" || len(o.PHP) != 3 || o.PHP[0].Label != "PHP 8.2" {
		t.Fatalf("%+v %v", o, err)
	}
}
