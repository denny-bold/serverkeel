package inventory

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestList(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "etc"), 0o755)
	os.WriteFile(filepath.Join(root, "etc/os-release"), []byte("PRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"22.04\"\n"), 0o644)
	l := &Lister{Root: root, Exec: func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name == "dpkg-query" {
			return []byte("nginx\t1.18.0-6ubuntu14.4\tamd64\tii \nphp8.1-fpm\t8.1.2-1ubuntu2.18\tamd64\tii \nold-pkg\t1.0\tall\trc \nbash\t5.1-6ubuntu1\tamd64\tii \n"), nil
		}
		return nil, errors.New("missing")
	}}
	r, err := l.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if r.Manager != "dpkg" || r.OS.ID != "ubuntu" || r.OS.VersionID != "22.04" || r.OS.Pretty != "Ubuntu 22.04.4 LTS" {
		t.Fatalf("%+v", r)
	}
	if len(r.Packages) != 3 || r.Packages[0] != [3]string{"bash", "5.1-6ubuntu1", "amd64"} || r.Packages[2][0] != "php8.1-fpm" {
		t.Fatalf("packages = %v", r.Packages)
	}

	rpm := &Lister{Root: root, Exec: func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name == "rpm" {
			return []byte("mariadb-server\t3\t10.5.22-1.el9\tx86_64\ngpg-pubkey\t0\tabc-def\t(none)\nbash\t0\t5.1.8-9.el9\tx86_64\n"), nil
		}
		return nil, errors.New("missing")
	}}
	r, _ = rpm.List(context.Background())
	if r.Manager != "rpm" || len(r.Packages) != 2 || r.Packages[1] != [3]string{"mariadb-server", "3:10.5.22-1.el9", "x86_64"} {
		t.Fatalf("rpm = %+v", r.Packages)
	}
}

func TestManual(t *testing.T) {
	l := &Lister{Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch {
		case name == "which" && args[0] == "apt-mark":
			return []byte("/usr/bin/apt-mark"), nil
		case name == "apt-mark":
			return []byte("nginx\ncurl\nnginx\n bad name\nlibc6:amd64\n"), nil
		}
		return nil, errors.New("not found")
	}}
	m, err := l.Manual(context.Background())
	if err != nil || m.Manager != "dpkg" || strings.Join(m.Names, ",") != "curl,libc6:amd64,nginx" {
		t.Fatalf("%+v %v", m, err)
	}
	dir := t.TempDir()
	os.MkdirAll(dir+"/etc/apk", 0o755)
	os.WriteFile(dir+"/etc/apk/world", []byte("alpine-base\nnginx=1.26.0-r0\ncaddy>2\n"), 0o644)
	l = &Lister{Root: dir, Exec: func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("no") }}
	m, err = l.Manual(context.Background())
	if err != nil || m.Manager != "apk" || strings.Join(m.Names, ",") != "alpine-base,caddy,nginx" {
		t.Fatalf("%+v %v", m, err)
	}
}
