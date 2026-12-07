package hostadmin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestServicesListMergesUnitsAndFiles(t *testing.T) {
	var calls [][]string
	s := &Services{Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{name}, args...))
		switch {
		case args[0] == "list-units":
			return []byte("caddy.service loaded active running Caddy web server\nnginx.service loaded failed failed A high performance web server\n"), nil
		case args[0] == "list-unit-files":
			return []byte("caddy.service enabled enabled\nnginx.service enabled enabled\nredis.service disabled enabled\ngetty@.service enabled enabled\n"), nil
		}
		return nil, nil
	}}
	list, err := s.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0].Name != "caddy.service" || list[0].Enabled != "enabled" || list[1].Active != "failed" || list[2].Name != "redis.service" || list[2].Active != "inactive" {
		t.Fatalf("list %+v", list)
	}
}

func TestServicesActRefusesStoppingTheAgentAndBadNames(t *testing.T) {
	s := &Services{Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		if args[0] == "show" {
			return []byte("Id=x.service\nLoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\n"), nil
		}
		return nil, nil
	}}
	if _, _, err := s.Act(context.Background(), "fleet-agent", "stop"); err == nil || !strings.Contains(err.Error(), "cut the panel off") {
		t.Fatalf("stopping the agent: %v", err)
	}
	if _, _, err := s.Act(context.Background(), "nginx; rm -rf /", "restart"); err == nil {
		t.Fatal("accepted a bad unit name")
	}
	if _, _, err := s.Act(context.Background(), "nginx", "explode"); err == nil {
		t.Fatal("accepted an unknown action")
	}
	u, _, err := s.Act(context.Background(), "nginx", "restart")
	if err != nil || u.Active != "active" {
		t.Fatalf("restart: %v %+v", err, u)
	}
}

func TestFilesRoundTrip(t *testing.T) {
	dir := t.TempDir()
	f := &Files{Deny: []string{filepath.Join(dir, "secret")}}
	p := filepath.Join(dir, "site", "index.php")
	if err := f.Mkdir(filepath.Dir(p)); err != nil {
		t.Fatal(err)
	}
	sum, err := f.Write(p, []byte("<?php echo 1;"), WriteCreate, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(p, []byte("x"), WriteCreate, "", 0); !errors.Is(err, ErrExists) {
		t.Fatalf("create over existing: %v", err)
	}
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(p, []byte("<?php echo 2;"), WriteReplace, "wrong", 0); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale replace: %v", err)
	}
	if _, err := f.Write(p, []byte("<?php echo 2;"), WriteReplace, sum, 0); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode not kept: %v", fi.Mode())
	}
	data, size, got, bin, err := f.Read(p, 0, 0)
	h := sha256.Sum256([]byte("<?php echo 2;"))
	if err != nil || string(data) != "<?php echo 2;" || size != 13 || got != hex.EncodeToString(h[:]) || bin {
		t.Fatalf("read %q %d %s %v %v", data, size, got, bin, err)
	}
	// Chunked upload: create, append at the right offset only.
	up := filepath.Join(dir, "site", "big.bin")
	if _, err := f.Write(up, []byte("abc"), WriteCreate, "", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(up, []byte("def"), WriteAppend, "", 2); !errors.Is(err, ErrConflict) {
		t.Fatalf("append at wrong offset: %v", err)
	}
	if _, err := f.Write(up, []byte("def\x00"), WriteAppend, "", 3); err != nil {
		t.Fatal(err)
	}
	if _, _, _, bin, _ := f.Read(up, 0, 0); !bin {
		t.Fatal("binary not detected")
	}
	ents, _, err := f.List(filepath.Join(dir, "site"))
	if err != nil || len(ents) != 2 || ents[0].Name != "big.bin" || ents[1].Mode != "0640" {
		t.Fatalf("list %+v %v", ents, err)
	}
	if err := f.Rename(up, p, false); !errors.Is(err, ErrExists) {
		t.Fatalf("rename over existing: %v", err)
	}
	if err := f.Rename(up, filepath.Join(dir, "site", "moved.bin"), false); err != nil {
		t.Fatal(err)
	}
	if err := f.Chmod(p, "0600", false); err != nil {
		t.Fatal(err)
	}
	if err := f.Chmod(p, "999", false); err == nil {
		t.Fatal("accepted a bad mode")
	}
	// Zip and extract the folder somewhere else.
	zipPath := filepath.Join(dir, "site.zip")
	if n, err := f.Zip([]string{filepath.Join(dir, "site")}, zipPath); err != nil || n != 2 {
		t.Fatalf("zip %d %v", n, err)
	}
	if err := f.Extract(zipPath, filepath.Join(dir, "restored")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "restored", "site", "index.php")); string(b) != "<?php echo 2;" {
		t.Fatalf("extracted %q", b)
	}
	if err := f.Delete(filepath.Join(dir, "site"), false); err == nil {
		t.Fatal("deleted a non-empty folder without recursive")
	}
	if err := f.Delete(filepath.Join(dir, "site"), true); err != nil {
		t.Fatal(err)
	}
}

func TestFilesRefusesOffLimitsPaths(t *testing.T) {
	dir := t.TempDir()
	f := &Files{Deny: []string{filepath.Join(dir, "state")}}
	for _, p := range []string{"relative/path", "/proc/1/environ", "/sys/kernel", filepath.Join(dir, "state", "identity.key"), "/dev/sda"} {
		if _, _, _, _, err := f.Read(p, 0, 0); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, p := range []string{"/", "/etc", "/var/www", "/home"} {
		if err := f.Delete(p, true); !errors.Is(err, ErrDenied) {
			t.Errorf("delete %s: %v", p, err)
		}
	}
	if _, err := f.Write(filepath.Join(dir, "x"), make([]byte, MaxWrite+1), WriteCreate, "", 0); !errors.Is(err, ErrDenied) {
		t.Errorf("oversized write: %v", err)
	}
}

func TestUnzipRefusesEscapingEntries(t *testing.T) {
	dir := t.TempDir()
	f := &Files{}
	// Build a zip by hand with a "../evil" member.
	zp := filepath.Join(dir, "bad.zip")
	if err := writeZip(zp, map[string]string{"../evil.txt": "x"}); err != nil {
		t.Fatal(err)
	}
	if err := f.Extract(zp, filepath.Join(dir, "out")); !errors.Is(err, ErrDenied) {
		t.Fatalf("zip slip: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "evil.txt")); err == nil {
		t.Fatal("wrote outside the folder")
	}
}
