package caddy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSameFSTellsSandboxedServicesFromContainers(t *testing.T) {
	base := t.TempDir()
	hostRoot, otherRoot := filepath.Join(base, "rootfs"), filepath.Join(base, "container-rootfs")
	for _, d := range []string{hostRoot, otherRoot} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	proc := func(name, ns, root string) string {
		dir := filepath.Join(base, name)
		_ = os.MkdirAll(filepath.Join(dir, "ns"), 0o755)
		_ = os.Symlink(ns, filepath.Join(dir, "ns", "mnt"))
		_ = os.Symlink(root, filepath.Join(dir, "root"))
		return dir
	}
	self := proc("self", "mnt:[1]", hostRoot)
	myRoot, err := os.Stat(filepath.Join(self, "root") + "/")
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		proc("plain", "mnt:[1]", otherRoot):     true,  // same namespace
		proc("caddy-unit", "mnt:[2]", hostRoot): true,  // PrivateTmp service: own namespace, same root
		proc("in-docker", "mnt:[3]", otherRoot): false, // a container
	}
	for dir, want := range cases {
		if got := sameFS("mnt:[1]", myRoot, dir); got != want {
			t.Errorf("%s: got %v", filepath.Base(dir), got)
		}
	}
}

func TestProcIDsReadsEffectiveUser(t *testing.T) {
	p := filepath.Join(t.TempDir(), "status")
	_ = os.WriteFile(p, []byte("Name:\tcaddy\nUid:\t0\t997\t997\t997\nGid:\t0\t996\t996\t996\n"), 0o644)
	if u, g := procIDs(p); u != 997 || g != 996 {
		t.Fatalf("got %d:%d", u, g)
	}
	if u, g := procIDs(filepath.Join(t.TempDir(), "missing")); u != 0 || g != 0 {
		t.Fatalf("missing file gave %d:%d", u, g)
	}
}
