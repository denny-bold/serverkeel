package mounts

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeRun struct {
	calls   []string
	failOn  string
	mounted map[string]bool
}

func (f *fakeRun) run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)
	if f.failOn != "" && strings.HasPrefix(line, f.failOn) {
		return nil, errors.New("mount error(13): Permission denied")
	}
	if name == "mount" && len(args) == 1 {
		f.mounted[args[0]] = true
	}
	if name == "umount" {
		delete(f.mounted, args[0])
	}
	return nil, nil
}

func newMgr(t *testing.T) (*Manager, *fakeRun) {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"etc", "sbin", "tmp"} {
		_ = os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	_ = os.WriteFile(filepath.Join(root, "etc/fstab"), []byte("UUID=abc / ext4 defaults 0 1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "sbin/mount.nfs"), nil, 0o755)
	_ = os.WriteFile(filepath.Join(root, "sbin/mount.cifs"), nil, 0o755)
	f := &fakeRun{mounted: map[string]bool{}}
	return &Manager{Root: root, Run: f.run, Mounted: func(p string) bool { return f.mounted[p] }, Usage: func(string) (uint64, uint64) { return 4 << 40, 1 << 40 }}, f
}

func TestAddListRemoveNFS(t *testing.T) {
	m, f := newMgr(t)
	ctx := context.Background()
	sh, err := m.Add(ctx, Spec{Name: "Movies", Kind: "nfs", Source: "nas.local:/volume1/My Movies", ReadOnly: true, Options: "vers=4.1"})
	if err != nil {
		t.Fatal(err)
	}
	if sh.Path != "/srv/media/movies" || !sh.Mounted || sh.Total != 4<<40 {
		t.Fatalf("%+v", sh)
	}
	b, _ := os.ReadFile(filepath.Join(m.Root, "etc/fstab"))
	fstab := string(b)
	if !strings.HasPrefix(fstab, "UUID=abc / ext4 defaults 0 1\n") || !strings.Contains(fstab, `nas.local:/volume1/My\040Movies /srv/media/movies nfs _netdev,nofail,x-systemd.mount-timeout=30s,ro,soft,timeo=150,retrans=3,vers=4.1 0 0 # serverkeel-mount movies`) {
		t.Fatal(fstab)
	}
	list, err := m.List(ctx)
	if err != nil || len(list) != 1 || list[0].Source != "nas.local:/volume1/My Movies" || !list[0].ReadOnly || list[0].Options != "vers=4.1" || !list[0].Mounted {
		t.Fatalf("%+v %v", list, err)
	}
	if _, err := m.Add(ctx, Spec{Name: "movies", Kind: "nfs", Source: "nas:/x"}); err == nil {
		t.Fatal("added a duplicate")
	}
	if err := m.Remove(ctx, "movies"); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(m.Root, "etc/fstab"))
	if string(b) != "UUID=abc / ext4 defaults 0 1\n" || f.mounted["/srv/media/movies"] {
		t.Fatalf("%q", b)
	}
}

func TestSMBCredentialsAndRollback(t *testing.T) {
	m, f := newMgr(t)
	ctx := context.Background()
	if _, err := m.Add(ctx, Spec{Name: "music", Kind: "smb", Source: `\\nas\music`, Username: "media", Password: "s3cret", Domain: "HOME"}); err != nil {
		t.Fatal(err)
	}
	cred := filepath.Join(m.Root, "etc/fleet-agent/mounts/music.cred")
	st, err := os.Stat(cred)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", st, err)
	}
	b, _ := os.ReadFile(cred)
	if string(b) != "username=media\npassword=s3cret\ndomain=HOME\n" {
		t.Fatalf("%q", b)
	}
	fs, _ := os.ReadFile(filepath.Join(m.Root, "etc/fstab"))
	if strings.Contains(string(fs), "s3cret") || !strings.Contains(string(fs), "//nas/music /srv/media/music cifs ") || !strings.Contains(string(fs), "credentials=/etc/fleet-agent/mounts/music.cred") {
		t.Fatal(string(fs))
	}
	list, _ := m.List(ctx)
	if len(list) != 1 || list[0].Kind != "smb" || list[0].Username != "media" {
		t.Fatalf("%+v", list)
	}

	f.failOn = "mount /srv/media/photos"
	_, err = m.Add(ctx, Spec{Name: "photos", Kind: "smb", Source: "//nas/photos", Username: "x", Password: "y"})
	if err == nil || !strings.Contains(err.Error(), "refused access") {
		t.Fatal(err)
	}
	fs2, _ := os.ReadFile(filepath.Join(m.Root, "etc/fstab"))
	if string(fs2) != string(fs) {
		t.Fatalf("fstab changed after a failed mount:\n%s", fs2)
	}
	if _, err := os.Stat(filepath.Join(m.Root, "etc/fleet-agent/mounts/photos.cred")); !os.IsNotExist(err) {
		t.Fatal("credentials left behind")
	}
}

func TestValidate(t *testing.T) {
	bad := []Spec{
		{Name: "../etc", Kind: "nfs", Source: "nas:/x"},
		{Name: "a", Kind: "nfs", Source: "nas/x"},
		{Name: "a", Kind: "nfs", Source: "nas:/x", Username: "u"},
		{Name: "a", Kind: "smb", Source: "//nas/x,uid=0"},
		{Name: "a", Kind: "smb", Source: "//nas/x", Username: "u\npassword=x"},
		{Name: "a", Kind: "nfs", Source: "nas:/x", Options: "exec,suid"},
		{Name: "a", Kind: "nfs", Source: "nas:/x", Options: "credentials=/etc/shadow"},
		{Name: "a", Kind: "ext4", Source: "/dev/sda"},
	}
	for _, s := range bad {
		if err := s.Validate(); err == nil {
			t.Errorf("%+v passed", s)
		}
	}
}

func TestTestDoesNotTouchFstab(t *testing.T) {
	m, f := newMgr(t)
	before, _ := os.ReadFile(filepath.Join(m.Root, "etc/fstab"))
	n, _, err := m.Test(context.Background(), Spec{Kind: "smb", Source: "//nas/media", Username: "u", Password: "p"})
	if err != nil || n != 0 {
		t.Fatal(n, err)
	}
	after, _ := os.ReadFile(filepath.Join(m.Root, "etc/fstab"))
	if string(before) != string(after) || len(f.calls) != 2 || !strings.HasPrefix(f.calls[0], "mount -t cifs -o ro,credentials=") || !strings.HasPrefix(f.calls[1], "umount ") {
		t.Fatalf("%v", f.calls)
	}
	left, _ := os.ReadDir(filepath.Join(m.Root, "tmp"))
	if len(left) != 0 {
		t.Fatalf("left %v", left)
	}
}
