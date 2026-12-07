package pve

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type fake struct {
	calls   []string
	answers map[string]string // command line prefix => stdout (longest wins)
	errs    map[string]string
	polls   int
	hook    func(line string) (string, bool) // answers first when it says so
}

func (f *fake) run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)
	if f.hook != nil {
		if out, ok := f.hook(line); ok {
			return []byte(out), nil
		}
	}
	best := ""
	for k := range f.answers {
		if strings.HasPrefix(line, k) && len(k) > len(best) {
			best = k
		}
	}
	for k, e := range f.errs {
		if strings.HasPrefix(line, k) {
			return nil, errors.New(e)
		}
	}
	if strings.Contains(line, "/status --output-format") && strings.Contains(line, "/tasks/") {
		f.polls++
		if f.polls < 2 {
			return []byte(`{"status":"running"}`), nil
		}
	}
	return []byte(f.answers[best]), nil
}

const resources = `[{"vmid":101,"type":"qemu","name":"web","node":"pve1","status":"running","cpu":0.05,"maxcpu":4,"mem":2147483648,"maxmem":4294967296,"uptime":3600,"template":0},
{"vmid":200,"type":"lxc","name":"db","node":"pve2","status":"stopped","maxcpu":2,"maxmem":1073741824,"template":0},
{"vmid":9000,"type":"qemu","name":"tmpl","node":"pve1","status":"stopped","template":1}]`

func newPVE() (*PVE, *fake) {
	f := &fake{answers: map[string]string{"pvesh get /cluster/resources": resources}, errs: map[string]string{}}
	return &PVE{Run: f.run, Look: func(string) bool { return true }, Sleep: func(time.Duration) {}}, f
}

func (f *fake) called(p string) bool {
	for _, c := range f.calls {
		if strings.HasPrefix(c, p) {
			return true
		}
	}
	return false
}

func TestGuestsAndDetail(t *testing.T) {
	p, f := newPVE()
	g, err := p.Guests(context.Background())
	if err != nil || len(g) != 3 || g[0].VMID != 101 || g[1].Node != "pve2" || g[2].Template != 1 {
		t.Fatalf("%+v %v", g, err)
	}
	f.answers["pvesh get /nodes/pve2/lxc/200/config"] = `{"cores":2,"memory":1024,"hostname":"db","rootfs":"local-lvm:vm-200-disk-0,size=8G"}`
	f.answers["pvesh get /nodes/pve2/lxc/200/snapshot"] = `[{"name":"before-upgrade","snaptime":1764000000,"description":"pre 16"},{"name":"current","description":"You are here!"}]`
	f.answers["pvesh get /nodes/pve2/storage"] = `[{"storage":"local","type":"dir","avail":100,"total":200,"active":1},{"storage":"pbs","type":"pbs","active":0}]`
	f.answers["pvesh get /nodes/pve2/storage/local/content"] = `[{"volid":"local:backup/vzdump-lxc-200-2026_11_27-01_00_00.tar.zst","size":12345,"ctime":1764200000,"format":"tar.zst"}]`
	d, err := p.Detail(context.Background(), 200)
	if err != nil {
		t.Fatal(err)
	}
	if d.Config["hostname"] != "db" || len(d.Snapshots) != 1 || d.Snapshots[0].Name != "before-upgrade" || len(d.Backups) != 1 || d.Backups[0].Storage != "local" || len(d.Storages) != 2 {
		t.Fatalf("%+v", d)
	}
	if f.called("pvesh get /nodes/pve2/storage/pbs/content") {
		t.Fatal("read an inactive storage")
	}
	if _, err := p.Detail(context.Background(), 555); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

func TestActionWaitsForTheTask(t *testing.T) {
	p, f := newPVE()
	upid := "UPID:pve1:0000ABCD:00112233:6748A1B2:qmshutdown:101:root@pam:"
	f.answers["pvesh create /nodes/pve1/qemu/101/status/shutdown"] = `"` + upid + `"`
	f.answers["pvesh get /nodes/pve1/tasks/"+upid+"/status"] = `{"status":"stopped","exitstatus":"OK"}`
	f.answers["pvesh get /nodes/pve1/tasks/"+upid+"/log"] = `[{"n":1,"t":"shutting down"},{"n":2,"t":"TASK OK"}]`
	var out bytes.Buffer
	got, err := p.Action(context.Background(), 101, "shutdown", &out)
	if err != nil || got != upid {
		t.Fatalf("%s %v", got, err)
	}
	if !strings.Contains(out.String(), "TASK OK") || strings.Count(out.String(), "shutting down") != 1 || f.polls < 2 {
		t.Fatalf("%q polls %d", out.String(), f.polls)
	}
	for _, bad := range []struct {
		id  int
		act string
	}{{101, "destroy"}, {9000, "start"}, {200, "suspend"}, {5, "start"}} {
		if _, err := p.Action(context.Background(), bad.id, bad.act, nil); err == nil {
			t.Fatalf("%v accepted", bad)
		}
	}
}

func TestTaskFailureSaysWhy(t *testing.T) {
	p, f := newPVE()
	upid := "UPID:pve2:1:2:3:vzdump:200:root@pam:"
	f.answers["pvesh create /nodes/pve2/vzdump"] = `"` + upid + `"`
	f.answers["pvesh get /nodes/pve2/tasks/"+upid+"/status"] = `{"status":"stopped","exitstatus":"job errors"}`
	f.answers["pvesh get /nodes/pve2/tasks/"+upid+"/log"] = `[{"n":1,"t":"INFO: starting new backup job"},{"n":2,"t":"ERROR: Backup of VM 200 failed - no space left on device"},{"n":3,"t":"INFO: Failed at 2026-11-28"}]`
	err := p.RunBackup(context.Background(), 200, "local", "snapshot", "before upgrade", true, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "no space left") {
		t.Fatalf("%v", err)
	}
	if !f.called("pvesh create /nodes/pve2/vzdump --output-format json --vmid 200 --storage local --mode snapshot --compress zstd --notes-template before upgrade --protected 1") {
		t.Fatalf("%v", f.calls)
	}
	if err := p.RunBackup(context.Background(), 200, "local; rm", "snapshot", "", false, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestSnapshotsAndBackupDelete(t *testing.T) {
	p, f := newPVE()
	f.answers["pvesh create /nodes/pve1/qemu/101/snapshot"] = `"UPID:pve1:1:2:3:qmsnapshot:101:root@pam:"`
	f.answers["pvesh get /nodes/pve1/tasks/"] = `{"status":"stopped","exitstatus":"OK"}`
	if err := p.TakeSnapshot(context.Background(), 101, "pre-update", "before apt upgrade", true, nil); err != nil {
		t.Fatal(err)
	}
	if !f.called("pvesh create /nodes/pve1/qemu/101/snapshot --output-format json --snapname pre-update --description before apt upgrade --vmstate 1") {
		t.Fatalf("%v", f.calls)
	}
	if err := p.TakeSnapshot(context.Background(), 101, "bad name!", "", false, nil); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	f.answers["pvesh create /nodes/pve1/qemu/101/snapshot/pre-update/rollback"] = `"UPID:pve1:1:2:3:qmrollback:101:root@pam:"`
	if err := p.Rollback(context.Background(), 101, "pre-update", nil); err != nil {
		t.Fatal(err)
	}
	f.answers["pvesh delete /nodes/pve1/qemu/101/snapshot/pre-update"] = `"UPID:pve1:1:2:3:qmdelsnapshot:101:root@pam:"`
	if err := p.DeleteSnapshot(context.Background(), 101, "pre-update", nil); err != nil {
		t.Fatal(err)
	}
	if err := p.DeleteBackup(context.Background(), "local:backup/vzdump-qemu-101-2026_11_27-01_00_00.vma.zst"); err != nil || !f.called("pvesm free local:backup/vzdump-qemu-101") {
		t.Fatal(err)
	}
	for _, bad := range []string{"local:vm-101-disk-0", "local:backup/../../etc/passwd", "x; rm -rf /"} {
		if err := p.DeleteBackup(context.Background(), bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v", bad, err)
		}
	}
}

func TestTaskID(t *testing.T) {
	cases := map[string]string{
		`"UPID:pve2:0001C65D:0287BD08:6B10809E:vzcreate:210:root@pam:"`:                                                                           "UPID:pve2:0001C65D:0287BD08:6B10809E:vzcreate:210:root@pam:",
		"extracting archive '/var/lib/vz/template/cache/debian.tar.zst'\nTotal bytes read: 1\n\"UPID:pve2:00A:00B:6B1:vzcreate:210:root@pam:\"\n": "UPID:pve2:00A:00B:6B1:vzcreate:210:root@pam:",
		"UPID:pve2:00A:00B:6B1:vzstart:210:root@pam:\n":                                                                                           "UPID:pve2:00A:00B:6B1:vzstart:210:root@pam:",
		`null`: "",
		"done": "done",
	}
	for in, want := range cases {
		if got := taskID([]byte(in)); got != want {
			t.Errorf("taskID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTaskErrorNamesTheBackupReason(t *testing.T) {
	p, f := newPVE()
	f.answers["pvesh get /nodes/pve2/tasks/UPID:x/log"] = `[{"n":1,"t":"INFO: Starting Backup of VM 213 (lxc)"},
{"n":2,"t":"INFO: /bin/bash: line 1: /hddpool/pve/dump/vzdump-lxc-213.tar.dat: No such file or directory"},
{"n":3,"t":"INFO: cleanup temporary 'vzdump' snapshot"},
{"n":4,"t":"ERROR: Backup of VM 213 failed - command 'set -o pipefail && tar cpf - ./ | zstd >/hddpool/pve/dump/x.tar.dat' failed: exit code 1"},
{"n":5,"t":"INFO: Failed at 2026-12-03 14:39:45"},
{"n":6,"t":"TASK ERROR: job errors"}]`
	got := p.taskError(context.Background(), "/nodes/pve2/tasks/UPID:x", "job errors")
	want := "ERROR: Backup of VM 213 failed: /bin/bash: line 1: /hddpool/pve/dump/vzdump-lxc-213.tar.dat: No such file or directory"
	if got != want {
		t.Fatalf("got %q", got)
	}
}
