package failover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denny-bold/fleet-console/agent/internal/dbadmin"
	"github.com/denny-bold/fleet-console/agent/internal/migrate"
	"github.com/denny-bold/fleet-console/agent/internal/stack"
)

type fakeRun struct {
	cmds []stack.Cmd
	real bool
}

func (f *fakeRun) Run(ctx context.Context, c stack.Cmd, out io.Writer) error {
	f.cmds = append(f.cmds, c)
	if f.real {
		x := exec.CommandContext(ctx, c.Name, c.Args...)
		x.Stdout, x.Stderr = out, out
		return x.Run()
	}
	return nil
}

type fakeDB struct {
	engine  string
	sql     []string
	imports []string
	rows    *dbadmin.QueryOutput
}

func (f *fakeDB) Find(_ context.Context, id string) (*dbadmin.Instance, error) {
	if id == "missing" {
		return nil, errors.New("not_found")
	}
	return &dbadmin.Instance{ID: id, Engine: f.engine}, nil
}

func (f *fakeDB) Export(_ context.Context, _ *dbadmin.Instance, db, dest string) (int64, error) {
	return 5, os.WriteFile(dest, []byte("dump "+db), 0o600)
}

func (f *fakeDB) Import(_ context.Context, _ *dbadmin.Instance, db, path string, create bool) error {
	f.imports = append(f.imports, db+" <- "+filepath.Base(path))
	return nil
}

func (f *fakeDB) Query(_ context.Context, _ *dbadmin.Instance, db, sql string, readOnly bool, _ int) (*dbadmin.QueryOutput, error) {
	f.sql = append(f.sql, sql)
	if f.rows != nil && readOnly {
		return f.rows, nil
	}
	return &dbadmin.QueryOutput{}, nil
}

func TestCheckPath(t *testing.T) {
	for _, ok := range []string{"/var/www/shop", "/home/shop/public_html", "/srv/apps/shop/shared"} {
		if _, err := CheckPath(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "relative/x", "/", "/var", "/etc/nginx", "/var/www", "/usr/local/x", "/var/lib/mysql/x", "/root/site", "/home"} {
		if _, err := CheckPath(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPushSendsFoldersThenManifest(t *testing.T) {
	dir := t.TempDir()
	site := filepath.Join(dir, "srv", "shop")
	_ = os.MkdirAll(site, 0o755)
	r := &fakeRun{}
	m := &Manager{Dir: filepath.Join(dir, "fo"), Keys: &migrate.Exporter{Dir: filepath.Join(dir, "keys")}, DB: &fakeDB{engine: "mariadb"}, Run: r}
	var out bytes.Buffer
	res, err := m.Push(context.Background(), PushArgs{ID: "failover-0007", Host: "10.0.0.9", Port: 22, HostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGV4YW1wbGVrZXlleGFtcGxla2V5",
		RemoteUser: "fleetxfer", RemoteDir: "/var/lib/fleet-import/failover-0007/in", Paths: []string{site}, Excludes: []string{"storage/cache"},
		Databases: []Database{{Instance: "host:mysql", DB: "shop"}}}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if res.Paths != 1 || res.Databases != 1 || res.DumpBytes != 5 {
		t.Fatalf("result %+v", res)
	}
	if len(r.cmds) != 2 {
		t.Fatalf("want 2 rsyncs, got %d", len(r.cmds))
	}
	files := strings.Join(r.cmds[0].Args, " ")
	if !strings.Contains(files, "--delete") || !strings.Contains(files, "--exclude=storage/cache") || !strings.HasSuffix(files, site+"/ fleetxfer@10.0.0.9:/var/lib/fleet-import/failover-0007/in/files/0/") {
		t.Fatalf("files rsync: %s", files)
	}
	if meta := r.cmds[1].Args; meta[len(meta)-1] != "fleetxfer@10.0.0.9:/var/lib/fleet-import/failover-0007/in/meta/" {
		t.Fatalf("meta rsync: %v", meta)
	}
	// What rsync's receiver is asked to run must pass the guard.
	if _, err := migrate.GuardArgs("rsync --server -logDtpre.iLsfxCIvu --delete --partial --safe-links . /var/lib/fleet-import/failover-0007/in/files/0/", "/var/lib/fleet-import/failover-0007/in"); err != nil {
		t.Fatalf("guard: %v", err)
	}
	if _, err := m.Push(context.Background(), PushArgs{ID: "failover-0007", Host: "10.0.0.9", Port: 22, HostKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGV4YW1wbGVrZXlleGFtcGxla2V5",
		RemoteUser: "fleetxfer", RemoteDir: "/x", Paths: []string{"/etc"}}, &out); err == nil {
		t.Fatal("pushed /etc")
	}
}

func TestApplyCopiesAndLoads(t *testing.T) {
	if _, err := exec.LookPath("rsync"); err != nil {
		t.Skip("no rsync")
	}
	dir := t.TempDir()
	in := filepath.Join(dir, "import", "failover-0007", "in")
	_ = os.MkdirAll(filepath.Join(in, "files", "0"), 0o755)
	_ = os.MkdirAll(filepath.Join(in, "meta"), 0o755)
	_ = os.WriteFile(filepath.Join(in, "files", "0", "index.php"), []byte("new"), 0o644)
	_ = os.WriteFile(filepath.Join(in, "meta", "db-0.sql.gz"), []byte("dump"), 0o600)
	man, _ := json.Marshal(map[string]any{"at": "2026-12-01T20:00:00Z", "paths": []string{"/srv/shop"}, "databases": []map[string]string{{"instance": "host:postgres", "db": "shop", "file": "db-0.sql.gz"}}})
	_ = os.WriteFile(filepath.Join(in, "meta", "manifest.json"), man, 0o600)
	target := filepath.Join(dir, "srv", "shop")
	_ = os.MkdirAll(target, 0o755)
	_ = os.WriteFile(filepath.Join(target, "stale.txt"), []byte("old"), 0o644)
	db := &fakeDB{engine: "postgres"}
	var chowned int
	m := &Manager{InDir: filepath.Join(dir, "import"), DB: db, Run: &fakeRun{real: true}, Chown: func(string, int, int) error { chowned++; return nil }}
	res, err := m.Apply(context.Background(), "failover-0007", []Target{{Index: 0, Path: target}}, []Database{{Instance: "host:postgres", DB: "shop"}}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if res.Paths != 1 || res.Databases != 1 || res.At.Year() != 2026 {
		t.Fatalf("result %+v", res)
	}
	if b, _ := os.ReadFile(filepath.Join(target, "index.php")); string(b) != "new" {
		t.Fatal("file not copied")
	}
	if _, err := os.Stat(filepath.Join(target, "stale.txt")); err == nil {
		t.Fatal("stale file kept")
	}
	if chowned < 2 {
		t.Fatal("owner not kept")
	}
	if len(db.imports) != 1 || db.imports[0] != "shop__fo_new <- db-0.sql.gz" {
		t.Fatalf("imports %v", db.imports)
	}
	if !strings.Contains(strings.Join(db.sql, "\n"), `ALTER DATABASE "shop__fo_new" RENAME TO "shop"`) {
		t.Fatalf("no swap: %v", db.sql)
	}
	if _, err := m.Apply(context.Background(), "failover-0007", []Target{{Index: 3, Path: target}}, nil, io.Discard); err == nil {
		t.Fatal("unknown folder index accepted")
	}
}

func TestLagAndPromote(t *testing.T) {
	s := func(v string) *string { return &v }
	db := &fakeDB{engine: "mariadb", rows: &dbadmin.QueryOutput{Results: []dbadmin.Result{{
		Columns: []string{"Slave_IO_Running", "Slave_SQL_Running", "Seconds_Behind_Master"},
		Rows:    [][]*string{{s("Yes"), s("Yes"), s("4")}},
	}}}}
	m := &Manager{DB: db, Run: &fakeRun{}}
	n, detail, err := m.Lag(context.Background(), "host:mysql")
	if err != nil || n != 4 || detail != "replicating" {
		t.Fatalf("lag %d %q %v", n, detail, err)
	}
	db.rows.Results[0].Rows[0][0] = s("No")
	if n, _, _ := m.Lag(context.Background(), "host:mysql"); n != -1 {
		t.Fatalf("stopped replication = %d", n)
	}
	r := &fakeRun{}
	m.Run = r
	if err := m.Promote(context.Background(), "host:mysql", "systemctl start shop-worker", io.Discard); err != nil {
		t.Fatal(err)
	}
	if last := db.sql[len(db.sql)-1]; !strings.Contains(last, "RESET SLAVE ALL") {
		t.Fatalf("promote sql %q", last)
	}
	if len(r.cmds) != 1 || r.cmds[0].Name != "bash" {
		t.Fatalf("script %v", r.cmds)
	}
}
