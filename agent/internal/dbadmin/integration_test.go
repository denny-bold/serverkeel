package dbadmin

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRealServers runs against the MariaDB and PostgreSQL on this machine.
// FLEET_DB_IT=1 go test ./internal/dbadmin -run Real -v
func TestRealServers(t *testing.T) {
	if os.Getenv("FLEET_DB_IT") == "" {
		t.Skip("set FLEET_DB_IT=1 to run against local servers")
	}
	ctx := context.Background()
	a := &Admin{}
	list := a.Instances(ctx, true)
	if len(list) == 0 {
		t.Fatal("no instances")
	}
	for _, in := range list {
		t.Run(in.ID, func(t *testing.T) {
			if in.Error != "" {
				t.Fatal(in.Error)
			}
			t.Logf("%s %s %s", in.ID, in.Engine, in.Version)
			db, user := "fleet_it_db", "fleet_it_user"
			_ = a.DropUser(ctx, in, user, "localhost")
			_ = a.DropDatabase(ctx, in, db)
			_ = a.DropDatabase(ctx, in, db+"2")
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(a.CreateDatabase(ctx, in, db, "", "", ""))
			must(a.CreateUser(ctx, in, user, "localhost", "Long-enough-pass1", db, "readwrite"))
			out, err := a.Query(ctx, in, db, "CREATE TABLE t (id int primary key, name varchar(50), note text);\nINSERT INTO t VALUES (1, 'a & <b>', NULL), (2, 'line1\nline2', ''), (3, '  pad', 'x');\nSELECT * FROM t ORDER BY id;\nSELECT * FROM t WHERE id > 99;", false, 2)
			must(err)
			if out.Error != "" {
				t.Fatal(out.Error)
			}
			var sel *Result
			for i := range out.Results {
				if len(out.Results[i].Columns) == 3 {
					sel = &out.Results[i]
					break
				}
			}
			if sel == nil || sel.Total != 3 || !sel.Truncated || *sel.Rows[0][1] != "a & <b>" || sel.Rows[0][2] != nil || *sel.Rows[1][1] != "line1\nline2" || *sel.Rows[1][2] != "" {
				t.Fatalf("results %+v", out.Results)
			}
			t.Logf("row 3 not shown (limit 2); row 2 name %q", *sel.Rows[1][1])
			ro, err := a.Query(ctx, in, db, "DELETE FROM t", true, 10)
			must(err)
			if !strings.Contains(strings.ToLower(ro.Error), "read") {
				t.Fatalf("read-only delete went through: %+v", ro)
			}
			bad, _ := a.Query(ctx, in, db, "SELECT 1;\nSELEKT 2;", false, 10)
			if bad.Error == "" {
				t.Fatal("syntax error not reported")
			}
			t.Logf("error: %s", bad.Error)
			dbs, err := a.Databases(ctx, in)
			must(err)
			found := false
			for _, d := range dbs {
				found = found || d.Name == db
			}
			if !found {
				t.Fatal("db not listed")
			}
			users, err := a.Users(ctx, in)
			must(err)
			var u *User
			for i := range users {
				if users[i].Name == user {
					u = &users[i]
				}
			}
			if u == nil {
				t.Fatalf("user not listed")
			}
			t.Logf("grants %+v", u.Grants)
			if !in.Postgres() && (len(u.Grants) != 1 || u.Grants[0].Level != "readwrite" || u.Grants[0].DB != db) {
				t.Fatalf("grants %+v", u.Grants)
			}
			must(a.Grant(ctx, in, user, "localhost", db, "readonly"))
			must(a.SetPassword(ctx, in, user, "localhost", "Another-pass-22"))
			dir := t.TempDir()
			dump := filepath.Join(dir, db+".sql.gz")
			size, err := a.Export(ctx, in, db, dump)
			must(err)
			t.Logf("dump %d bytes", size)
			must(a.Import(ctx, in, db+"2", dump, true))
			cnt, err := a.Query(ctx, in, db+"2", "SELECT count(*) AS n FROM t", true, 10)
			must(err)
			if cnt.Error != "" || *cnt.Results[0].Rows[0][0] != "3" {
				t.Fatalf("import count %+v", cnt)
			}
			must(a.Revoke(ctx, in, user, "localhost", db))
			must(a.DropUser(ctx, in, user, "localhost"))
			must(a.DropDatabase(ctx, in, db))
			must(a.DropDatabase(ctx, in, db+"2"))
		})
	}
}
