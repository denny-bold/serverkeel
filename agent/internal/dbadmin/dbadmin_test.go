package dbadmin

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type call struct {
	name  string
	args  []string
	env   []string
	stdin string
}

type fake struct {
	calls  []call
	answer func(c call) (string, error)
}

func (f *fake) run(_ context.Context, c Cmd) error {
	var in string
	if c.Stdin != nil {
		b, _ := io.ReadAll(c.Stdin)
		in = string(b)
	}
	cl := call{c.Name, c.Args, c.Env, in}
	f.calls = append(f.calls, cl)
	out, err := f.answer(cl)
	if c.Stdout != nil {
		_, _ = io.WriteString(c.Stdout, out)
	}
	return err
}

func (c call) line() string { return c.name + " " + strings.Join(c.args, " ") }

func admin(f *fake, progs ...string) *Admin {
	have := map[string]bool{}
	for _, p := range progs {
		have[p] = true
	}
	return &Admin{Run: f.run, Look: func(n string) bool { return have[n] }, Exists: func(p string) bool { return have[p] },
		Read: func(string) ([]byte, error) { return []byte("pleskpw\n"), nil }}
}

func TestDetectHostMySQLFallsBackToDebianCnf(t *testing.T) {
	f := &fake{answer: func(c call) (string, error) {
		if strings.Contains(c.line(), "debian.cnf") {
			return "10.11.6-MariaDB-0+deb12u1\n", nil
		}
		return "", &CmdError{Msg: "ERROR 1698 (28000): Access denied for user 'root'@'localhost'"}
	}}
	a := admin(f, "mariadb", "mariadbd", "/etc/mysql/debian.cnf")
	list := a.Instances(context.Background(), true)
	if len(list) != 1 || list[0].Engine != "mariadb" || list[0].Version != "10.11.6" || list[0].Error != "" {
		t.Fatalf("got %+v", list[0])
	}
	// Later commands use the login that worked.
	_, _ = a.exec(context.Background(), list[0], "", "SELECT 1")
	if last := f.calls[len(f.calls)-1]; last.args[0] != "--defaults-file=/etc/mysql/debian.cnf" || last.stdin != "SELECT 1" {
		t.Fatalf("exec: %+v", last)
	}
}

func TestDetectReportsInstalledButLockedOut(t *testing.T) {
	f := &fake{answer: func(call) (string, error) { return "", &CmdError{Msg: "Access denied"} }}
	list := admin(f, "mysql", "mysqld").Instances(context.Background(), true)
	if len(list) != 1 || !strings.Contains(list[0].Error, "can't sign in as root") {
		t.Fatalf("got %+v", list)
	}
	if _, err := admin(f, "mysql", "mysqld").Find(context.Background(), "host:mysql"); !errors.Is(err, ErrDenied) {
		t.Fatalf("find: %v", err)
	}
}

func TestDetectDockerContainers(t *testing.T) {
	f := &fake{answer: func(c call) (string, error) {
		l := c.line()
		switch {
		case strings.HasPrefix(l, "docker ps"):
			return "app-db-1\tpostgres:16-alpine\nshop-mysql\tmysql:8.4\nexporter\tprom/mysqld-exporter\nweb\tnginx\n", nil
		case strings.Contains(l, "printenv POSTGRES_USER"):
			return "app\n", nil
		case strings.Contains(l, "SHOW server_version"):
			return "16.4\n", nil
		case strings.Contains(l, "SELECT VERSION()"):
			return "8.4.2\n", nil
		}
		return "", nil
	}}
	list := admin(f, "docker").Instances(context.Background(), true)
	if len(list) != 2 {
		t.Fatalf("got %d: %+v", len(list), list)
	}
	pg, my := list[0], list[1]
	if pg.ID != "docker:app-db-1" || pg.Engine != "postgres" || pg.pgUser != "app" || pg.pgMajor != 16 {
		t.Fatalf("pg %+v", pg)
	}
	if my.ID != "docker:shop-mysql" || my.Engine != "mysql" || my.Version != "8.4.2" {
		t.Fatalf("mysql %+v", my)
	}
	c := admin(f, "docker").psql(pg, "shop", true, "-c", "x")
	if strings.Join(c.Args, " ") != "exec -i app-db-1 env PGOPTIONS=-c default_transaction_read_only=on psql -U app -X -v ON_ERROR_STOP=1 -d shop -c x" {
		t.Fatalf("psql: %v", c.Args)
	}
	m := admin(f, "docker").mysql(my, "shop", "-N")
	if m.Args[3] != "sh" || !strings.Contains(m.Args[5], "MYSQL_ROOT_PASSWORD") || m.Args[len(m.Args)-1] != "shop" {
		t.Fatalf("mysql: %v", m.Args)
	}
	for _, a := range m.Args {
		if strings.Contains(a, "MYSQL_PWD=") && !strings.Contains(a, "export") {
			t.Fatalf("password on the command line: %v", m.Args)
		}
	}
}

func myInst() *Instance { return &Instance{ID: "host:mysql", Engine: "mysql", Where: "host"} }
func pgInst() *Instance {
	return &Instance{ID: "host:postgres", Engine: "postgres", Where: "host", pgMajor: 16}
}

func TestDatabasesAndUsersMySQL(t *testing.T) {
	f := &fake{answer: func(c call) (string, error) {
		switch {
		case strings.Contains(c.stdin, "SCHEMATA"):
			return "mysql\tutf8mb4\tutf8mb4_general_ci\t2654208\t31\nshop\tutf8mb4\tutf8mb4_unicode_ci\t1048576.0000\t12\n", nil
		case strings.Contains(c.stdin, "FROM mysql.user"):
			return "root\tlocalhost\tunix_socket\t1\nshop\tlocalhost\tmysql_native_password\t0\nshop\t%\tcaching_sha2_password\t0\n", nil
		case strings.Contains(c.stdin, "FROM mysql.db"):
			return "shop\tlocalhost\tshop\\_main\tY\tY\tY\tY\tY\tY\tY\tY\tY\tY\tY\n" +
				"shop\t%\treports\tY\tN\tN\tN\tN\tN\tN\tN\tN\tY\tN\n", nil
		}
		return "", nil
	}}
	a := admin(f, "mysql")
	dbs, err := a.Databases(context.Background(), myInst())
	if err != nil || len(dbs) != 2 || !dbs[0].System || dbs[1].Size != 1048576 || dbs[1].Tables != 12 {
		t.Fatalf("dbs %+v %v", dbs, err)
	}
	users, err := a.Users(context.Background(), myInst())
	if err != nil || len(users) != 3 {
		t.Fatalf("users %+v %v", users, err)
	}
	if !users[0].System || !users[0].Super {
		t.Fatalf("root %+v", users[0])
	}
	if g := users[1].Grants; len(g) != 1 || g[0].DB != "shop_main" || g[0].Level != "all" {
		t.Fatalf("shop@localhost %+v", g)
	}
	if g := users[2].Grants; len(g) != 1 || g[0].Level != "readonly" {
		t.Fatalf("shop@%% %+v", g)
	}
}

func TestMySQLWrites(t *testing.T) {
	f := &fake{answer: func(call) (string, error) { return "", nil }}
	a := admin(f, "mysql")
	ctx := context.Background()
	in := myInst()
	if err := a.CreateDatabase(ctx, in, "shop_main", "", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := a.CreateUser(ctx, in, "shop", "", "S3cret-pass!", "shop_main", "readwrite"); err != nil {
		t.Fatal(err)
	}
	var sql []string
	for _, c := range f.calls {
		sql = append(sql, strings.TrimSpace(c.stdin))
		for _, x := range c.args {
			if strings.Contains(x, "S3cret") {
				t.Fatal("password on the command line")
			}
		}
	}
	want := []string{
		"CREATE DATABASE `shop_main` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;",
		"CREATE USER 'shop'@'localhost' IDENTIFIED BY 'S3cret-pass!';",
		"REVOKE ALL PRIVILEGES ON `shop\\_main`.* FROM 'shop'@'localhost';",
		"GRANT SELECT, INSERT, UPDATE, DELETE, CREATE TEMPORARY TABLES, LOCK TABLES, EXECUTE, SHOW VIEW ON `shop\\_main`.* TO 'shop'@'localhost';",
	}
	if strings.Join(sql, "\n") != strings.Join(want, "\n") {
		t.Fatalf("sql:\n%s", strings.Join(sql, "\n"))
	}
	for _, bad := range []error{
		a.CreateDatabase(ctx, in, "x`; DROP", "", "", ""),
		a.CreateUser(ctx, in, "u", "", "short", "", ""),
		a.CreateUser(ctx, in, "u", "", "has'quote-long", "", ""),
		a.CreateUser(ctx, in, "u", "evil'host", "longenough1", "", ""),
		a.Grant(ctx, in, "u", "", "db", "owner"),
	} {
		if !errors.Is(bad, ErrInvalid) {
			t.Fatalf("want invalid, got %v", bad)
		}
	}
	for _, bad := range []error{a.DropDatabase(ctx, in, "mysql"), a.DropUser(ctx, in, "root", "localhost"), a.SetPassword(ctx, in, "debian-sys-maint", "localhost", "longenough1")} {
		if !errors.Is(bad, ErrDenied) {
			t.Fatalf("want denied, got %v", bad)
		}
	}
}

func TestPostgresWrites(t *testing.T) {
	f := &fake{answer: func(call) (string, error) { return "", nil }}
	a := admin(f, "psql")
	ctx := context.Background()
	in := pgInst()
	if err := a.CreateDatabase(ctx, in, "app", "", "", "app_user"); err != nil {
		t.Fatal(err)
	}
	if err := a.DropDatabase(ctx, in, "old"); err != nil {
		t.Fatal(err)
	}
	if err := a.Grant(ctx, in, "reader", "", "app", "readonly"); err != nil {
		t.Fatal(err)
	}
	all := ""
	for _, c := range f.calls {
		if c.name != "runuser" || c.args[0] != "-u" || c.args[1] != "postgres" {
			t.Fatalf("not run as postgres: %v", c.line())
		}
		all += c.stdin
	}
	for _, s := range []string{`CREATE DATABASE "app" OWNER "app_user";`, `DROP DATABASE "old" WITH (FORCE);`, `GRANT CONNECT ON DATABASE "app" TO "reader";`,
		`GRANT SELECT ON ALL TABLES IN SCHEMA public TO "reader";`, `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO "reader";`} {
		if !strings.Contains(all, s) {
			t.Fatalf("missing %s in\n%s", s, all)
		}
	}
	// The grant statements for tables run inside the database itself.
	if last := f.calls[len(f.calls)-1]; !strings.Contains(last.line(), "-d app") {
		t.Fatalf("grant ran in %v", last.line())
	}
}

func TestPostgresUsers(t *testing.T) {
	f := &fake{answer: func(c call) (string, error) {
		switch {
		case strings.Contains(c.stdin, "FROM pg_roles WHERE"):
			return "app\tf\tt\npostgres\tt\tt\nreader\tf\tt\n", nil
		case strings.Contains(c.stdin, "aclexplode"):
			return "app\treader\tCONNECT\n", nil
		case strings.Contains(c.stdin, "pg_get_userbyid(d.datdba) FROM"):
			return "app\tapp\npostgres\tpostgres\n", nil
		}
		return "", nil
	}}
	users, err := admin(f, "psql").Users(context.Background(), pgInst())
	if err != nil || len(users) != 3 {
		t.Fatalf("%+v %v", users, err)
	}
	if users[0].Grants[0].Level != "owner" || !users[1].System || users[2].Grants[0].Level != "access" {
		t.Fatalf("%+v", users)
	}
}

func TestQueryMySQLXML(t *testing.T) {
	xmlOut := `<?xml version="1.0"?>

<resultset statement="SELECT id, name, note FROM t" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
  <row>
	<field name="id">1</field>
	<field name="name">a &amp; b</field>
	<field name="note" xsi:nil="true" />
  </row>
  <row>
	<field name="id">2</field>
	<field name="name">line1
line2</field>
	<field name="note"></field>
  </row>
</resultset>
<?xml version="1.0"?>

<resultset statement="SELECT 1 FROM dual WHERE 0" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
</resultset>
`
	f := &fake{answer: func(call) (string, error) { return xmlOut, nil }}
	out, err := admin(f, "mysql").Query(context.Background(), myInst(), "shop", "SELECT ...", true, 1)
	if err != nil || len(out.Results) != 2 {
		t.Fatalf("%+v %v", out, err)
	}
	r := out.Results[0]
	if strings.Join(r.Columns, ",") != "id,name,note" || r.Total != 2 || !r.Truncated || len(r.Rows) != 1 {
		t.Fatalf("%+v", r)
	}
	if *r.Rows[0][1] != "a & b" || r.Rows[0][2] != nil {
		t.Fatalf("row %v", r.Rows[0])
	}
	if out.Results[1].Message == "" {
		t.Fatalf("empty result has no message")
	}
	if !strings.Contains(f.calls[0].line(), "--init-command=SET SESSION TRANSACTION READ ONLY") {
		t.Fatalf("read-only not set: %s", f.calls[0].line())
	}
}

func TestQueryPsqlHTML(t *testing.T) {
	out := `CREATE TABLE
INSERT 0 2
<table border="1">
  <tr>
    <th align="center">id</th>
    <th align="center">name</th>
  </tr>
  <tr valign="top">
    <td align="right">1</td>
    <td align="left">x &lt;y&gt;<br />
z</td>
  </tr>
  <tr valign="top">
    <td align="right">2</td>
    <td align="left">\N</td>
  </tr>
  <tr valign="top">
    <td align="right">3</td>
    <td align="left">&nbsp; </td>
  </tr>
</table>
`
	f := &fake{answer: func(call) (string, error) {
		return out, &CmdError{Msg: "psql:<stdin>:4: ERROR:  relation \"nope\" does not exist\nLINE 1: select * from nope"}
	}}
	res, err := admin(f, "psql").Query(context.Background(), pgInst(), "app", "...", false, 100)
	if err != nil || len(res.Results) != 3 {
		t.Fatalf("%+v %v", res, err)
	}
	if res.Results[0].Message != "CREATE TABLE" || res.Results[1].Message != "INSERT 0 2" {
		t.Fatalf("%+v", res.Results)
	}
	r := res.Results[2]
	if *r.Rows[0][1] != "x <y>\nz" || r.Rows[1][1] != nil || *r.Rows[2][1] != "" || r.Total != 3 {
		t.Fatalf("%+v", r.Rows)
	}
	if !strings.HasPrefix(res.Error, `Line 4: relation "nope" does not exist`) {
		t.Fatalf("error %q", res.Error)
	}
	if strings.Contains(f.calls[0].line(), "PGOPTIONS") {
		t.Fatal("read-only set when it was off")
	}
}

func TestExportImport(t *testing.T) {
	dir := t.TempDir()
	f := &fake{answer: func(c call) (string, error) {
		if c.name == "mysqldump" {
			return "CREATE TABLE t (a int);\n", nil
		}
		return "", nil
	}}
	a := admin(f, "mysql")
	ctx := context.Background()
	dest := filepath.Join(dir, "sub", "shop.sql.gz")
	size, err := a.Export(ctx, myInst(), "shop", dest)
	if err != nil || size == 0 {
		t.Fatalf("%d %v", size, err)
	}
	if !strings.Contains(f.calls[0].line(), "--single-transaction") || f.calls[0].args[len(f.calls[0].args)-1] != "shop" {
		t.Fatalf("dump %v", f.calls[0].line())
	}
	gz, _ := os.ReadFile(dest)
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := io.ReadAll(zr)
	if string(plain) != "CREATE TABLE t (a int);\n" {
		t.Fatalf("%q", plain)
	}
	if _, err := a.Export(ctx, myInst(), "shop", dest); !errors.Is(err, ErrInvalid) {
		t.Fatalf("overwrote: %v", err)
	}
	if _, err := a.Export(ctx, myInst(), "shop", filepath.Join(dir, "passwd")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-.sql name accepted: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "sub", ".*")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}

	// Import decompresses and feeds the client.
	f.calls = nil
	if err := a.Import(ctx, myInst(), "shop2", dest, false); err != nil {
		t.Fatal(err)
	}
	if c := f.calls[0]; c.stdin != "CREATE TABLE t (a int);\n" || c.args[len(c.args)-1] != "shop2" {
		t.Fatalf("import %+v", c)
	}
	// A failed dump leaves nothing behind.
	f.answer = func(call) (string, error) { return "partial", &CmdError{Msg: "mysqldump: Got error: 1044"} }
	if _, err := a.Export(ctx, myInst(), "shop", filepath.Join(dir, "bad.sql")); err == nil {
		t.Fatal("no error")
	}
	if _, err := os.Stat(filepath.Join(dir, "bad.sql")); err == nil {
		t.Fatal("half a dump left")
	}
}

func TestPostgresCustomArchiveUsesPgRestore(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "app.dump")
	_ = os.WriteFile(p, []byte("PGDMP\x01\x0e..."), 0o600)
	f := &fake{answer: func(call) (string, error) { return "", nil }}
	if err := admin(f, "psql").Import(context.Background(), pgInst(), "app", p, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.calls[0].line(), "pg_restore --no-owner --no-privileges --exit-on-error -d app") {
		t.Fatalf("%s", f.calls[0].line())
	}
	if err := admin(f, "mysql").Import(context.Background(), myInst(), "app", p, false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("mysql accepted a pg archive: %v", err)
	}
}
