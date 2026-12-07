package dbadmin

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Database is one database with its size.
type Database struct {
	Name      string `json:"name"`
	Owner     string `json:"owner,omitempty"`
	Charset   string `json:"charset,omitempty"`
	Collation string `json:"collation,omitempty"`
	Size      int64  `json:"size"`
	Tables    int    `json:"tables"` // -1: not counted (PostgreSQL)
	System    bool   `json:"system,omitempty"`
}

// Grant is what a user may do in one database.
type Grant struct {
	DB    string `json:"db"`
	Level string `json:"level"` // owner | all | readwrite | readonly | custom
	Privs string `json:"privs,omitempty"`
}

// User is one database login (MySQL: user@host; PostgreSQL: a role).
type User struct {
	Name   string  `json:"name"`
	Host   string  `json:"host,omitempty"`
	Auth   string  `json:"auth,omitempty"` // auth plugin (MySQL)
	Super  bool    `json:"super"`
	Login  bool    `json:"login"`
	System bool    `json:"system,omitempty"`
	Grants []Grant `json:"grants"`
}

// Databases lists the databases on an instance.
func (a *Admin) Databases(ctx context.Context, in *Instance) ([]Database, error) {
	var list []Database
	if in.Postgres() {
		rows, err := a.rows(ctx, in, "postgres", `SELECT d.datname, pg_get_userbyid(d.datdba), pg_encoding_to_char(d.encoding), d.datcollate,
  CASE WHEN has_database_privilege(d.datname, 'CONNECT') THEN pg_database_size(d.datname) ELSE 0 END
FROM pg_database d WHERE NOT d.datistemplate ORDER BY 1`)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if len(r) < 5 {
				continue
			}
			size, _ := strconv.ParseInt(r[4], 10, 64)
			list = append(list, Database{Name: r[0], Owner: r[1], Charset: r[2], Collation: r[3], Size: size, Tables: -1, System: SystemDatabases[r[0]]})
		}
		return list, nil
	}
	rows, err := a.rows(ctx, in, "", `SELECT s.SCHEMA_NAME, s.DEFAULT_CHARACTER_SET_NAME, s.DEFAULT_COLLATION_NAME,
  COALESCE(SUM(t.DATA_LENGTH + t.INDEX_LENGTH), 0), COUNT(t.TABLE_NAME)
FROM information_schema.SCHEMATA s LEFT JOIN information_schema.TABLES t ON t.TABLE_SCHEMA = s.SCHEMA_NAME
GROUP BY s.SCHEMA_NAME, s.DEFAULT_CHARACTER_SET_NAME, s.DEFAULT_COLLATION_NAME ORDER BY s.SCHEMA_NAME`)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if len(r) < 5 {
			continue
		}
		size, _ := strconv.ParseFloat(r[3], 64)
		n, _ := strconv.Atoi(r[4])
		list = append(list, Database{Name: r[0], Charset: r[1], Collation: r[2], Size: int64(size), Tables: n, System: SystemDatabases[r[0]]})
	}
	return list, nil
}

// Users lists logins and what each may do in which database.
func (a *Admin) Users(ctx context.Context, in *Instance) ([]User, error) {
	if in.Postgres() {
		return a.pgUsers(ctx, in)
	}
	rows, err := a.rows(ctx, in, "", "SELECT User, Host, plugin, IF(Super_priv = 'Y', 1, 0) FROM mysql.user ORDER BY User, Host")
	if err != nil {
		return nil, err
	}
	var users []User
	idx := map[string]int{}
	for _, r := range rows {
		if len(r) < 4 || r[0] == "" {
			continue
		}
		idx[r[0]+"@"+r[1]] = len(users)
		users = append(users, User{Name: r[0], Host: r[1], Auth: r[2], Super: r[3] == "1", Login: true, System: SystemUsers[r[0]], Grants: []Grant{}})
	}
	grants, err := a.rows(ctx, in, "", `SELECT User, Host, Db, Select_priv, Insert_priv, Update_priv, Delete_priv, Create_priv, Drop_priv, Alter_priv, Index_priv,
  Create_view_priv, Show_view_priv, Execute_priv FROM mysql.db ORDER BY Db`)
	if err != nil {
		return users, nil // mysql.db unreadable: still show the logins
	}
	for _, g := range grants {
		if len(g) < 14 {
			continue
		}
		i, ok := idx[g[0]+"@"+g[1]]
		if !ok {
			continue
		}
		names := []string{"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "ALTER", "INDEX", "CREATE VIEW", "SHOW VIEW", "EXECUTE"}
		var have []string
		for k, n := range names {
			if g[3+k] == "Y" {
				have = append(have, n)
			}
		}
		users[i].Grants = append(users[i].Grants, Grant{DB: unescapeGrantDB(g[2]), Level: myLevel(g[3:14]), Privs: strings.Join(have, ", ")})
	}
	return users, nil
}

func unescapeGrantDB(s string) string { return strings.NewReplacer(`\_`, "_", `\%`, "%").Replace(s) }

// myLevel names a set of mysql.db privilege flags (Select..Execute).
func myLevel(f []string) string {
	y := func(i ...int) bool {
		for _, k := range i {
			if f[k] != "Y" {
				return false
			}
		}
		return true
	}
	n := 0
	for _, v := range f {
		if v == "Y" {
			n++
		}
	}
	switch {
	case n == len(f):
		return "all"
	case y(0, 1, 2, 3) && !y(5) && !y(6):
		return "readwrite"
	case y(0) && n <= 2 && (n == 1 || y(9)):
		return "readonly"
	}
	return "custom"
}

func (a *Admin) pgUsers(ctx context.Context, in *Instance) ([]User, error) {
	rows, err := a.rows(ctx, in, "postgres", "SELECT rolname, rolsuper, rolcanlogin FROM pg_roles WHERE rolname !~ '^pg_' ORDER BY 1")
	if err != nil {
		return nil, err
	}
	var users []User
	idx := map[string]int{}
	for _, r := range rows {
		if len(r) < 3 {
			continue
		}
		idx[r[0]] = len(users)
		users = append(users, User{Name: r[0], Super: r[1] == "t", Login: r[2] == "t", System: SystemUsers[r[0]] || r[0] == in.pgUser, Grants: []Grant{}})
	}
	owned, err := a.rows(ctx, in, "postgres", "SELECT d.datname, pg_get_userbyid(d.datdba) FROM pg_database d WHERE NOT d.datistemplate ORDER BY 1")
	if err == nil {
		for _, o := range owned {
			if i, ok := idx[o[1]]; ok && len(o) == 2 {
				users[i].Grants = append(users[i].Grants, Grant{DB: o[0], Level: "owner"})
			}
		}
	}
	acl, err := a.rows(ctx, in, "postgres", `SELECT d.datname, r.rolname, string_agg(a.privilege_type, ', ' ORDER BY a.privilege_type)
FROM pg_database d CROSS JOIN LATERAL aclexplode(d.datacl) a JOIN pg_roles r ON r.oid = a.grantee
WHERE NOT d.datistemplate AND r.oid <> d.datdba GROUP BY 1, 2 ORDER BY 1`)
	if err == nil {
		for _, g := range acl {
			if i, ok := idx[g[1]]; ok && len(g) == 3 {
				lvl := "custom"
				if strings.Contains(g[2], "CREATE") && strings.Contains(g[2], "CONNECT") && strings.Contains(g[2], "TEMPORARY") {
					lvl = "all"
				} else if g[2] == "CONNECT" || g[2] == "CONNECT, TEMPORARY" {
					lvl = "access"
				}
				users[i].Grants = append(users[i].Grants, Grant{DB: g[0], Level: lvl, Privs: g[2]})
			}
		}
	}
	for i := range users {
		sort.Slice(users[i].Grants, func(x, y int) bool { return users[i].Grants[x].DB < users[i].Grants[y].DB })
	}
	return users, nil
}

// CreateDatabase makes a database. MySQL: utf8mb4 unless charset is given.
// PostgreSQL: owner, if given, owns it.
func (a *Admin) CreateDatabase(ctx context.Context, in *Instance, name, charset, collation, owner string) error {
	if err := checkDB(name); err != nil {
		return err
	}
	if in.Postgres() {
		sql := "CREATE DATABASE " + pgIdent(name)
		if owner != "" {
			if err := checkUser(owner); err != nil {
				return err
			}
			sql += " OWNER " + pgIdent(owner)
		}
		_, err := a.exec(ctx, in, "postgres", sql+";\n")
		return err
	}
	if charset == "" {
		charset, collation = "utf8mb4", "utf8mb4_unicode_ci"
	}
	if !simpleRe.MatchString(charset) || (collation != "" && !simpleRe.MatchString(collation)) {
		return fmt.Errorf("%w: unknown character set", ErrInvalid)
	}
	sql := "CREATE DATABASE " + myIdent(name) + " CHARACTER SET " + charset
	if collation != "" {
		sql += " COLLATE " + collation
	}
	_, err := a.exec(ctx, in, "", sql+";\n")
	return err
}

// DropDatabase deletes a database. System databases are refused.
func (a *Admin) DropDatabase(ctx context.Context, in *Instance, name string) error {
	if err := checkDB(name); err != nil {
		return err
	}
	if SystemDatabases[name] {
		return fmt.Errorf("%w: %s is a system database", ErrDenied, name)
	}
	if in.Postgres() {
		sql := "DROP DATABASE " + pgIdent(name)
		if in.pgMajor >= 13 {
			sql += " WITH (FORCE)" // closes open connections instead of failing
		}
		_, err := a.exec(ctx, in, "postgres", sql+";\n")
		return err
	}
	_, err := a.exec(ctx, in, "", "DROP DATABASE "+myIdent(name)+";\n")
	return err
}

// CreateUser makes a login with a password and, if db is given, grants it level there.
func (a *Admin) CreateUser(ctx context.Context, in *Instance, user, host, password, db, level string) error {
	if err := checkUser(user); err != nil {
		return err
	}
	if err := checkPassword(password); err != nil {
		return err
	}
	if in.Postgres() {
		if _, err := a.exec(ctx, in, "postgres", "CREATE ROLE "+pgIdent(user)+" LOGIN PASSWORD "+pgStr(password)+";\n"); err != nil {
			return err
		}
	} else {
		if host == "" {
			host = "localhost"
		}
		if err := checkHost(host); err != nil {
			return err
		}
		if _, err := a.exec(ctx, in, "", "CREATE USER "+myAccount(user, host)+" IDENTIFIED BY "+myStr(password)+";\n"); err != nil {
			return err
		}
	}
	if db != "" {
		return a.Grant(ctx, in, user, host, db, level)
	}
	return nil
}

// SetPassword changes a login's password.
func (a *Admin) SetPassword(ctx context.Context, in *Instance, user, host, password string) error {
	if err := a.notSystem(in, user); err != nil {
		return err
	}
	if err := checkPassword(password); err != nil {
		return err
	}
	if in.Postgres() {
		_, err := a.exec(ctx, in, "postgres", "ALTER ROLE "+pgIdent(user)+" PASSWORD "+pgStr(password)+";\n")
		return err
	}
	if err := checkHost(host); err != nil {
		return err
	}
	_, err := a.exec(ctx, in, "", "ALTER USER "+myAccount(user, host)+" IDENTIFIED BY "+myStr(password)+";\n")
	return err
}

// DropUser deletes a login.
func (a *Admin) DropUser(ctx context.Context, in *Instance, user, host string) error {
	if err := a.notSystem(in, user); err != nil {
		return err
	}
	if in.Postgres() {
		_, err := a.exec(ctx, in, "postgres", "DROP ROLE "+pgIdent(user)+";\n")
		if err != nil && strings.Contains(err.Error(), "cannot be dropped because some objects depend on it") {
			return fmt.Errorf("%s still owns databases or objects; give them to another owner or drop them first (%s)", user, firstLine(err.Error()))
		}
		return err
	}
	if err := checkHost(host); err != nil {
		return err
	}
	_, err := a.exec(ctx, in, "", "DROP USER "+myAccount(user, host)+";\n")
	return err
}

func (a *Admin) notSystem(in *Instance, user string) error {
	if err := checkUser(user); err != nil {
		return err
	}
	if SystemUsers[user] || (in.pgUser != "" && user == in.pgUser) {
		return fmt.Errorf("%w: %s is a system login the agent and the server rely on", ErrDenied, user)
	}
	return nil
}

// Levels a grant can be.
var Levels = map[string]bool{"all": true, "readwrite": true, "readonly": true, "owner": true}

// Grant gives user level in db, replacing what it had there.
func (a *Admin) Grant(ctx context.Context, in *Instance, user, host, db, level string) error {
	if err := checkUser(user); err != nil {
		return err
	}
	if err := checkDB(db); err != nil {
		return err
	}
	if !Levels[level] || (level == "owner" && !in.Postgres()) {
		return fmt.Errorf("%w: level is all, readwrite or readonly%s", ErrInvalid, map[bool]string{true: " (or owner)"}[in.Postgres()])
	}
	if in.Postgres() {
		return a.pgGrant(ctx, in, user, db, level)
	}
	if host == "" {
		host = "localhost"
	}
	if err := checkHost(host); err != nil {
		return err
	}
	on := myGrantDB(db) + ".*"
	acct := myAccount(user, host)
	_, _ = a.exec(ctx, in, "", "REVOKE ALL PRIVILEGES ON "+on+" FROM "+acct+";\n") // fails when there was nothing to revoke
	privs := map[string]string{
		"all":       "ALL PRIVILEGES",
		"readwrite": "SELECT, INSERT, UPDATE, DELETE, CREATE TEMPORARY TABLES, LOCK TABLES, EXECUTE, SHOW VIEW",
		"readonly":  "SELECT, SHOW VIEW",
	}[level]
	_, err := a.exec(ctx, in, "", "GRANT "+privs+" ON "+on+" TO "+acct+";\n")
	return err
}

func (a *Admin) pgGrant(ctx context.Context, in *Instance, user, db, level string) error {
	u, d := pgIdent(user), pgIdent(db)
	if level == "owner" {
		if _, err := a.exec(ctx, in, "postgres", "ALTER DATABASE "+d+" OWNER TO "+u+";\n"); err != nil {
			return err
		}
		_, err := a.exec(ctx, in, db, "ALTER SCHEMA public OWNER TO "+u+";\n")
		return err
	}
	if err := a.pgRevokeIn(ctx, in, user, db); err != nil {
		return err
	}
	var tables, seqs, dbPriv, schema string
	switch level {
	case "all":
		dbPriv, schema, tables, seqs = "ALL PRIVILEGES", "ALL", "ALL", "ALL"
	case "readwrite":
		dbPriv, schema, tables, seqs = "CONNECT, TEMPORARY", "USAGE", "SELECT, INSERT, UPDATE, DELETE", "USAGE, SELECT, UPDATE"
	case "readonly":
		dbPriv, schema, tables, seqs = "CONNECT", "USAGE", "SELECT", "SELECT"
	}
	if _, err := a.exec(ctx, in, "postgres", "GRANT "+dbPriv+" ON DATABASE "+d+" TO "+u+";\n"); err != nil {
		return err
	}
	sql := "GRANT " + schema + " ON SCHEMA public TO " + u + ";\n" +
		"GRANT " + tables + " ON ALL TABLES IN SCHEMA public TO " + u + ";\n" +
		"GRANT " + seqs + " ON ALL SEQUENCES IN SCHEMA public TO " + u + ";\n" +
		"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT " + tables + " ON TABLES TO " + u + ";\n" +
		"ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT " + seqs + " ON SEQUENCES TO " + u + ";\n"
	_, err := a.exec(ctx, in, db, sql)
	return err
}

func (a *Admin) pgRevokeIn(ctx context.Context, in *Instance, user, db string) error {
	u, d := pgIdent(user), pgIdent(db)
	if _, err := a.exec(ctx, in, "postgres", "REVOKE ALL PRIVILEGES ON DATABASE "+d+" FROM "+u+";\n"); err != nil {
		return err
	}
	_, err := a.exec(ctx, in, db, "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM "+u+";\n"+
		"REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM "+u+";\n"+
		"REVOKE ALL ON SCHEMA public FROM "+u+";\n"+
		"ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM "+u+";\n"+
		"ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM "+u+";\n")
	return err
}

// Revoke takes away everything user had in db (PostgreSQL: not ownership).
func (a *Admin) Revoke(ctx context.Context, in *Instance, user, host, db string) error {
	if err := checkUser(user); err != nil {
		return err
	}
	if err := checkDB(db); err != nil {
		return err
	}
	if in.Postgres() {
		return a.pgRevokeIn(ctx, in, user, db)
	}
	if host == "" {
		host = "localhost"
	}
	if err := checkHost(host); err != nil {
		return err
	}
	_, err := a.exec(ctx, in, "", "REVOKE ALL PRIVILEGES ON "+myGrantDB(db)+".* FROM "+myAccount(user, host)+";\n")
	return err
}
