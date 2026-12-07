// Package failover keeps a standby server ready to take over a site and
// switches the roles when the console says so.
//
// The console decides: it watches the site on both servers and moves the
// site's DNS. The agents do the server-side half:
//
//   - Copy: the active server dumps the site's databases and pushes them, with
//     the site's folders, to the standby by rsync over SSH, using a key made
//     for this pair. The standby accepts that key only for the transfer user,
//     whose only command is `fleet-agent rsync-guard`, writing into the pair's
//     inbox (the same receiving end as moving accounts off cPanel/Plesk).
//     Then the standby copies the inbox into the real folders (keeping their
//     owner) and loads the databases.
//   - Replica: the database is replicated by the database server itself; the
//     agent reports the lag and, at a switch, makes the standby's database
//     writable.
//   - Scripts: a promote script runs on the server taking over (start
//     workers, flip a setting) and a demote script on the one giving up the
//     site (stop cron and queues so two servers never send the same mail).
package failover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/dbadmin"
	"github.com/denny-bold/fleet-console/agent/internal/migrate"
	"github.com/denny-bold/fleet-console/agent/internal/stack"
)

// DB is the part of dbadmin failover uses (replaced in tests).
type DB interface {
	Find(ctx context.Context, id string) (*dbadmin.Instance, error)
	Export(ctx context.Context, in *dbadmin.Instance, db, dest string) (int64, error)
	Import(ctx context.Context, in *dbadmin.Instance, db, path string, create bool) error
	Query(ctx context.Context, in *dbadmin.Instance, db, sql string, readOnly bool, limit int) (*dbadmin.QueryOutput, error)
}

// Inbox is the receiving end (migrate.Importer).
type Inbox interface {
	Prepare(ctx context.Context, id, pubKey string, out io.Writer) (*migrate.Prepared, error)
	Clean(id string) error
}

// Manager runs both ends.
type Manager struct {
	Dir   string            // dumps, known_hosts: /var/lib/fleet-failover
	Keys  *migrate.Exporter // one key per pair, under Keys.Dir/<id>/key
	Inbox Inbox
	InDir string // the inbox root (migrate.Importer.Dir)
	DB    DB
	Run   stack.Runner
	// Chown is os.Lchown, replaced in tests.
	Chown func(path string, uid, gid int) error
}

var (
	idRe      = regexp.MustCompile(`^failover-[a-z0-9-]{4,54}$`)
	hostRe    = regexp.MustCompile(`^[A-Za-z0-9.:-]{1,253}$`)
	hostKeyRe = regexp.MustCompile(`^(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ssh-rsa) [A-Za-z0-9+/=]{20,1000}$`)
	userRe    = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	dbRe      = regexp.MustCompile(`^[A-Za-z0-9_$-]{1,64}$`)
	excludeRe = regexp.MustCompile(`^[^\x00\n\r]{1,200}$`)

	ErrBadArgs = errors.New("bad arguments")
)

// Never copied over: the system and the agent's own state.
var forbidden = []string{"/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/libx32", "/proc", "/root", "/run", "/sbin", "/sys", "/usr",
	"/var/lib/fleet-agent", "/var/lib/fleet-failover", "/var/lib/fleet-import", "/var/lib/fleet-export", "/var/lib/mysql", "/var/lib/postgresql", "/var/lib/docker"}

// CheckPath accepts a site folder: absolute, at least two levels deep, not
// the system's own folders.
func CheckPath(p string) (string, error) {
	if p == "" || !filepath.IsAbs(p) || strings.ContainsAny(p, "\x00\n\r") {
		return "", fmt.Errorf("%w: %q is not an absolute path", ErrBadArgs, p)
	}
	c := filepath.Clean(p)
	if strings.Count(c, "/") < 2 {
		return "", fmt.Errorf("%w: %s is too close to the top of the disk", ErrBadArgs, c)
	}
	for _, f := range forbidden {
		if c == f || strings.HasPrefix(c, f+"/") {
			return "", fmt.Errorf("%w: %s is a system folder", ErrBadArgs, c)
		}
	}
	for _, f := range []string{"/var", "/home", "/srv", "/opt", "/var/www", "/var/lib", "/var/log", "/tmp"} {
		if c == f {
			return "", fmt.Errorf("%w: %s holds more than one site; pick the site's own folder", ErrBadArgs, c)
		}
	}
	return c, nil
}

// Database is one database to copy, by the dbadmin instance it lives in.
type Database struct {
	Instance string `json:"instance"`
	DB       string `json:"db"`
}

// Manifest is written last on every push; the standby trusts nothing older.
type Manifest struct {
	At        time.Time `json:"at"`
	Paths     []string  `json:"paths"`
	Databases []struct {
		Database
		File string `json:"file"`
	} `json:"databases"`
}

// PushArgs says what to send and where.
type PushArgs struct {
	ID         string
	Host       string
	Port       int
	HostKey    string
	RemoteUser string
	RemoteDir  string
	Paths      []string
	Excludes   []string
	Databases  []Database
}

// PushResult is what the console shows.
type PushResult struct {
	Paths     int   `json:"paths"`
	Databases int   `json:"databases"`
	DumpBytes int64 `json:"dump_bytes"`
	Seconds   int   `json:"seconds"`
}

func (m *Manager) run() stack.Runner {
	if m.Run == nil {
		return stack.ExecRunner{}
	}
	return m.Run
}

func (m *Manager) chown(p string, uid, gid int) error {
	if m.Chown != nil {
		return m.Chown(p, uid, gid)
	}
	return os.Lchown(p, uid, gid)
}

func step(out io.Writer, f string, a ...any) { fmt.Fprintf(out, "→ "+f+"\n", a...) }

// Key returns this pair's public key (made on first use).
func (m *Manager) Key(ctx context.Context, id string) (string, error) {
	if !idRe.MatchString(id) {
		return "", ErrBadArgs
	}
	return m.Keys.Key(ctx, id)
}

// Prepare lets the other server's key push into this pair's inbox.
func (m *Manager) Prepare(ctx context.Context, id, pubKey string, out io.Writer) (*migrate.Prepared, error) {
	if !idRe.MatchString(id) {
		return nil, ErrBadArgs
	}
	p, err := m.Inbox.Prepare(ctx, id, pubKey, out)
	if err != nil {
		return nil, err
	}
	for _, d := range []string{"files", "meta"} {
		dir := filepath.Join(p.Dir, d)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		_ = m.run().Run(ctx, stack.Cmd{Name: "chown", Args: []string{migrate.XferUser + ":" + migrate.XferUser, dir}}, io.Discard)
	}
	return p, nil
}

// Push dumps the databases and sends them with the folders.
func (m *Manager) Push(ctx context.Context, a PushArgs, out io.Writer) (*PushResult, error) {
	start := time.Now()
	switch {
	case !idRe.MatchString(a.ID), !hostRe.MatchString(a.Host), a.Port < 1 || a.Port > 65535, !hostKeyRe.MatchString(a.HostKey),
		!userRe.MatchString(a.RemoteUser), !filepath.IsAbs(a.RemoteDir), len(a.Paths) > 20, len(a.Databases) > 20, len(a.Excludes) > 100:
		return nil, ErrBadArgs
	}
	for _, x := range a.Excludes {
		if !excludeRe.MatchString(x) {
			return nil, fmt.Errorf("%w: exclude %q", ErrBadArgs, x)
		}
	}
	for i, p := range a.Paths {
		c, err := CheckPath(p)
		if err != nil {
			return nil, err
		}
		if st, err := os.Stat(c); err != nil || !st.IsDir() {
			return nil, fmt.Errorf("%s isn't a folder on this server", c)
		}
		a.Paths[i] = c
	}
	work := filepath.Join(m.Dir, a.ID)
	staging := filepath.Join(work, "out")
	_ = os.RemoveAll(staging)
	if err := os.MkdirAll(staging, 0o700); err != nil {
		return nil, err
	}
	kh := []string{fmt.Sprintf("[%s]:%d %s", a.Host, a.Port, a.HostKey)}
	if a.Port == 22 {
		kh = append(kh, a.Host+" "+a.HostKey)
	}
	if err := os.WriteFile(filepath.Join(work, "known_hosts"), []byte(strings.Join(kh, "\n")+"\n"), 0o600); err != nil {
		return nil, err
	}
	man := Manifest{Paths: a.Paths}
	res := &PushResult{Paths: len(a.Paths)}
	for i, d := range a.Databases {
		if !dbRe.MatchString(d.DB) {
			return nil, fmt.Errorf("%w: database %q", ErrBadArgs, d.DB)
		}
		in, err := m.DB.Find(ctx, d.Instance)
		if err != nil {
			return nil, fmt.Errorf("database server %s: %w", d.Instance, err)
		}
		file := fmt.Sprintf("db-%d.sql.gz", i)
		step(out, "Dumping %s", d.DB)
		n, err := m.DB.Export(ctx, in, d.DB, filepath.Join(staging, file))
		if err != nil {
			return nil, fmt.Errorf("dumping %s: %w", d.DB, err)
		}
		res.DumpBytes += n
		man.Databases = append(man.Databases, struct {
			Database
			File string `json:"file"`
		}{d, file})
	}
	res.Databases = len(man.Databases)
	ssh := fmt.Sprintf("ssh -i %s -p %d -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=%s -o ConnectTimeout=20 -o ServerAliveInterval=30",
		filepath.Join(m.Keys.Dir, a.ID, "key"), a.Port, filepath.Join(work, "known_hosts"))
	host := a.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	send := func(src, dst string, extra ...string) error {
		args := append([]string{"-a", "--delete", "--partial", "--safe-links"}, extra...)
		args = append(args, "-e", ssh, strings.TrimRight(src, "/")+"/", fmt.Sprintf("%s@%s:%s/%s/", a.RemoteUser, host, strings.TrimRight(a.RemoteDir, "/"), dst))
		var b bytes.Buffer
		if err := m.run().Run(ctx, stack.Cmd{Name: "rsync", Args: args}, io.MultiWriter(&b, out)); err != nil {
			return fmt.Errorf("sending to %s failed: %s", a.Host, lastLine(b.String()))
		}
		return nil
	}
	var ex []string
	for _, x := range a.Excludes {
		ex = append(ex, "--exclude="+x)
	}
	for i, p := range a.Paths {
		step(out, "Sending %s", p)
		if err := send(p, "files/"+strconv.Itoa(i), ex...); err != nil {
			return nil, err
		}
	}
	man.At = time.Now().UTC()
	b, _ := json.Marshal(man)
	if err := os.WriteFile(filepath.Join(staging, "manifest.json"), b, 0o600); err != nil {
		return nil, err
	}
	step(out, "Sending the databases and the manifest")
	if err := send(staging, "meta"); err != nil {
		return nil, err
	}
	_ = os.RemoveAll(staging)
	res.Seconds = int(time.Since(start).Seconds())
	return res, nil
}

// Target says where folder number Index of the push goes on this server.
type Target struct {
	Index int    `json:"index"`
	Path  string `json:"path"`
}

// ApplyResult tells the console which copy is now live on the standby.
type ApplyResult struct {
	At        time.Time `json:"at"`
	Paths     int       `json:"paths"`
	Databases int       `json:"databases"`
}

// Apply copies the inbox into the site's folders and loads the databases.
func (m *Manager) Apply(ctx context.Context, id string, targets []Target, dbs []Database, out io.Writer) (*ApplyResult, error) {
	if !idRe.MatchString(id) || len(targets) > 20 || len(dbs) > 20 {
		return nil, ErrBadArgs
	}
	in := filepath.Join(m.InDir, id, "in")
	raw, err := os.ReadFile(filepath.Join(in, "meta", "manifest.json"))
	if err != nil {
		return nil, errors.New("nothing has been received from the other server yet")
	}
	var man Manifest
	if err := json.Unmarshal(raw, &man); err != nil {
		return nil, errors.New("the received manifest is damaged")
	}
	res := &ApplyResult{At: man.At}
	for _, t := range targets {
		dst, err := CheckPath(t.Path)
		if err != nil {
			return nil, err
		}
		if t.Index < 0 || t.Index >= len(man.Paths) {
			return nil, fmt.Errorf("folder %d wasn't in the last copy", t.Index)
		}
		src := filepath.Join(in, "files", strconv.Itoa(t.Index))
		if st, err := os.Stat(src); err != nil || !st.IsDir() {
			return nil, fmt.Errorf("folder %d wasn't received", t.Index)
		}
		uid, gid := owner(dst)
		if err := os.MkdirAll(dst, 0o755); err != nil {
			return nil, err
		}
		step(out, "Updating %s", dst)
		var b bytes.Buffer
		if err := m.run().Run(ctx, stack.Cmd{Name: "rsync", Args: []string{"-a", "--delete", src + "/", dst + "/"}}, io.MultiWriter(&b, out)); err != nil {
			return nil, fmt.Errorf("copying into %s: %s", dst, lastLine(b.String()))
		}
		if err := filepath.WalkDir(dst, func(p string, _ os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			return m.chown(p, uid, gid)
		}); err != nil {
			return nil, err
		}
		res.Paths++
	}
	for _, d := range dbs {
		file := ""
		for _, x := range man.Databases {
			if x.DB == d.DB {
				file = x.File
			}
		}
		if file == "" {
			return nil, fmt.Errorf("database %s wasn't in the last copy", d.DB)
		}
		if !dbRe.MatchString(d.DB) {
			return nil, ErrBadArgs
		}
		inst, err := m.DB.Find(ctx, d.Instance)
		if err != nil {
			return nil, fmt.Errorf("database server %s: %w", d.Instance, err)
		}
		step(out, "Loading %s", d.DB)
		if err := m.load(ctx, inst, d.DB, filepath.Join(in, "meta", file)); err != nil {
			return nil, fmt.Errorf("loading %s: %w", d.DB, err)
		}
		res.Databases++
	}
	return res, nil
}

// load replaces db with the dump. MySQL dumps drop and re-create each
// table; a PostgreSQL dump goes into a fresh database that then takes the
// old one's name, so a failed load leaves the old copy in place.
func (m *Manager) load(ctx context.Context, in *dbadmin.Instance, db, file string) error {
	if !in.Postgres() {
		return m.DB.Import(ctx, in, db, file, true)
	}
	fresh, old := db+"__fo_new", db+"__fo_old"
	if len(fresh) > 63 {
		return fmt.Errorf("the name %s is too long to swap safely", db)
	}
	q := func(sql string) error {
		o, err := m.DB.Query(ctx, in, "postgres", sql, false, 1)
		if err == nil && o != nil && o.Error != "" {
			err = errors.New(o.Error)
		}
		return err
	}
	_ = q(`DROP DATABASE IF EXISTS "` + fresh + `"`)
	if err := m.DB.Import(ctx, in, fresh, file, true); err != nil {
		_ = q(`DROP DATABASE IF EXISTS "` + fresh + `"`)
		return err
	}
	_ = q(`DROP DATABASE IF EXISTS "` + old + `"`)
	if err := q(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '` + db + `' AND pid <> pg_backend_pid()`); err != nil {
		return err
	}
	exists := q(`ALTER DATABASE "`+db+`" RENAME TO "`+old+`"`) == nil
	if err := q(`ALTER DATABASE "` + fresh + `" RENAME TO "` + db + `"`); err != nil {
		if exists {
			_ = q(`ALTER DATABASE "` + old + `" RENAME TO "` + db + `"`)
		}
		return err
	}
	if exists {
		_ = q(`DROP DATABASE IF EXISTS "` + old + `"`)
	}
	return nil
}

// owner is who owns path (or its nearest existing parent).
func owner(p string) (int, int) {
	for d := p; d != "/" && d != "."; d = filepath.Dir(d) {
		if st, err := os.Stat(d); err == nil {
			if s, ok := st.Sys().(*syscall.Stat_t); ok {
				return int(s.Uid), int(s.Gid)
			}
			return 0, 0
		}
	}
	return 0, 0
}

// Promote makes this server's database writable (replica mode) and runs the
// promote script.
func (m *Manager) Promote(ctx context.Context, instance, script string, out io.Writer) error {
	if instance != "" {
		in, err := m.DB.Find(ctx, instance)
		if err != nil {
			return fmt.Errorf("database server %s: %w", instance, err)
		}
		sql := "SELECT pg_promote()"
		switch in.Engine {
		case "mariadb":
			sql = "STOP SLAVE; RESET SLAVE ALL; SET GLOBAL read_only = 0"
		case "mysql":
			sql = "STOP REPLICA; RESET REPLICA ALL; SET GLOBAL read_only = 0; SET GLOBAL super_read_only = 0"
		}
		step(out, "Making the database writable")
		if in.Postgres() {
			if lag, _, err := m.lag(ctx, in); err == nil && lag == -2 {
				step(out, "The database is already writable")
				sql = ""
			}
		}
		if sql != "" {
			o, err := m.DB.Query(ctx, in, "", sql, false, 10)
			if err == nil && o != nil && o.Error != "" {
				err = errors.New(o.Error)
			}
			if err != nil {
				return fmt.Errorf("promoting the database: %w", err)
			}
		}
	}
	return m.Script(ctx, script, out)
}

// Script runs a promote or demote script as root.
func (m *Manager) Script(ctx context.Context, script string, out io.Writer) error {
	if strings.TrimSpace(script) == "" {
		return nil
	}
	if len(script) > 64<<10 {
		return fmt.Errorf("%w: the script is too long", ErrBadArgs)
	}
	step(out, "Running the script")
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	var b bytes.Buffer
	if err := m.run().Run(ctx, stack.Cmd{Name: "bash", Args: []string{"-c", script}}, io.MultiWriter(&b, out)); err != nil {
		return fmt.Errorf("the script failed: %s", lastLine(b.String()))
	}
	return nil
}

// Lag is how far the replica is behind: seconds, -1 when replication isn't
// running, -2 when this database isn't a replica (it is writable).
func (m *Manager) Lag(ctx context.Context, instance string) (int, string, error) {
	in, err := m.DB.Find(ctx, instance)
	if err != nil {
		return 0, "", fmt.Errorf("database server %s: %w", instance, err)
	}
	return m.lag(ctx, in)
}

func (m *Manager) lag(ctx context.Context, in *dbadmin.Instance) (int, string, error) {
	sql := "SELECT pg_is_in_recovery()::int AS replica, COALESCE(EXTRACT(EPOCH FROM now() - pg_last_xact_replay_timestamp()), 0)::int AS lag"
	switch in.Engine {
	case "mariadb":
		sql = "SHOW SLAVE STATUS"
	case "mysql":
		sql = "SHOW REPLICA STATUS"
	}
	o, err := m.DB.Query(ctx, in, "", sql, true, 5)
	if err == nil && o != nil && o.Error != "" {
		err = errors.New(o.Error)
	}
	if err != nil {
		return 0, "", err
	}
	if o == nil || len(o.Results) == 0 || len(o.Results[0].Rows) == 0 {
		return -2, "not a replica", nil
	}
	r := o.Results[0]
	col := func(names ...string) string {
		for i, c := range r.Columns {
			for _, n := range names {
				if strings.EqualFold(c, n) && i < len(r.Rows[0]) && r.Rows[0][i] != nil {
					return *r.Rows[0][i]
				}
			}
		}
		return ""
	}
	if in.Postgres() {
		if col("replica") != "1" {
			return -2, "not a replica", nil
		}
		n, _ := strconv.Atoi(col("lag"))
		return n, "replaying", nil
	}
	ioRun, sqlRun := col("Slave_IO_Running", "Replica_IO_Running"), col("Slave_SQL_Running", "Replica_SQL_Running")
	if ioRun != "Yes" || sqlRun != "Yes" {
		detail := "replication stopped"
		if e := col("Last_Error", "Last_SQL_Error", "Last_IO_Error"); e != "" {
			detail += ": " + e
		}
		return -1, detail, nil
	}
	n, err := strconv.Atoi(col("Seconds_Behind_Master", "Seconds_Behind_Source"))
	if err != nil {
		return -1, "replication has no position yet", nil
	}
	return n, "replicating", nil
}

// Clean removes the pair's key, dumps and inbox from this server.
func (m *Manager) Clean(id string) error {
	if !idRe.MatchString(id) {
		return ErrBadArgs
	}
	_ = os.RemoveAll(filepath.Join(m.Dir, id))
	_ = os.RemoveAll(filepath.Join(m.Keys.Dir, id))
	return m.Inbox.Clean(id)
}

func lastLine(s string) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	t := strings.TrimSpace(l[len(l)-1])
	if len(t) > 300 {
		t = t[:300]
	}
	if t == "" {
		return "no output"
	}
	return t
}
