// Package dbadmin manages the MySQL/MariaDB and PostgreSQL servers on a
// machine: on the host, and in Docker containers. It talks to them with
// their own command-line clients as the local superuser (root over the unix
// socket, Debian's maintenance login, Plesk's admin login, the postgres OS
// user, or the root password a container was started with), so the panel
// never sees or stores a database superuser password. SQL always goes on
// stdin, never on a command line where `ps` could show it.
package dbadmin

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Errors the panel maps to codes.
var (
	ErrInvalid  = errors.New("invalid")
	ErrNotFound = errors.New("not_found")
	ErrDenied   = errors.New("denied")
)

// Instance is one database server the agent can manage.
type Instance struct {
	ID        string `json:"id"`     // host:mysql | host:postgres | docker:<container>
	Engine    string `json:"engine"` // mysql | mariadb | postgres
	Version   string `json:"version"`
	Where     string `json:"where"` // host | docker
	Container string `json:"container,omitempty"`
	Image     string `json:"image,omitempty"`
	Error     string `json:"error,omitempty"` // installed but the agent can't sign in

	auth    []string // extra client args (host mysql)
	env     []string // extra env (host mysql: Plesk admin password)
	pgUser  string   // docker postgres: the superuser the container was made with
	pgMajor int
}

// Postgres reports whether the instance is PostgreSQL.
func (i *Instance) Postgres() bool { return i.Engine == "postgres" }

// Cmd is one program run.
type Cmd struct {
	Name   string
	Args   []string
	Env    []string
	Stdin  io.Reader
	Stdout io.Writer
}

// Runner runs a program; stderr comes back in the error. Tests replace it.
type Runner func(ctx context.Context, c Cmd) error

// CmdError is a failed program run, with what it printed on stderr.
type CmdError struct{ Msg string }

func (e *CmdError) Error() string { return e.Msg }

func execRunner(ctx context.Context, c Cmd) error {
	x := exec.CommandContext(ctx, c.Name, c.Args...)
	x.Env = append(append(os.Environ(), "LC_ALL=C"), c.Env...)
	x.Stdin = c.Stdin
	x.Stdout = c.Stdout
	var errb tailBuffer
	x.Stderr = &errb
	x.WaitDelay = 10 * time.Second
	if err := x.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if ctx.Err() != nil {
			msg = "stopped: " + ctx.Err().Error()
		} else if msg == "" {
			msg = err.Error()
		}
		return &CmdError{Msg: msg}
	}
	return nil
}

// tailBuffer keeps the last 8 KB written to it.
type tailBuffer struct{ b []byte }

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 8192 {
		t.b = t.b[len(t.b)-8192:]
	}
	return len(p), nil
}
func (t *tailBuffer) String() string { return string(t.b) }

// Admin finds and drives the database servers.
type Admin struct {
	Run    Runner
	Look   func(name string) bool // a program is on PATH
	Exists func(path string) bool
	// Read reads a local file (Plesk's admin password); tests replace it.
	Read func(path string) ([]byte, error)

	mu      sync.Mutex
	cache   []*Instance
	cacheAt time.Time
}

func (a *Admin) run(ctx context.Context, c Cmd) error {
	if a.Run != nil {
		return a.Run(ctx, c)
	}
	return execRunner(ctx, c)
}

func (a *Admin) look(n string) bool {
	if a.Look != nil {
		return a.Look(n)
	}
	_, err := exec.LookPath(n)
	return err == nil
}

func (a *Admin) exists(p string) bool {
	if a.Exists != nil {
		return a.Exists(p)
	}
	_, err := os.Stat(p)
	return err == nil
}

func (a *Admin) read(p string) ([]byte, error) {
	if a.Read != nil {
		return a.Read(p)
	}
	return os.ReadFile(p)
}

// output runs c and returns stdout.
func (a *Admin) output(ctx context.Context, c Cmd) (string, error) {
	var b bytes.Buffer
	c.Stdout = &b
	err := a.run(ctx, c)
	return b.String(), err
}

// Instances finds every database server on the machine. The result is cached
// for 30 seconds so each operation can look its instance up cheaply.
func (a *Admin) Instances(ctx context.Context, fresh bool) []*Instance {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !fresh && a.cache != nil && time.Since(a.cacheAt) < 30*time.Second {
		return a.cache
	}
	var list []*Instance
	if in := a.hostMySQL(ctx); in != nil {
		list = append(list, in)
	}
	if in := a.hostPostgres(ctx); in != nil {
		list = append(list, in)
	}
	list = append(list, a.dockerInstances(ctx)...)
	a.cache, a.cacheAt = list, time.Now()
	return list
}

// Find returns the instance with this id, ready to use.
func (a *Admin) Find(ctx context.Context, id string) (*Instance, error) {
	for _, fresh := range []bool{false, true} {
		for _, in := range a.Instances(ctx, fresh) {
			if in.ID == id {
				if in.Error != "" {
					return nil, fmt.Errorf("%w: %s", ErrDenied, in.Error)
				}
				return in, nil
			}
		}
	}
	return nil, fmt.Errorf("%w: no database server %q on this machine", ErrNotFound, id)
}

func (a *Admin) mysqlClient() string {
	if a.look("mariadb") {
		return "mariadb"
	}
	if a.look("mysql") {
		return "mysql"
	}
	return ""
}

func (a *Admin) hostMySQL(ctx context.Context) *Instance {
	cli := a.mysqlClient()
	server := a.look("mysqld") || a.look("mariadbd") || a.exists("/usr/sbin/mysqld") || a.exists("/usr/sbin/mariadbd")
	if cli == "" || !server {
		return nil
	}
	in := &Instance{ID: "host:mysql", Engine: "mysql", Where: "host"}
	type try struct {
		args []string
		env  []string
	}
	tries := []try{{}}
	if a.exists("/etc/mysql/debian.cnf") {
		tries = append(tries, try{args: []string{"--defaults-file=/etc/mysql/debian.cnf"}})
	}
	if a.exists("/etc/psa/.psa.shadow") {
		if pw, err := a.read("/etc/psa/.psa.shadow"); err == nil {
			tries = append(tries, try{args: []string{"-uadmin"}, env: []string{"MYSQL_PWD=" + strings.TrimSpace(string(pw))}})
		}
	}
	var last error
	for _, t := range tries {
		in.auth, in.env = t.args, t.env
		out, err := a.output(ctx, Cmd{Name: cli, Args: append(append([]string{}, t.args...), "-N", "-B", "-e", "SELECT VERSION()"), Env: t.env})
		if err == nil {
			a.setVersion(in, out)
			return in
		}
		last = err
	}
	in.auth, in.env = nil, nil
	in.Error = "MySQL/MariaDB is installed but the agent can't sign in as root (" + firstLine(last.Error()) + "). Allow root over the unix socket, or put credentials in /root/.my.cnf."
	return in
}

func (a *Admin) hostPostgres(ctx context.Context) *Instance {
	if !a.look("psql") || !(a.look("postgres") || a.exists("/usr/lib/postgresql") || a.exists("/usr/pgsql") || a.exists("/var/lib/pgsql")) {
		return nil
	}
	in := &Instance{ID: "host:postgres", Engine: "postgres", Where: "host"}
	out, err := a.output(ctx, a.psql(in, "postgres", false, "-Atc", "SHOW server_version"))
	if err != nil {
		in.Error = "PostgreSQL is installed but the agent can't connect as the postgres user (" + firstLine(err.Error()) + ")."
		return in
	}
	a.setVersion(in, out)
	return in
}

var (
	dbImageRe   = regexp.MustCompile(`(?i)(mysql|mariadb|percona|postgres|postgis|timescale|pgvector)`)
	notDBRe     = regexp.MustCompile(`(?i)(exporter|admin|bouncer|backup|pgpool|proxy|adminer|router|operator)`)
	pgImageRe   = regexp.MustCompile(`(?i)(postgres|postgis|timescale|pgvector)`)
	containerRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
)

func (a *Admin) dockerInstances(ctx context.Context) []*Instance {
	if !a.look("docker") {
		return nil
	}
	out, err := a.output(ctx, Cmd{Name: "docker", Args: []string{"ps", "--format", "{{.Names}}\t{{.Image}}"}})
	if err != nil {
		return nil
	}
	var list []*Instance
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		name, image, ok := strings.Cut(line, "\t")
		if !ok || !containerRe.MatchString(name) || !dbImageRe.MatchString(image) || notDBRe.MatchString(image) {
			continue
		}
		in := &Instance{ID: "docker:" + name, Where: "docker", Container: name, Image: image, Engine: "mysql"}
		if pgImageRe.MatchString(image) {
			in.Engine = "postgres"
			u, _ := a.output(ctx, Cmd{Name: "docker", Args: []string{"exec", name, "printenv", "POSTGRES_USER"}})
			in.pgUser = strings.TrimSpace(u)
			if in.pgUser == "" {
				in.pgUser = "postgres"
			}
			v, err := a.output(ctx, a.psql(in, "postgres", false, "-Atc", "SHOW server_version"))
			if err != nil {
				in.Error = "Can't connect to PostgreSQL in " + name + " (" + firstLine(err.Error()) + ")."
			} else {
				a.setVersion(in, v)
			}
		} else {
			v, err := a.output(ctx, a.mysql(in, "", "-N", "-B", "-e", "SELECT VERSION()"))
			if err != nil {
				in.Error = "Can't sign in to MySQL/MariaDB in " + name + " as root (" + firstLine(err.Error()) + "). The container needs MYSQL_ROOT_PASSWORD or MARIADB_ROOT_PASSWORD (or the _FILE form)."
			} else {
				a.setVersion(in, v)
			}
		}
		list = append(list, in)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	return list
}

func (a *Admin) setVersion(in *Instance, out string) {
	v := strings.TrimSpace(firstLine(out))
	in.Version = v
	if in.Postgres() {
		in.pgMajor, _ = strconv.Atoi(strings.SplitN(v, ".", 2)[0])
		if f := strings.Fields(v); len(f) > 0 {
			in.Version = f[0]
		}
		return
	}
	if strings.Contains(strings.ToLower(v), "mariadb") {
		in.Engine = "mariadb"
	}
	if i := strings.Index(v, "-"); i > 0 {
		in.Version = v[:i]
	}
}

// dockerMySQL runs a MySQL tool in a container as root, with the password
// the container was started with read inside it (it never leaves the
// container or shows on a host command line).
const dockerMySQL = `p="${MARIADB_ROOT_PASSWORD:-$MYSQL_ROOT_PASSWORD}"
f="${MARIADB_ROOT_PASSWORD_FILE:-$MYSQL_ROOT_PASSWORD_FILE}"
if [ -z "$p" ] && [ -n "$f" ] && [ -r "$f" ]; then p=$(cat "$f"); fi
if [ -n "$p" ]; then export MYSQL_PWD="$p"; fi
t="$0"
if [ "$t" = mysql ] && command -v mariadb >/dev/null 2>&1; then t=mariadb; fi
if [ "$t" = mysqldump ] && command -v mariadb-dump >/dev/null 2>&1; then t=mariadb-dump; fi
exec "$t" -uroot "$@"`

// mysql builds a mysql client run; db may be empty.
func (a *Admin) mysql(in *Instance, db string, args ...string) Cmd {
	return a.mysqlTool(in, "mysql", db, args...)
}

func (a *Admin) mysqlTool(in *Instance, tool, db string, args ...string) Cmd {
	all := append([]string{"--default-character-set=utf8mb4"}, args...)
	if db != "" {
		all = append(all, "--", db)
	}
	if in.Where == "docker" {
		return Cmd{Name: "docker", Args: append([]string{"exec", "-i", in.Container, "sh", "-c", dockerMySQL, tool}, all...)}
	}
	name := a.mysqlClient()
	if tool == "mysqldump" {
		name = "mysqldump"
		if a.look("mariadb-dump") {
			name = "mariadb-dump"
		}
	}
	return Cmd{Name: name, Args: append(append([]string{}, in.auth...), all...), Env: in.env}
}

// psql builds a psql run against db as the superuser.
func (a *Admin) psql(in *Instance, db string, readOnly bool, args ...string) Cmd {
	return a.pgTool(in, "psql", readOnly, append([]string{"-X", "-v", "ON_ERROR_STOP=1", "-d", db}, args...)...)
}

func (a *Admin) pgTool(in *Instance, tool string, readOnly bool, args ...string) Cmd {
	env := []string{"env"}
	if readOnly {
		env = append(env, "PGOPTIONS=-c default_transaction_read_only=on")
	}
	if in.Where == "docker" {
		if !hasArg(args, "-U") {
			args = append([]string{"-U", in.pgUser}, args...)
		}
		return Cmd{Name: "docker", Args: append(append(append([]string{"exec", "-i", in.Container}, env...), tool), args...)}
	}
	return Cmd{Name: "runuser", Args: append(append(append([]string{"-u", "postgres", "--"}, env...), tool), args...)}
}

func hasArg(args []string, a string) bool {
	for _, x := range args {
		if x == a {
			return true
		}
	}
	return false
}

// exec runs SQL on stdin and returns stdout.
func (a *Admin) exec(ctx context.Context, in *Instance, db, sql string, args ...string) (string, error) {
	var c Cmd
	if in.Postgres() {
		if db == "" {
			db = "postgres"
		}
		c = a.psql(in, db, false, append([]string{"-q"}, args...)...)
	} else {
		c = a.mysql(in, db, args...)
	}
	c.Stdin = strings.NewReader(sql)
	out, err := a.output(ctx, c)
	if err != nil {
		return out, &CmdError{Msg: cleanErr(err.Error())}
	}
	return out, nil
}

// rows runs a query and splits tab-separated output (mysql -N -B, psql -At).
func (a *Admin) rows(ctx context.Context, in *Instance, db, sql string) ([][]string, error) {
	var out string
	var err error
	if in.Postgres() {
		out, err = a.exec(ctx, in, db, sql, "-At", "-F", "\t")
	} else {
		out, err = a.exec(ctx, in, db, sql, "-N", "-B")
	}
	if err != nil {
		return nil, err
	}
	var rows [][]string
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if !in.Postgres() {
			for i := range f {
				f[i] = unescapeMySQL(f[i])
			}
		}
		rows = append(rows, f)
	}
	return rows, nil
}

func unescapeMySQL(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	r := strings.NewReplacer(`\\`, `\`, `\t`, "\t", `\n`, "\n", `\0`, "\x00")
	return r.Replace(s)
}

var (
	mysqlErrRe = regexp.MustCompile(`^ERROR \d+ \([0-9A-Z]+\)(?: at line (\d+))?: `)
	psqlErrRe  = regexp.MustCompile(`^psql:<stdin>:(\d+): (?:ERROR|FATAL|WARNING):\s+`)
)

func cleanErr(s string) string {
	s = strings.TrimSpace(s)
	var keep []string
	inEcho := false // mysql echoes the failing statement between dashed lines
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if strings.Trim(l, "-") == "" && len(l) >= 10 {
			inEcho = !inEcho
			continue
		}
		if inEcho || l == "" || strings.HasPrefix(l, "mysql: [Warning]") || strings.HasPrefix(l, "mariadb: [Warning]") {
			continue
		}
		if m := mysqlErrRe.FindStringSubmatch(l); m != nil {
			l = l[len(m[0]):]
			if m[1] != "" {
				l = "Line " + m[1] + ": " + l
			}
		} else if m := psqlErrRe.FindStringSubmatch(l); m != nil {
			l = "Line " + m[1] + ": " + l[len(m[0]):]
		} else {
			l = strings.TrimPrefix(strings.TrimPrefix(l, "ERROR:  "), "FATAL:  ")
		}
		keep = append(keep, l)
	}
	if len(keep) == 0 {
		return s
	}
	return strings.Join(keep, "\n")
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// --- names and quoting ---

var (
	dbNameRe   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_$-]{0,63}$`)
	userNameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.$-]{0,79}$`)
	hostRe     = regexp.MustCompile(`^[A-Za-z0-9.%_:-]{1,255}$`)
	simpleRe   = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
)

// SystemDatabases can't be dropped from the panel.
var SystemDatabases = map[string]bool{"mysql": true, "information_schema": true, "performance_schema": true, "sys": true,
	"postgres": true, "template0": true, "template1": true, "psa": true, "apsc": true}

// SystemUsers can't be dropped or have their password changed from the panel.
var SystemUsers = map[string]bool{"root": true, "mysql.sys": true, "mysql.session": true, "mysql.infoschema": true, "mariadb.sys": true,
	"debian-sys-maint": true, "admin": true, "postgres": true, "pma_controluser": true}

func checkDB(n string) error {
	if !dbNameRe.MatchString(n) {
		return fmt.Errorf("%w: database names are letters, digits, _ $ and -, up to 64 characters", ErrInvalid)
	}
	return nil
}

func checkUser(n string) error {
	if !userNameRe.MatchString(n) {
		return fmt.Errorf("%w: user names are letters, digits, _ . $ and -, up to 80 characters", ErrInvalid)
	}
	return nil
}

func checkHost(h string) error {
	if !hostRe.MatchString(h) {
		return fmt.Errorf("%w: host is a name, an IP, localhost, or %% for anywhere", ErrInvalid)
	}
	return nil
}

func checkPassword(p string) error {
	if len(p) < 8 || len(p) > 200 || strings.ContainsAny(p, "'\\\x00\n\r") {
		return fmt.Errorf("%w: passwords are 8 to 200 characters, without quotes, backslashes or line breaks", ErrInvalid)
	}
	return nil
}

func myIdent(s string) string { return "`" + strings.ReplaceAll(s, "`", "``") + "`" }

// myGrantDB quotes a database name for GRANT/REVOKE, where _ and % are wildcards.
func myGrantDB(s string) string {
	return myIdent(strings.NewReplacer("_", `\_`, "%", `\%`).Replace(s))
}

func myStr(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func myAccount(user, host string) string { return myStr(user) + "@" + myStr(host) }

func pgIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

func pgStr(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
