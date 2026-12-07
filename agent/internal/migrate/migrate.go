// Package migrate moves hosting accounts off cPanel and Plesk onto the web
// stack (and Mailcow).
//
// On the old server the agent packs the account: cPanel's own pkgacct
// archive, or for Plesk a "fleet-export" folder (manifest, database dumps,
// document roots and Maildirs read from the psa database and disk). It
// pushes that with rsync over SSH to the new server, using a key made for
// this one job. The new server accepts the key for a dedicated user whose
// only command is `fleet-agent rsync-guard`, which lets rsync write into the
// job's folder and nothing else. A cPanel backup file already on the new
// server (Backup → Download a Full Account Backup) imports the same way.
//
// The import creates one web stack site per domain (addon domains and
// subdomains included, parked domains as aliases), copies the files, loads
// the databases and re-creates their users with the same password hashes
// (so wp-config.php and friends keep working), adds mail domains, mailboxes
// (hashes kept) and forwarders to Mailcow and copies the mail. A failure
// removes the sites and databases it made.
package migrate

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/denny-bold/fleet-console/agent/internal/stack"
)

const Format = "fleet-export/1"

var (
	idRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{7,63}$`)
	domainRe = regexp.MustCompile(`^(?i)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	dbNameRe = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	dbUserRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,80}$`)
	localRe  = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	nativeRe = regexp.MustCompile(`^\*[0-9A-Fa-f]{40}$`)

	ErrBadID = errors.New("bad import id")
)

// Manifest is what an account holds, whichever panel it came from. Paths
// are relative to the folder the manifest was read from.
type Manifest struct {
	Format    string       `json:"format"`
	Panel     string       `json:"panel"` // cpanel | plesk
	Account   string       `json:"account"`
	OldHome   string       `json:"old_home,omitempty"` // for path warnings and cron rewrites
	Domains   []Domain     `json:"domains"`
	Databases []Database   `json:"databases"`
	Mail      []MailDomain `json:"mail"`
	Cron      string       `json:"cron,omitempty"`
	Notes     []string     `json:"notes,omitempty"`
	base      string
}

type Domain struct {
	Name       string   `json:"name"`
	Docroot    string   `json:"docroot"`     // relative
	OldDocroot string   `json:"old_docroot"` // absolute, on the old server
	Aliases    []string `json:"aliases"`
	PHP        string   `json:"php,omitempty"`
	Main       bool     `json:"main,omitempty"`
}

type Database struct {
	Name  string   `json:"name"`
	Dump  string   `json:"dump"` // relative
	Users []DBUser `json:"users"`
}

type DBUser struct {
	Name string `json:"name"`
	Hash string `json:"hash,omitempty"` // mysql_native_password "*HEX"; empty = make a new password
}

type MailDomain struct {
	Domain   string    `json:"domain"`
	Boxes    []Mailbox `json:"boxes"`
	Forwards []Forward `json:"forwards"`
}

type Mailbox struct {
	Local   string `json:"local"`
	Name    string `json:"name,omitempty"`
	Hash    string `json:"hash"` // Dovecot scheme prefix, e.g. {SHA512-CRYPT}$6$...
	QuotaMB int64  `json:"quota_mb,omitempty"`
	Maildir string `json:"maildir"` // relative
}

type Forward struct {
	From string   `json:"from"`
	To   []string `json:"to"`
}

func (m *Manifest) path(rel string) string {
	if rel == "" {
		return ""
	}
	p := filepath.Join(m.base, filepath.Clean("/"+rel))
	return p
}

// Runner is how commands run (stack's runner, so tests can fake both).
type Runner = stack.Runner

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func step(out io.Writer, f string, a ...any) { fmt.Fprintf(out, "→ "+f+"\n", a...) }

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

var phpDigits = regexp.MustCompile(`php-?(\d)\.?(\d{1,2})`)

// phpVersion turns ea-php81, alt-php74, plesk-php82-fpm, php-8.3 into "8.1" etc.
func phpVersion(handler string) string {
	m := phpDigits.FindStringSubmatch(strings.ToLower(handler))
	if m == nil {
		return ""
	}
	minor, _ := strconv.Atoi(m[2])
	return m[1] + "." + strconv.Itoa(minor)
}

// readKV reads key=value (cPanel cp/<user>) or key: value lines.
func readKV(p string, sep string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(p)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), sep); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

// skipHost: names a panel adds for its own services, not the site.
func skipHost(h string) bool {
	for _, p := range []string{"mail.", "autodiscover.", "autoconfig.", "cpanel.", "webmail.", "whm.", "webdisk.", "cpcalendars.", "cpcontacts.", "ftp.", "ipv4.", "ipv6."} {
		if strings.HasPrefix(h, p) {
			return true
		}
	}
	return false
}

// filterSQL streams a MySQL dump into MariaDB-compatible SQL: MySQL 8
// collations MariaDB lacks are mapped, and DEFINER clauses (users that do not
// exist here) are dropped.
func filterSQL(in io.Reader, out io.Writer) error {
	definer := regexp.MustCompile("DEFINER=(`[^`]*`|'[^']*'|[^ @]+)@(`[^`]*`|'[^']*'|[^ ]+) ?")
	r := bufio.NewReaderSize(in, 1<<20)
	w := bufio.NewWriterSize(out, 1<<20)
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			if bytes.Contains(line, []byte("0900_")) {
				line = bytes.ReplaceAll(line, []byte("utf8mb4_0900_ai_ci"), []byte("utf8mb4_unicode_ci"))
				line = bytes.ReplaceAll(line, []byte("utf8mb4_0900_as_cs"), []byte("utf8mb4_bin"))
				line = bytes.ReplaceAll(line, []byte("utf8mb4_0900_bin"), []byte("utf8mb4_bin"))
			}
			if bytes.Contains(line, []byte("DEFINER=")) {
				line = definer.ReplaceAll(line, nil)
			}
			if _, werr := w.Write(line); werr != nil {
				return werr
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	return w.Flush()
}

func randomPassword() string {
	const a = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 24)
	r := make([]byte, 24)
	_, _ = rand.Read(r)
	for i := range b {
		b[i] = a[int(r[i])%len(a)]
	}
	return string(b)
}

// sqlQuote quotes a string literal for MariaDB.
func sqlQuote(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
