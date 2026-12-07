// Package rtcheck holds what every backup restore test reports, and the
// scratch-database import the file-level tests share: a dump is loaded into
// a new database with a random name, its tables are counted, and the
// database is dropped. Dumps that switch databases (USE, CREATE DATABASE,
// \connect) are never loaded, so a test can't write into a live database.
package rtcheck

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// Result is one restore test.
type Result struct {
	Kind        string   `json:"kind"`
	Target      string   `json:"target"`
	Backup      string   `json:"backup,omitempty"`
	BackupTime  int64    `json:"backup_time,omitempty"` // unix seconds
	BackupBytes int64    `json:"backup_bytes,omitempty"`
	RestoreS    float64  `json:"restore_s,omitempty"`
	BootS       float64  `json:"boot_s,omitempty"`
	Scratch     string   `json:"scratch,omitempty"`
	Files       int64    `json:"files,omitempty"`
	Bytes       int64    `json:"bytes,omitempty"`
	Checks      []Check  `json:"checks"`
	Kept        bool     `json:"kept,omitempty"`
	Cleaned     bool     `json:"cleaned"`
	Notes       []string `json:"notes,omitempty"`
}

// Check is one thing the test looked at. Level: ok, warn, fail or skip.
type Check struct {
	Name   string `json:"name"`
	Level  string `json:"level"`
	Detail string `json:"detail,omitempty"`
}

func (r *Result) Add(name, level, detail string) {
	r.Checks = append(r.Checks, Check{Name: name, Level: level, Detail: Trim(detail, 400)})
}

// Failed is true when any check failed.
func (r *Result) Failed() bool {
	for _, c := range r.Checks {
		if c.Level == "fail" {
			return true
		}
	}
	return false
}

func Trim(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// Runner runs a command with optional stdin and returns stdout (stderr in the error).
type Runner func(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, error)

// Exec is the real Runner.
func Exec(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, name, args...)
	c.Stdin = stdin
	var e strings.Builder
	c.Stderr = &e
	out, err := c.Output()
	if err != nil {
		msg := strings.TrimSpace(e.String())
		if msg == "" {
			msg = err.Error()
		}
		return out, errors.New(Trim(msg, 300))
	}
	return out, nil
}

var switches = regexp.MustCompile(`(?i)^\s*(USE\s+|CREATE\s+DATABASE\b|\\connect\b|\\c\s)`)

// DumpInfo reads a dump: whether it looks complete, whether it switches databases, how many tables it creates.
func DumpInfo(path string) (complete, switchesDB bool, tables int, size int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return false, false, 0, 0, err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil {
		size = st.Size()
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 64<<20)
	last := ""
	for sc.Scan() {
		l := sc.Text()
		if switches.MatchString(l) {
			switchesDB = true
		}
		if len(l) > 13 && strings.EqualFold(l[:13], "CREATE TABLE ") {
			tables++
		}
		if t := strings.TrimSpace(l); t != "" {
			last = t
		}
	}
	if err := sc.Err(); err != nil {
		return false, switchesDB, tables, size, err
	}
	complete = strings.HasPrefix(last, "-- Dump completed") || strings.Contains(last, "PostgreSQL database dump complete")
	return complete, switchesDB, tables, size, nil
}

// Scratch loads a dump into a throwaway database and drops it again.
// engine is "mariadb" or "postgresql". It returns the number of tables
// found after the load, or why it didn't load (skip != "").
func Scratch(ctx context.Context, run Runner, engine, dump string, out io.Writer) (tables int, skip string, err error) {
	complete, sw, _, _, err := DumpInfo(dump)
	if err != nil {
		return 0, "", fmt.Errorf("can't read the dump: %w", err)
	}
	if sw {
		return 0, "the dump switches databases (USE / CREATE DATABASE / \\connect), so it isn't loaded anywhere to keep live databases safe", nil
	}
	_ = complete
	raw := make([]byte, 5)
	_, _ = rand.Read(raw)
	name := "sk_restore_test_" + hex.EncodeToString(raw)
	switch engine {
	case "mariadb", "mysql":
		bin := firstBin("mariadb", "mysql")
		if bin == "" {
			return 0, "no MariaDB/MySQL client on this server", nil
		}
		if _, err := run(ctx, nil, bin, "-e", "SELECT 1"); err != nil {
			return 0, "no local database admin access (" + Trim(err.Error(), 120) + ")", nil
		}
		fmt.Fprintf(out, "→ Loading the dump into a scratch database %s\n", name)
		if _, err := run(ctx, nil, bin, "-e", "CREATE DATABASE `"+name+"`"); err != nil {
			return 0, "", fmt.Errorf("couldn't create a scratch database: %w", err)
		}
		defer func() {
			_, _ = run(context.WithoutCancel(ctx), nil, bin, "-e", "DROP DATABASE IF EXISTS `"+name+"`")
		}()
		f, err := os.Open(dump)
		if err != nil {
			return 0, "", err
		}
		defer f.Close()
		if _, err := run(ctx, f, bin, "--default-character-set=utf8mb4", name); err != nil {
			return 0, "", fmt.Errorf("the dump didn't load: %w", err)
		}
		o, err := run(ctx, nil, bin, "-N", "-B", "-e", "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='"+name+"'")
		if err != nil {
			return 0, "", err
		}
		n, _ := strconv.Atoi(strings.TrimSpace(string(o)))
		return n, "", nil
	case "postgresql", "postgres":
		if _, err := LookPath("psql"); err != nil {
			return 0, "no PostgreSQL client on this server", nil
		}
		fmt.Fprintf(out, "→ Loading the dump into a scratch database %s\n", name)
		if _, err := run(ctx, nil, "runuser", "-u", "postgres", "--", "createdb", name); err != nil {
			return 0, "no local PostgreSQL admin access (" + Trim(err.Error(), 120) + ")", nil
		}
		defer func() {
			_, _ = run(context.WithoutCancel(ctx), nil, "runuser", "-u", "postgres", "--", "dropdb", "--if-exists", name)
		}()
		f, err := os.Open(dump)
		if err != nil {
			return 0, "", err
		}
		defer f.Close()
		if _, err := run(ctx, f, "runuser", "-u", "postgres", "--", "psql", "-q", "-v", "ON_ERROR_STOP=1", "-d", name); err != nil {
			return 0, "", fmt.Errorf("the dump didn't load: %w", err)
		}
		o, err := run(ctx, nil, "runuser", "-u", "postgres", "--", "psql", "-tAc",
			"select count(*) from information_schema.tables where table_schema not in ('pg_catalog','information_schema')", "-d", name)
		if err != nil {
			return 0, "", err
		}
		n, _ := strconv.Atoi(strings.TrimSpace(string(o)))
		return n, "", nil
	}
	return 0, "unknown database engine " + engine, nil
}

// CheckDump adds the dump checks to r: complete, and loaded into a scratch database.
func CheckDump(ctx context.Context, r *Result, run Runner, label, engine, dump string, out io.Writer) {
	complete, _, created, size, err := DumpInfo(dump)
	if err != nil {
		r.Add(label, "fail", "the dump is missing from the backup: "+err.Error())
		return
	}
	if size == 0 {
		r.Add(label, "fail", "the dump is empty")
		return
	}
	if !complete {
		r.Add(label+" complete", "warn", "the dump doesn't end with the dump tool's “completed” line: it may have been cut short")
	} else {
		r.Add(label+" complete", "ok", fmt.Sprintf("%s, %d tables", human(size), created))
	}
	n, skip, err := Scratch(ctx, run, engine, dump, out)
	switch {
	case err != nil:
		r.Add(label+" loads", "fail", err.Error())
	case skip != "":
		r.Add(label+" loads", "skip", skip)
	case n == 0:
		r.Add(label+" loads", "fail", "loaded, but no tables came out of it")
	default:
		r.Add(label+" loads", "ok", fmt.Sprintf("%d tables in a scratch database (dropped again)", n))
	}
}

func human(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// LookPath finds programs; tests replace it.
var LookPath = exec.LookPath

func firstBin(names ...string) string {
	for _, n := range names {
		if p, err := LookPath(n); err == nil {
			return p
		}
	}
	return ""
}

// Count walks a folder and returns its files and bytes.
func Count(dir string) (files, bytes int64) {
	_ = walk(dir, func(size int64) { files++; bytes += size })
	return
}
