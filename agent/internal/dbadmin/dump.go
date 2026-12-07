package dbadmin

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// BackupDir is where exports go when the panel doesn't name a path.
const BackupDir = "/var/backups/fleet-db"

// Export dumps db to dest on this machine (gzip when dest ends in .gz) and
// returns its size. The file is written next to dest and moved into place
// only when the dump finished, so a failed export never leaves half a file.
func (a *Admin) Export(ctx context.Context, in *Instance, db, dest string) (int64, error) {
	if err := checkDB(db); err != nil {
		return 0, err
	}
	if dest == "" || !filepath.IsAbs(dest) || strings.ContainsRune(dest, 0) {
		return 0, fmt.Errorf("%w: give an absolute path for the dump", ErrInvalid)
	}
	dest = filepath.Clean(dest)
	if !strings.HasSuffix(dest, ".sql") && !strings.HasSuffix(dest, ".sql.gz") {
		return 0, fmt.Errorf("%w: the dump's name ends in .sql or .sql.gz", ErrInvalid)
	}
	if _, err := os.Lstat(dest); err == nil {
		return 0, fmt.Errorf("%w: %s already exists", ErrInvalid, dest)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return 0, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), "."+filepath.Base(dest)+".part-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name()) // no-op after the rename
	_ = tmp.Chmod(0o600)
	var w io.Writer = tmp
	var gz *gzip.Writer
	if strings.HasSuffix(dest, ".gz") {
		gz = gzip.NewWriter(tmp)
		w = gz
	}
	bw := bufio.NewWriterSize(w, 1<<20)
	var c Cmd
	if in.Postgres() {
		c = a.pgTool(in, "pg_dump", false, "--no-owner", "--no-privileges", "--encoding=UTF8", "-d", db)
	} else {
		c = a.mysqlTool(in, "mysqldump", db, "--single-transaction", "--quick", "--routines", "--triggers", "--events", "--hex-blob")
	}
	c.Stdout = bw
	runErr := a.run(ctx, c)
	if err := bw.Flush(); err != nil && runErr == nil {
		runErr = err
	}
	if gz != nil {
		if err := gz.Close(); err != nil && runErr == nil {
			runErr = err
		}
	}
	if err := tmp.Close(); err != nil && runErr == nil {
		runErr = err
	}
	if runErr != nil {
		return 0, &CmdError{Msg: cleanErr(runErr.Error())}
	}
	if err := os.Rename(tmp.Name(), dest); err != nil {
		return 0, err
	}
	st, err := os.Stat(dest)
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}

// Import loads a dump file from this machine into db: plain SQL, gzipped
// SQL, or (PostgreSQL) a pg_dump custom-format archive. create makes db first
// when it doesn't exist.
func (a *Admin) Import(ctx context.Context, in *Instance, db, path string, create bool) error {
	if err := checkDB(db); err != nil {
		return err
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%w: give an absolute path to the dump", ErrInvalid)
	}
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("%w: %s doesn't exist", ErrNotFound, path)
		}
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 1<<20)
	var r io.Reader = br
	if head, _ := br.Peek(2); bytes.Equal(head, []byte{0x1f, 0x8b}) {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return fmt.Errorf("%w: not a readable gzip file", ErrInvalid)
		}
		defer gz.Close()
		r = bufio.NewReaderSize(gz, 1<<20)
	}
	if create {
		dbs, err := a.Databases(ctx, in)
		if err != nil {
			return err
		}
		found := false
		for _, d := range dbs {
			found = found || d.Name == db
		}
		if !found {
			if err := a.CreateDatabase(ctx, in, db, "", "", ""); err != nil {
				return err
			}
		}
	}
	var c Cmd
	custom := false
	if pr, ok := r.(*bufio.Reader); ok {
		head, _ := pr.Peek(5)
		custom = string(head) == "PGDMP"
	}
	switch {
	case in.Postgres() && custom:
		c = a.pgTool(in, "pg_restore", false, "--no-owner", "--no-privileges", "--exit-on-error", "-d", db)
	case in.Postgres():
		c = a.psql(in, db, false, "-q")
	case custom:
		return fmt.Errorf("%w: that's a PostgreSQL archive, not a MySQL dump", ErrInvalid)
	default:
		c = a.mysql(in, db)
	}
	c.Stdin = r
	c.Stdout = io.Discard
	if err := a.run(ctx, c); err != nil {
		return &CmdError{Msg: cleanErr(err.Error())}
	}
	return nil
}
