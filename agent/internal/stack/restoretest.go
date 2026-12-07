package stack

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/rtcheck"
)

// RestoreTest restores a site's snapshot (the newest, or the given one) into
// a scratch folder, checks the backup repository, counts the files and loads
// the database dumps into scratch databases. The live site isn't touched.
func (s *Stack) RestoreTest(ctx context.Context, user, snapshot string, out io.Writer) (*rtcheck.Result, error) {
	st, err := s.site(user)
	if err != nil {
		return nil, err
	}
	snaps, err := s.Snapshots(ctx, user)
	if err != nil {
		return nil, err
	}
	snap, err := pickSnap(snaps, snapshot)
	if err != nil {
		return nil, err
	}
	env, _, _, err := s.resticEnv()
	if err != nil {
		return nil, err
	}
	r := &rtcheck.Result{Kind: "site", Target: user, Backup: snap.Short, BackupBytes: 0}
	if t, err := time.Parse(time.RFC3339Nano, snap.Time); err == nil {
		r.BackupTime = t.Unix()
	}
	raw := make([]byte, 4)
	_, _ = rand.Read(raw)
	tmp := filepath.Join(s.sitesDir(), ".restore-test-"+user+"-"+hex.EncodeToString(raw))
	r.Scratch = tmp
	defer func() {
		if os.RemoveAll(tmp) == nil {
			r.Cleaned = true
		}
	}()

	step(out, "Checking the backup repository (a sample of its data)")
	var chk bytes.Buffer
	if err := s.run().Run(ctx, Cmd{Name: "restic", Args: []string{"check", "--read-data-subset", "1/20"}, Env: env}, &chk); err != nil {
		r.Add("repository", "fail", lastLine(chk.String()))
	} else {
		r.Add("repository", "ok", "no errors in a 5% sample")
	}

	step(out, "Restoring snapshot %s into a scratch folder", snap.Short)
	start := time.Now()
	var b bytes.Buffer
	if err := s.run().Run(ctx, Cmd{Name: "restic", Args: []string{"restore", snap.ID, "--target", tmp, "--include", st.Root}, Env: env}, io.MultiWriter(&b, out)); err != nil {
		r.RestoreS = time.Since(start).Seconds()
		r.Add("restores", "fail", lastLine(b.String()))
		return r, nil
	}
	r.RestoreS = time.Since(start).Seconds()
	src := filepath.Join(tmp, st.Root)
	if !exists(src) {
		r.Add("restores", "fail", "the snapshot doesn't hold the site's folder")
		return r, nil
	}
	r.Files, r.Bytes = rtcheck.Count(src)
	r.Add("restores", "ok", fmt.Sprintf("%d files in %s", r.Files, time.Duration(r.RestoreS*float64(time.Second)).Round(time.Second)))
	if r.Files == 0 {
		r.Add("files", "fail", "the snapshot is empty")
	}
	if !exists(filepath.Join(src, "public")) {
		r.Add("site folder", "warn", "no public folder in the restored site")
	}
	run := s.dbRunner()
	if st.DBEngine != "" {
		rtcheck.CheckDump(ctx, r, run, "database "+st.DBName, st.DBEngine, filepath.Join(src, ".fleet", "db.sql"), out)
	}
	for _, d := range st.DBs {
		rtcheck.CheckDump(ctx, r, run, "database "+d, "mariadb", filepath.Join(src, ".fleet", "db-"+d+".sql"), out)
	}
	return r, nil
}

func (s *Stack) dbRunner() rtcheck.Runner {
	return func(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, error) {
		c := Cmd{Name: name, Args: args}
		if f, ok := stdin.(*os.File); ok {
			c.StdinFile = f.Name()
		} else if stdin != nil {
			c.Stdin, _ = io.ReadAll(stdin)
		}
		var b bytes.Buffer
		err := s.run().Run(ctx, c, &b)
		if err != nil {
			return b.Bytes(), errors.New(rtcheck.Trim(lastLine(b.String())+" ("+err.Error()+")", 300))
		}
		return b.Bytes(), nil
	}
}

func pickSnap(snaps []Snapshot, id string) (Snapshot, error) {
	if len(snaps) == 0 {
		return Snapshot{}, errors.New("there are no backups of this site yet")
	}
	if id == "" {
		return snaps[0], nil
	}
	for _, sn := range snaps {
		if sn.ID == id || sn.Short == id || (len(id) >= 8 && strings.HasPrefix(sn.ID, id)) {
			return sn, nil
		}
	}
	return Snapshot{}, errors.New("that snapshot isn't one of this site's")
}
