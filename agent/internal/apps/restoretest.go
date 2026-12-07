package apps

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

// RestoreTest restores an app's snapshot (the newest, or the given one) into a
// scratch folder, checks the backup repository and the restored files. The
// running app isn't touched.
func (m *Manager) RestoreTest(ctx context.Context, instance, snapshot string, out io.Writer) (*rtcheck.Result, error) {
	if _, err := m.state(instance); err != nil {
		return nil, err
	}
	snaps, err := m.Snapshots(ctx, instance)
	if err != nil {
		return nil, err
	}
	if len(snaps) == 0 {
		return nil, errors.New("there are no backups of this app yet")
	}
	snap := snaps[0]
	if snapshot != "" {
		found := false
		for _, s := range snaps {
			if s.ID == snapshot || s.Short == snapshot || (len(snapshot) >= 8 && strings.HasPrefix(s.ID, snapshot)) {
				snap, found = s, true
				break
			}
		}
		if !found {
			return nil, errors.New("that snapshot isn't one of this app's")
		}
	}
	r := &rtcheck.Result{Kind: "app", Target: instance, Backup: snap.Short, BackupBytes: snap.Bytes}
	if t, err := time.Parse(time.RFC3339Nano, snap.Time); err == nil {
		r.BackupTime = t.Unix()
	}
	raw := make([]byte, 4)
	_, _ = rand.Read(raw)
	tmp := filepath.Join(m.Dir, ".backups", "restore-test-"+instance+"-"+hex.EncodeToString(raw))
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return nil, err
	}
	r.Scratch = tmp
	defer func() {
		if os.RemoveAll(tmp) == nil {
			r.Cleaned = true
		}
	}()

	step(out, "Checking the backup repository (a sample of its data)")
	var chk bytes.Buffer
	if err := m.restic(ctx, &chk, nil, "check", "--read-data-subset", "1/20"); err != nil {
		r.Add("repository", "fail", lastLines(chk.String(), 2))
	} else {
		r.Add("repository", "ok", "no errors in a 5% sample")
	}

	step(out, "Restoring snapshot %s into a scratch folder", snap.Short)
	start := time.Now()
	var b bytes.Buffer
	err = m.restic(ctx, io.MultiWriter(&b, out), []string{"-v", tmp + ":/restore"}, "restore", snap.ID, "--target", "/restore")
	r.RestoreS = time.Since(start).Seconds()
	if err != nil {
		r.Add("restores", "fail", lastLines(b.String(), 2))
		return r, nil
	}
	src := filepath.Join(tmp, "data", instance)
	r.Files, r.Bytes = rtcheck.Count(src)
	if r.Files == 0 {
		r.Add("restores", "fail", "the snapshot is empty")
		return r, nil
	}
	r.Add("restores", "ok", fmt.Sprintf("%d files in %s", r.Files, time.Duration(r.RestoreS*float64(time.Second)).Round(time.Second)))
	compose := false
	for _, f := range []string{"compose.yml", "compose.yaml", "docker-compose.yml"} {
		if _, err := os.Stat(filepath.Join(src, f)); err == nil {
			compose = true
		}
	}
	if compose {
		r.Add("app definition", "ok", "the compose file is in the backup")
	} else {
		r.Add("app definition", "fail", "no compose file in the restored folder")
	}
	// Database dumps an app keeps in its folder are loaded into scratch databases too.
	run := func(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, error) {
		return rtcheck.Exec(ctx, stdin, name, args...)
	}
	for _, d := range findDumps(src) {
		rtcheck.CheckDump(ctx, r, run, "dump "+strings.TrimPrefix(d, src+"/"), "mariadb", d, out)
	}
	return r, nil
}

// findDumps lists .sql files in an app's backup folder (at most 3, not too deep).
func findDumps(dir string) []string {
	var out []string
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || len(out) >= 3 {
			return filepath.SkipDir
		}
		if info.IsDir() && strings.Count(strings.TrimPrefix(p, dir), "/") > 3 {
			return filepath.SkipDir
		}
		if !info.IsDir() && strings.HasSuffix(info.Name(), ".sql") && info.Size() > 0 {
			out = append(out, p)
		}
		return nil
	})
	return out
}
