package wordpress

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/rtcheck"
)

var wpVersion = regexp.MustCompile(`\$wp_version\s*=\s*'([^']+)'`)

// RestoreTest unpacks a site's backup (the newest, or the given one) into a
// scratch folder, checks the WordPress files in it and loads its database
// dump into a scratch database. The live site isn't touched.
func (w *WP) RestoreTest(ctx context.Context, path, name string, out io.Writer) (*rtcheck.Result, error) {
	list, err := w.Backups(path)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, errors.New("there are no backups of this site yet")
	}
	b := list[0]
	if name != "" {
		found := false
		for _, x := range list {
			if x.Name == name {
				b, found = x, true
			}
		}
		if !found {
			return nil, errors.New("that backup isn't one of this site's")
		}
	}
	r := &rtcheck.Result{Kind: "wordpress", Target: path, Backup: b.Name, BackupBytes: b.Size}
	if t, err := time.Parse(time.RFC3339, b.Created); err == nil {
		r.BackupTime = t.Unix()
	}
	archive := filepath.Join(w.siteBackups(path), b.Name)
	raw := make([]byte, 4)
	_, _ = rand.Read(raw)
	tmp := filepath.Join(w.siteBackups(path), ".restore-test-"+hex.EncodeToString(raw))
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return nil, err
	}
	r.Scratch = tmp
	defer func() {
		if os.RemoveAll(tmp) == nil {
			r.Cleaned = true
		}
	}()

	fmt.Fprintf(out, "→ Unpacking %s into a scratch folder\n", b.Name)
	start := time.Now()
	_, err = w.exec(ctx, ExecOpts{}, "tar", "-xzf", archive, "-C", tmp)
	r.RestoreS = time.Since(start).Seconds()
	if err != nil {
		r.Add("unpacks", "fail", errText(err))
		return r, nil
	}
	r.Files, r.Bytes = rtcheck.Count(tmp)
	r.Add("unpacks", "ok", fmt.Sprintf("%d files in %s", r.Files, time.Duration(r.RestoreS*float64(time.Second)).Round(time.Second)))

	if v, err := os.ReadFile(filepath.Join(tmp, "wp-includes", "version.php")); err != nil {
		r.Add("WordPress files", "fail", "wp-includes/version.php is missing")
	} else if m := wpVersion.FindSubmatch(v); m != nil {
		r.Add("WordPress files", "ok", "WordPress "+string(m[1]))
	} else {
		r.Add("WordPress files", "warn", "can't read the WordPress version")
	}
	if _, err := os.Stat(filepath.Join(tmp, "wp-config.php")); err != nil {
		r.Add("wp-config.php", "warn", "wp-config.php isn't in the backup (it may live one folder up)")
	} else {
		r.Add("wp-config.php", "ok", "")
	}
	if _, err := os.Stat(filepath.Join(tmp, "wp-content")); err != nil {
		r.Add("wp-content", "fail", "wp-content is missing")
	} else {
		r.Add("wp-content", "ok", "")
	}
	dump := filepath.Join(tmp, "fleet-db.sql")
	if _, err := os.Stat(dump); err != nil {
		r.Add("database", "fail", "the backup holds no database dump")
		return r, nil
	}
	run := func(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, error) {
		o, err := w.exec(ctx, ExecOpts{Stdin: stdin}, name, args...)
		if err != nil {
			return o, errors.New(strings.TrimSpace(errText(err)))
		}
		return o, nil
	}
	rtcheck.CheckDump(ctx, r, run, "database", "mariadb", dump, out)
	return r, nil
}
