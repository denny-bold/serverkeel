package logship

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

type sink struct {
	mu   sync.Mutex
	recs []*fleetv1.LogRecord
}

func (k *sink) send(b *fleetv1.LogsBatch) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.recs = append(k.recs, b.GetRecords()...)
	return true
}

func (k *sink) msgs() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []string
	for _, r := range k.recs {
		out = append(out, r.GetMessage())
	}
	return out
}

func (k *sink) waitFor(t *testing.T, n int) []string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if m := k.msgs(); len(m) >= n {
			return m
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("want %d lines, got %q", n, k.msgs())
	return nil
}

func appendTo(t *testing.T, p, s string) {
	t.Helper()
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func fastCfg(dir string, globs ...string) Config {
	return Config{StateFile: filepath.Join(dir, "state.json"), Files: globs,
		Poll: 10 * time.Millisecond, Rescan: 30 * time.Millisecond, Flush: 10 * time.Millisecond}
}

func run(s *Shipper, k *sink) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx, k.send); close(done) }()
	return func() { cancel(); <-done }
}

func TestFilesTailRotateResume(t *testing.T) {
	dir := t.TempDir()
	logs := filepath.Join(dir, "logs")
	os.MkdirAll(logs, 0o755)
	app := filepath.Join(logs, "app.log")
	appendTo(t, app, "old history\n")

	s := New(fastCfg(dir, filepath.Join(logs, "*.log")))
	k := &sink{}
	stop := run(s, k)
	time.Sleep(50 * time.Millisecond) // first scan: existing file starts at its end
	appendTo(t, app, "one\nERROR: two\npart")
	m := k.waitFor(t, 2)
	if m[0] != "one" || m[1] != "ERROR: two" {
		t.Fatalf("got %q", m)
	}
	if k.recs[1].GetPriority() != 3 {
		t.Fatalf("level: %d", k.recs[1].GetPriority())
	}
	appendTo(t, app, "ial\n")
	k.waitFor(t, 3)

	// a file that appears later is read from the start
	appendTo(t, filepath.Join(logs, "new.log"), "fresh\n")
	k.waitFor(t, 4)

	// rotation: the rest of the old file, then the new one
	appendTo(t, app, "before rotate\n")
	k.waitFor(t, 5)
	os.Rename(app, app+".1")
	appendTo(t, app+".1", "late old line\n")
	appendTo(t, app, "after rotate\n")
	m = k.waitFor(t, 7)
	stop()
	want := []string{"one", "ERROR: two", "partial", "fresh", "before rotate", "late old line", "after rotate"}
	if strings.Join(m, "|") != strings.Join(want, "|") {
		t.Fatalf("got  %q\nwant %q", m, want)
	}

	// next connection: carries on from the saved offsets, no repeats
	appendTo(t, app, "while away\n")
	k2 := &sink{}
	stop = run(New(fastCfg(dir, filepath.Join(logs, "*.log"))), k2)
	m = k2.waitFor(t, 1)
	time.Sleep(50 * time.Millisecond)
	stop()
	if m = k2.msgs(); len(m) != 1 || m[0] != "while away" {
		t.Fatalf("resume got %q", m)
	}
}

func TestFilesRotatedWhileAwayAndSkip(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "a.log")
	appendTo(t, app, "x\n")
	cfg := fastCfg(dir, filepath.Join(dir, "*.log"))
	stop := run(New(cfg), &sink{})
	time.Sleep(50 * time.Millisecond)
	appendTo(t, app, "seen\n")
	time.Sleep(100 * time.Millisecond)
	stop()

	appendTo(t, app, "tail of old\n")
	os.Rename(app, app+".1")
	appendTo(t, app, "new file\n")
	k := &sink{}
	stop = run(New(cfg), k)
	m := k.waitFor(t, 2)
	stop()
	if m[0] != "tail of old" || m[1] != "new file" {
		t.Fatalf("got %q", m)
	}

	// too far behind: skipped with a notice
	cfg.MaxBehind = 10
	appendTo(t, app, strings.Repeat("y\n", 20))
	k = &sink{}
	stop = run(New(cfg), k)
	m = k.waitFor(t, 1)
	appendTo(t, app, "live\n")
	m = k.waitFor(t, 2)
	stop()
	if !strings.Contains(m[0], "skipped") || k.recs[0].GetSource() != "agent" || m[1] != "live" {
		t.Fatalf("got %q", m)
	}
}

func TestFilesTruncateAndLongLine(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "b.log")
	appendTo(t, app, "")
	k := &sink{}
	stop := run(New(fastCfg(dir, app)), k)
	time.Sleep(50 * time.Millisecond)
	appendTo(t, app, strings.Repeat("z", maxLine+100)+"\nafter long\n")
	k.waitFor(t, 2)
	os.Truncate(app, 0)
	time.Sleep(30 * time.Millisecond)
	appendTo(t, app, "post-truncate\n")
	m := k.waitFor(t, 3)
	stop()
	if !strings.HasSuffix(m[0], "[cut]") || len(m[0]) > maxLine+20 || m[1] != "after long" || m[2] != "post-truncate" {
		t.Fatalf("got %d %q %q", len(m[0]), m[1:], m[0][len(m[0])-10:])
	}
}

func TestDockerJSON(t *testing.T) {
	dir := t.TempDir()
	cdir := filepath.Join(dir, "abcdef1234567890")
	os.MkdirAll(cdir, 0o755)
	cfgJSON, _ := json.Marshal(map[string]any{"Name": "/web-1", "Config": map[string]any{"Image": "nginx:1.27",
		"Labels": map[string]string{"com.docker.compose.project": "shop", "com.docker.compose.service": "web"}}})
	os.WriteFile(filepath.Join(cdir, "config.v2.json"), cfgJSON, 0o644)
	logf := filepath.Join(cdir, "abcdef1234567890-json.log")
	appendTo(t, logf, "")
	m := metaFor(logf) // path is not under /var/lib/docker here
	m.source, m.docker, m.access = "docker", true, false
	dockerMeta(&m, cdir)
	s := New(fastCfg(dir))
	f, _ := os.Open(logf)
	defer f.Close()
	tl := &tail{path: logf, f: f, meta: m}
	out := make(chan item, 10)
	ts := "2026-11-27T10:00:00.123456789Z"
	appendTo(t, logf, fmt.Sprintf(`{"log":"level=warn first part ","stream":"stderr","time":%q}`+"\n", ts))
	appendTo(t, logf, `{"log":"second part\n","stream":"stderr","time":"2026-11-27T10:00:01Z"}`+"\n")
	if !s.read(context.Background(), tl, -1, out) || len(out) != 1 {
		t.Fatalf("items: %d", len(out))
	}
	r := (<-out).rec
	if r.GetMessage() != "level=warn first part second part" || r.GetUnit() != "web-1" || r.GetPriority() != 4 ||
		r.GetFields()["compose_project"] != "shop" || r.GetFields()["stream"] != "stderr" || r.GetSource() != "docker" {
		t.Fatalf("%+v", r)
	}
	if want, _ := time.Parse(time.RFC3339Nano, ts); r.GetTsUnixNs() != want.UnixNano() {
		t.Fatalf("ts %d", r.GetTsUnixNs())
	}
}

func TestJournal(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	fake := filepath.Join(dir, "journalctl")
	lines := []string{
		`{"__CURSOR":"c1","__REALTIME_TIMESTAMP":"1764237600000000","MESSAGE":"Started nginx.","PRIORITY":"6","_SYSTEMD_UNIT":"init.scope","SYSLOG_IDENTIFIER":"systemd","_PID":"1"}`,
		`{"__CURSOR":"c2","__REALTIME_TIMESTAMP":"1764237601000000","MESSAGE":[104,105,255],"PRIORITY":"3","_TRANSPORT":"kernel"}`,
		`{"__CURSOR":"c3","__REALTIME_TIMESTAMP":"1764237602000000","MESSAGE":"[error] boom","PRIORITY":"6","CONTAINER_NAME":"db","IMAGE_NAME":"postgres:16"}`,
	}
	script := "#!/bin/sh\necho \"$@\" >> " + argsFile + "\ncat <<'EOF'\n" + strings.Join(lines, "\n") + "\nEOF\nexec sleep 30\n"
	os.WriteFile(fake, []byte(script), 0o755)
	cfg := Config{StateFile: filepath.Join(dir, "state.json"), Journal: true, Journalctl: fake, Flush: 10 * time.Millisecond, CatchUp: 100 * 365 * 24 * time.Hour}
	k := &sink{}
	stop := run(New(cfg), k)
	k.waitFor(t, 3)
	stop()
	r := k.recs
	if r[0].GetUnit() != "init.scope" || r[0].GetIdent() != "systemd" || r[0].GetFields()["pid"] != "1" || r[0].GetTsUnixNs() != 1764237600000000000 {
		t.Fatalf("%+v", r[0])
	}
	if r[1].GetMessage() != "hi�" || r[1].GetUnit() != "kernel" || r[1].GetPriority() != 3 {
		t.Fatalf("%+v", r[1])
	}
	if r[2].GetUnit() != "db" || r[2].GetPriority() != 3 || r[2].GetFields()["image"] != "postgres:16" {
		t.Fatalf("%+v", r[2])
	}
	// resumes after the saved cursor
	stop = run(New(cfg), &sink{})
	time.Sleep(100 * time.Millisecond)
	stop()
	b, _ := os.ReadFile(argsFile)
	got := strings.Split(strings.TrimSpace(string(b)), "\n")
	if !strings.Contains(got[0], "-n 0") || !strings.Contains(got[1], "--after-cursor=c3") {
		t.Fatalf("args: %q", got)
	}
	// away too long: start from now, with a notice
	cfg.CatchUp = time.Hour
	k = &sink{}
	stop = run(New(cfg), k)
	k.waitFor(t, 1)
	stop()
	b, _ = os.ReadFile(argsFile)
	got = strings.Split(strings.TrimSpace(string(b)), "\n")
	if !strings.Contains(k.recs[0].GetMessage(), "were not shipped") || !strings.Contains(got[2], "-n 0") {
		t.Fatalf("%q %q", k.recs[0].GetMessage(), got)
	}
}

func TestDetectLevel(t *testing.T) {
	cases := map[string]uint32{
		`2026/11/27 10:00:00 [error] 12#12: *1 open() failed`:                3,
		`[Thu Nov 27 10:00:00 2026] [core:warn] [pid 1] AH00111`:             4,
		`[27-Nov-2026 10:00:00] WARNING: [pool www] seems busy`:              4,
		`2026-11-27T10:00:00 0 [Note] InnoDB: ready`:                         5,
		`time=... level=debug msg=x`:                                         7,
		`{"level":"error","msg":"x"}`:                                        3,
		`just a plain line`:                                                  6,
		`[27-Nov-2026 19:10:04 UTC] PHP Fatal error:  Uncaught PDOException`: 3,
		`[27-Nov-2026 19:10:01 UTC] PHP Warning:  Undefined array key`:       4,
		`PHP Deprecated:  strlen(): Passing null`:                            5,
		`a fatal mistake, in lower case`:                                     6,
	}
	for line, want := range cases {
		if got := detectLevel(line, 6); got != want {
			t.Errorf("%q: got %d want %d", line, got, want)
		}
	}
	if p, code := accessLevel(`1.2.3.4 - - [27/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 502 157 "-" "curl"`); p != 3 || code != "502" {
		t.Errorf("access: %d %s", p, code)
	}
	if p, _ := accessLevel(`1.2.3.4 - - [x] "GET /x HTTP/1.1" 404 - "-" "-"`); p != 4 {
		t.Errorf("404: %d", p)
	}
}

func TestMetaFor(t *testing.T) {
	m := metaFor("/var/log/nginx/fleet-site-shop.access.log")
	if m.ident != "nginx" || !m.access || m.fields["vhost"] != "site-shop" {
		t.Fatalf("%+v", m)
	}
	m = metaFor("/var/www/shop/logs/php-error.log")
	if m.ident != "php" || m.fields["site"] != "shop" || m.access {
		t.Fatalf("%+v", m)
	}
}
