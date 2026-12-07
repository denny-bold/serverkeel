package watch

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

type env struct {
	dir   string
	w     *Watcher
	now   time.Time
	units []string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{dir: t.TempDir(), now: time.Unix(1795700000, 0)}
	e.w = e.reload()
	write(t, e.w.P.BootID, "boot-a\n")
	write(t, e.w.P.Stat, "cpu 1 2 3\nbtime 1795690000\n")
	return e
}

// reload simulates an agent restart: a fresh Watcher over the same state dir.
func (e *env) reload() *Watcher {
	w := New(e.dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	w.P = Paths{
		BootID: filepath.Join(e.dir, "boot_id"), Stat: filepath.Join(e.dir, "stat"),
		Wtmp: filepath.Join(e.dir, "wtmp"), Btmp: filepath.Join(e.dir, "btmp"),
		PkgLogs: []string{filepath.Join(e.dir, "dpkg.log"), filepath.Join(e.dir, "dnf.rpm.log")},
	}
	w.Now = func() time.Time { return e.now }
	w.ListFailedUnits = func(context.Context) ([]string, bool) { return e.units, true }
	return w
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func appendFile(t *testing.T, p string, b []byte) {
	t.Helper()
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(b); err != nil {
		t.Fatal(err)
	}
}

func utmp(typ int16, user, host, line string, ts int64) []byte {
	b := make([]byte, utmpSize)
	binary.LittleEndian.PutUint16(b[0:], uint16(typ))
	copy(b[8:40], line)
	copy(b[44:76], user)
	copy(b[76:332], host)
	binary.LittleEndian.PutUint32(b[340:], uint32(ts))
	return b
}

func (e *env) tick(t *testing.T) []*fleetv1.AgentEvent {
	t.Helper()
	e.w.Tick(context.Background())
	ev := e.w.Pending(1000)
	var uids []string
	for _, x := range ev {
		uids = append(uids, x.Uid)
	}
	e.w.Ack(uids)
	return ev
}

func types(ev []*fleetv1.AgentEvent) string {
	var s []string
	for _, e := range ev {
		s = append(s, e.Type)
	}
	return strings.Join(s, ",")
}

func TestFirstRunBaselinesThenDetectsChanges(t *testing.T) {
	e := newEnv(t)
	// History that existed before the agent: must NOT be replayed.
	appendFile(t, e.w.P.Wtmp, utmp(utUserProcess, "olduser", "1.1.1.1", "pts/0", 1795600000))
	write(t, e.w.P.PkgLogs[0], "2026-11-01 10:00:00 upgrade old:amd64 1 2\n")
	e.units = []string{"already-broken.service"}

	if got := types(e.tick(t)); got != "unit_failed" {
		t.Fatalf("first tick: %q (only currently failed units should show)", got)
	}

	// New activity.
	appendFile(t, e.w.P.Wtmp, utmp(utUserProcess, "denny", "10.0.0.5", "pts/1", 1795700100))
	appendFile(t, e.w.P.Wtmp, utmp(utUserProcess, "root", "203.0.113.9", "pts/2", 1795700200))
	appendFile(t, e.w.P.Wtmp, utmp(8, "", "", "pts/1", 1795700300)) // DEAD_PROCESS: ignored
	appendFile(t, e.w.P.PkgLogs[0], []byte(
		"2026-11-26 10:15:01 upgrade openssl:amd64 3.0.2-15 3.0.2-18\n"+
			"2026-11-26 10:15:02 upgrade libssl3:amd64 3.0.2-15 3.0.2-18\n"+
			"2026-11-26 10:15:03 install htop:amd64 <none> 3.3\n"+
			"2026-11-26 10:15:04 status installed htop:amd64 3.3\n"))
	write(t, e.w.P.PkgLogs[1], "")      // dnf log appears later: baseline
	e.units = []string{"nginx.service"} // already-broken recovered, nginx failed

	ev := e.tick(t)
	if got := types(ev); got != "login,login,package,unit_failed,unit_recovered" {
		t.Fatalf("second tick: %q", got)
	}
	if ev[0].Summary != "denny logged in from 10.0.0.5" || ev[0].Severity != "info" {
		t.Fatalf("login: %+v", ev[0])
	}
	if ev[1].Severity != "warning" {
		t.Fatalf("remote root login should be a warning: %+v", ev[1])
	}
	if ev[2].Summary != "Packages upgraded 2, installed 1: htop, libssl3, openssl" || ev[2].Data["upgraded"] != "libssl3 openssl" {
		t.Fatalf("package summary: %q %v", ev[2].Summary, ev[2].Data)
	}

	// dnf lines after baseline.
	appendFile(t, e.w.P.PkgLogs[1], []byte("2026-11-26T10:20:00-0500 SUBDEBUG Upgrade: kernel-core-5.14.0-503.el9.x86_64\n"+
		"2026-11-26T10:20:00-0500 SUBDEBUG Upgraded: kernel-core-5.14.0-427.el9.x86_64\n"))
	ev = e.tick(t)
	if len(ev) != 1 || ev[0].Data["upgraded"] != "kernel-core" {
		t.Fatalf("dnf: %+v", ev)
	}
}

func TestRebootDetectedAcrossRestart(t *testing.T) {
	e := newEnv(t)
	e.tick(t)
	write(t, e.w.P.BootID, "boot-b\n")
	e.w = e.reload() // agent restarted after the reboot
	ev := e.tick(t)
	if types(ev) != "boot" || ev[0].TsUnix != 1795690000 {
		t.Fatalf("boot: %+v", ev)
	}
	if ev := e.tick(t); len(ev) != 0 {
		t.Fatalf("boot reported twice: %+v", ev)
	}
}

func TestUndeliveredEventsSurviveRestart(t *testing.T) {
	e := newEnv(t)
	e.tick(t)
	appendFile(t, e.w.P.Wtmp, utmp(utUserProcess, "denny", "10.0.0.5", "pts/1", 1795700100))
	e.w.Tick(context.Background()) // detected but never acked (gateway down)
	e.w = e.reload()
	ev := e.w.Pending(10)
	if len(ev) != 1 || ev[0].Type != "login" {
		t.Fatalf("pending after restart: %+v", ev)
	}
	e.w.Tick(context.Background())
	if n := len(e.w.Pending(10)); n != 1 {
		t.Fatalf("login replayed after restart: %d pending", n)
	}
}

func TestFailedLoginsBatched(t *testing.T) {
	e := newEnv(t)
	e.tick(t)
	for i := 0; i < 120; i++ {
		host := "198.51.100.7"
		if i%4 == 0 {
			host = "192.0.2.1"
		}
		appendFile(t, e.w.P.Btmp, utmp(6, "admin", host, "ssh:notty", e.now.Unix()))
	}
	if ev := e.tick(t); len(ev) != 0 {
		t.Fatalf("emitted before window closed: %+v", ev)
	}
	e.now = e.now.Add(16 * time.Minute)
	ev := e.tick(t)
	if len(ev) != 1 || ev[0].Type != "failed_logins" || ev[0].Severity != "warning" {
		t.Fatalf("failed logins: %+v", ev)
	}
	if ev[0].Data["count"] != "120" || ev[0].Data["top"] != "198.51.100.7 (90), 192.0.2.1 (30)" {
		t.Fatalf("data: %v", ev[0].Data)
	}
}

func TestDiskThresholdsWithHysteresis(t *testing.T) {
	e := newEnv(t)
	pt := func(used uint64) *fleetv1.MetricPoint {
		return &fleetv1.MetricPoint{TsUnix: 1795700000, Disks: []*fleetv1.DiskUsage{{Mount: "/", TotalBytes: 100, UsedBytes: used}}}
	}
	seq := []struct {
		used uint64
		want string
	}{{80, ""}, {91, "disk_high/warning"}, {92, ""}, {96, "disk_high/critical"}, {93, ""}, {87, ""}, {84, "disk_ok/info"}, {91, "disk_high/warning"}}
	for i, s := range seq {
		e.w.CheckDisks(pt(s.used))
		ev := e.w.Pending(10)
		got := ""
		if len(ev) == 1 {
			got = ev[0].Type + "/" + ev[0].Severity
			e.w.Ack([]string{ev[0].Uid})
		} else if len(ev) > 1 {
			t.Fatalf("step %d: %d events", i, len(ev))
		}
		if got != s.want {
			t.Fatalf("step %d (%d%%): got %q want %q", i, s.used, got, s.want)
		}
	}
}

func TestLogRotation(t *testing.T) {
	e := newEnv(t)
	write(t, e.w.P.PkgLogs[0], "2026-11-26 09:00:00 upgrade a:amd64 1 2\n")
	e.tick(t)
	// logrotate: replaced by a new, shorter file
	_ = os.Remove(e.w.P.PkgLogs[0])
	write(t, e.w.P.PkgLogs[0], "2026-11-26 11:00:00 remove b:amd64 1 <none>\n")
	ev := e.tick(t)
	if len(ev) != 1 || ev[0].Data["removed"] != "b" {
		t.Fatalf("after rotation: %+v", ev)
	}
}
