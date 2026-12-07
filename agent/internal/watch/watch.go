// Package watch turns host changes into timeline events: boots, SSH logins,
// failed-login bursts, failed systemd units, package changes and disk
// thresholds. Progress (log offsets, boot id, known failures) and events not
// yet delivered are persisted in state_dir/watch.json, so an agent restart
// neither replays old events nor loses undelivered ones.
package watch

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

const maxPending = 2000

// Paths are injectable for tests.
type Paths struct {
	BootID  string   // /proc/sys/kernel/random/boot_id
	Stat    string   // /proc/stat (btime)
	Wtmp    string   // /var/log/wtmp
	Btmp    string   // /var/log/btmp
	PkgLogs []string // dpkg / dnf / yum logs
}

func DefaultPaths() Paths {
	return Paths{
		BootID:  "/proc/sys/kernel/random/boot_id",
		Stat:    "/proc/stat",
		Wtmp:    "/var/log/wtmp",
		Btmp:    "/var/log/btmp",
		PkgLogs: []string{"/var/log/dpkg.log", "/var/log/dnf.rpm.log", "/var/log/yum.log"},
	}
}

// fileCursor remembers how far a log was read. Head (hex of the first bytes)
// detects rotation even when the filesystem reuses the inode number.
type fileCursor struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
	Head   string `json:"head,omitempty"`
}

type failedLogins struct {
	Count   int            `json:"count"`
	Sources map[string]int `json:"sources"`
	Since   int64          `json:"since"`
}

type state struct {
	BootID       string                `json:"boot_id"`
	Wtmp         *fileCursor           `json:"wtmp,omitempty"`
	Btmp         *fileCursor           `json:"btmp,omitempty"`
	PkgLogs      map[string]fileCursor `json:"pkg_logs"`
	FailedUnits  []string              `json:"failed_units"`
	UnitsKnown   bool                  `json:"units_known"`
	DisksFlagged map[string]string     `json:"disks_flagged"` // mount -> "warning"|"critical"
	FailedLogins failedLogins          `json:"failed_logins"`
	Pending      []*event              `json:"pending"`
}

type event struct {
	UID      string            `json:"uid"`
	Ts       int64             `json:"ts"`
	Type     string            `json:"type"`
	Severity string            `json:"severity"`
	Summary  string            `json:"summary"`
	Data     map[string]string `json:"data,omitempty"`
}

type Watcher struct {
	P   Paths
	Log *slog.Logger
	// ListFailedUnits returns failed systemd unit names (nil, false if systemd
	// isn't available). Injectable for tests.
	ListFailedUnits func(ctx context.Context) ([]string, bool)
	// Now is injectable for tests.
	Now func() time.Time
	// FailedLoginWindow batches btmp failures into one summary event.
	FailedLoginWindow time.Duration

	path   string
	mu     sync.Mutex
	st     state
	notify chan struct{}
}

func New(stateDir string, log *slog.Logger) *Watcher {
	w := &Watcher{
		P: DefaultPaths(), Log: log, ListFailedUnits: systemdFailed, Now: time.Now,
		FailedLoginWindow: 15 * time.Minute,
		path:              filepath.Join(stateDir, "watch.json"),
		notify:            make(chan struct{}, 1),
	}
	w.load()
	return w
}

func (w *Watcher) load() {
	b, err := os.ReadFile(w.path)
	if err == nil {
		_ = json.Unmarshal(b, &w.st)
	}
	if w.st.PkgLogs == nil {
		w.st.PkgLogs = map[string]fileCursor{}
	}
	if w.st.DisksFlagged == nil {
		w.st.DisksFlagged = map[string]string{}
	}
}

func (w *Watcher) save() {
	b, err := json.Marshal(w.st)
	if err != nil {
		return
	}
	tmp := w.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, w.path)
	}
}

func (w *Watcher) emit(ts time.Time, typ, sev, summary string, data map[string]string) {
	uid := make([]byte, 8)
	_, _ = rand.Read(uid)
	w.st.Pending = append(w.st.Pending, &event{UID: hex.EncodeToString(uid), Ts: ts.Unix(), Type: typ,
		Severity: sev, Summary: summary, Data: data})
	if over := len(w.st.Pending) - maxPending; over > 0 {
		w.st.Pending = w.st.Pending[over:]
	}
}

// Notify fires when new events are pending.
func (w *Watcher) Notify() <-chan struct{} { return w.notify }

// Pending returns undelivered events (oldest first, up to max) as protocol messages.
func (w *Watcher) Pending(max int) []*fleetv1.AgentEvent {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := min(max, len(w.st.Pending))
	out := make([]*fleetv1.AgentEvent, 0, n)
	for _, e := range w.st.Pending[:n] {
		out = append(out, &fleetv1.AgentEvent{Uid: e.UID, TsUnix: e.Ts, Type: e.Type,
			Severity: e.Severity, Summary: e.Summary, Data: e.Data})
	}
	return out
}

// Ack drops delivered events and persists.
func (w *Watcher) Ack(uids []string) {
	if len(uids) == 0 {
		return
	}
	done := make(map[string]bool, len(uids))
	for _, u := range uids {
		done[u] = true
	}
	w.mu.Lock()
	keep := w.st.Pending[:0]
	for _, e := range w.st.Pending {
		if !done[e.UID] {
			keep = append(keep, e)
		}
	}
	w.st.Pending = keep
	w.save()
	w.mu.Unlock()
}

// Run checks every interval until ctx ends.
func (w *Watcher) Run(ctx context.Context, every time.Duration) {
	w.Tick(ctx)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.Tick(ctx)
		}
	}
}

// Tick runs every check once (exported for tests).
func (w *Watcher) Tick(ctx context.Context) {
	w.mu.Lock()
	before := len(w.st.Pending)
	w.checkBoot()
	w.checkLogins()
	w.checkFailedLogins()
	w.checkPackages()
	w.mu.Unlock()

	// systemctl runs outside the lock (it can take a moment).
	units, ok := w.ListFailedUnits(ctx)

	w.mu.Lock()
	if ok {
		w.checkUnits(units)
	}
	added := len(w.st.Pending) > before
	w.save()
	w.mu.Unlock()
	if added {
		select {
		case w.notify <- struct{}{}:
		default:
		}
	}
}

// ---------------------------------------------------------------- checks

func (w *Watcher) checkBoot() {
	b, err := os.ReadFile(w.P.BootID)
	if err != nil {
		return
	}
	id := strings.TrimSpace(string(b))
	if w.st.BootID != "" && w.st.BootID != id {
		at := w.bootTime()
		w.emit(at, "boot", "warning", "Server rebooted", map[string]string{"boot_id": id})
	}
	w.st.BootID = id
}

func (w *Watcher) bootTime() time.Time {
	b, _ := os.ReadFile(w.P.Stat)
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			var sec int64
			for _, ch := range strings.TrimSpace(v) {
				if ch < '0' || ch > '9' {
					break
				}
				sec = sec*10 + int64(ch-'0')
			}
			if sec > 0 {
				return time.Unix(sec, 0)
			}
		}
	}
	return w.Now()
}

func (w *Watcher) checkLogins() {
	recs, cur := readUtmpSince(w.P.Wtmp, w.st.Wtmp)
	w.st.Wtmp = cur
	for _, r := range recs {
		if r.Type != utUserProcess || r.User == "" {
			continue
		}
		sev, from := "info", r.Host
		if from == "" {
			from = "local console"
		}
		if r.User == "root" && r.Host != "" {
			sev = "warning"
		}
		w.emit(r.Time, "login", sev, r.User+" logged in from "+from,
			map[string]string{"user": r.User, "host": r.Host, "tty": r.Line})
	}
}

func (w *Watcher) checkFailedLogins() {
	recs, cur := readUtmpSince(w.P.Btmp, w.st.Btmp)
	w.st.Btmp = cur
	fl := &w.st.FailedLogins
	for _, r := range recs {
		if fl.Count == 0 {
			fl.Since = r.Time.Unix()
			fl.Sources = map[string]int{}
		}
		fl.Count++
		src := r.Host
		if src == "" {
			src = "local"
		}
		if len(fl.Sources) < 500 || fl.Sources[src] > 0 {
			fl.Sources[src]++
		}
	}
	if fl.Count == 0 || w.Now().Sub(time.Unix(fl.Since, 0)) < w.FailedLoginWindow {
		return
	}
	type kv struct {
		k string
		v int
	}
	var top []kv
	for k, v := range fl.Sources {
		top = append(top, kv{k, v})
	}
	sort.Slice(top, func(i, j int) bool { return top[i].v > top[j].v || (top[i].v == top[j].v && top[i].k < top[j].k) })
	data := map[string]string{"count": itoa(fl.Count), "sources": itoa(len(fl.Sources))}
	var names []string
	for i := 0; i < len(top) && i < 3; i++ {
		names = append(names, top[i].k+" ("+itoa(top[i].v)+")")
	}
	data["top"] = strings.Join(names, ", ")
	sev := "info"
	if fl.Count >= 100 {
		sev = "warning"
	}
	w.emit(w.Now(), "failed_logins", sev, itoa(fl.Count)+" failed login attempts from "+itoa(len(fl.Sources))+" sources", data)
	*fl = failedLogins{}
}

func (w *Watcher) checkUnits(now []string) {
	sort.Strings(now)
	prev := map[string]bool{}
	for _, u := range w.st.FailedUnits {
		prev[u] = true
	}
	cur := map[string]bool{}
	for _, u := range now {
		cur[u] = true
		if !prev[u] {
			w.emit(w.Now(), "unit_failed", "critical", u+" failed", map[string]string{"unit": u})
		}
	}
	if w.st.UnitsKnown {
		for u := range prev {
			if !cur[u] {
				w.emit(w.Now(), "unit_recovered", "info", u+" recovered", map[string]string{"unit": u})
			}
		}
	}
	w.st.FailedUnits, w.st.UnitsKnown = now, true
}

// CheckDisks is fed every metric point. >= 90% used: warning, >= 95%: critical,
// back under 85%: ok (hysteresis avoids flapping).
func (w *Watcher) CheckDisks(p *fleetv1.MetricPoint) {
	w.mu.Lock()
	before := len(w.st.Pending)
	seen := map[string]bool{}
	for _, d := range p.GetDisks() {
		if d.GetTotalBytes() == 0 {
			continue
		}
		seen[d.GetMount()] = true
		pct := 100 * float64(d.GetUsedBytes()) / float64(d.GetTotalBytes())
		level := ""
		switch {
		case pct >= 95:
			level = "critical"
		case pct >= 90:
			level = "warning"
		}
		was := w.st.DisksFlagged[d.GetMount()]
		data := map[string]string{"mount": d.GetMount(), "used_pct": ftoa(pct)}
		switch {
		case level != "" && level != was && !(was == "critical" && level == "warning"):
			w.emit(time.Unix(p.GetTsUnix(), 0), "disk_high", level, d.GetMount()+" is "+ftoa(pct)+"% full", data)
			w.st.DisksFlagged[d.GetMount()] = level
		case was != "" && pct < 85:
			w.emit(time.Unix(p.GetTsUnix(), 0), "disk_ok", "info", d.GetMount()+" back to "+ftoa(pct)+"%", data)
			delete(w.st.DisksFlagged, d.GetMount())
		}
	}
	if len(w.st.Pending) > before {
		w.save()
		select {
		case w.notify <- struct{}{}:
		default:
		}
	}
	w.mu.Unlock()
}

func systemdFailed(ctx context.Context) ([]string, bool) {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return nil, false
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "systemctl", "list-units", "--state=failed", "--plain", "--no-legend", "--no-pager").Output()
	if err != nil {
		return nil, false
	}
	var units []string
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			units = append(units, f[0])
		}
	}
	return units, true
}

func itoa(n int) string { return strconv.Itoa(n) }

// ftoa formats a percentage with at most one decimal.
func ftoa(f float64) string { return strconv.FormatFloat(math.Round(f*10)/10, 'f', -1, 64) }
