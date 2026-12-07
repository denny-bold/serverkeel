// Package logship tails the server's logs and hands them to the gateway in
// batches: the systemd journal, web server and site log files, and Docker
// container logs (json-file driver).
//
// Readers run only while the agent is connected and the gateway stores logs.
// Their positions (journal cursor, file inode and offset) are saved once a
// batch is handed to the stream, so the next connection carries on where the
// last one stopped. After a long disconnect the agent does not replay
// everything: it resumes the journal only if it was away less than CatchUp,
// and skips a file forward when more than MaxBehind bytes were added. Both
// leave a line saying so, from source "agent".
package logship

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

const (
	maxLine   = 16 << 10 // longer lines are cut
	batchSize = 500
)

// DefaultFiles are the log files tailed on every server (those that exist).
var DefaultFiles = []string{
	"/var/log/nginx/*.log",
	"/var/log/apache2/*.log",
	"/usr/local/lsws/logs/*.log",
	"/var/www/*/logs/*.log",
	"/var/log/php*-fpm.log",
	"/var/log/mysql/error.log",
	"/var/log/caddy/*.log",
}

const dockerGlob = "/var/lib/docker/containers/*/*-json.log"

type Config struct {
	StateFile  string   // where positions are kept
	Journal    bool     // read the systemd journal (when journalctl exists)
	Files      []string // glob patterns
	Docker     bool     // read /var/lib/docker/containers/*/*-json.log
	Rate       int      // lines per second (0 = 2000)
	CatchUp    time.Duration
	MaxBehind  int64
	Poll       time.Duration // file poll interval (0 = 1s)
	Rescan     time.Duration // glob rescan interval (0 = 10s)
	Flush      time.Duration // batch flush interval (0 = 1s)
	Journalctl string        // binary (default "journalctl")
	Log        *slog.Logger
}

type Shipper struct {
	cfg Config
	log *slog.Logger
	mu  sync.Mutex // one Run at a time
}

func New(cfg Config) *Shipper {
	if cfg.Rate <= 0 {
		cfg.Rate = 2000
	}
	if cfg.CatchUp == 0 {
		cfg.CatchUp = 6 * time.Hour
	}
	if cfg.MaxBehind == 0 {
		cfg.MaxBehind = 64 << 20
	}
	if cfg.Poll == 0 {
		cfg.Poll = time.Second
	}
	if cfg.Rescan == 0 {
		cfg.Rescan = 10 * time.Second
	}
	if cfg.Flush == 0 {
		cfg.Flush = time.Second
	}
	if cfg.Journalctl == "" {
		cfg.Journalctl = "journalctl"
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Shipper{cfg: cfg, log: cfg.Log}
}

// ------------------------------------------------------------------ state

type fileState struct {
	Dev uint64 `json:"dev"`
	Ino uint64 `json:"ino"`
	Off int64  `json:"off"`
}

type state struct {
	Cursor  string               `json:"cursor,omitempty"`
	JTime   int64                `json:"journal_ts,omitempty"` // unix ns of the last shipped entry
	Files   map[string]fileState `json:"files"`
	SavedAt int64                `json:"saved_at,omitempty"` // unix s
}

func (s *Shipper) load() *state {
	st := &state{Files: map[string]fileState{}}
	if b, err := os.ReadFile(s.cfg.StateFile); err == nil {
		_ = json.Unmarshal(b, st)
	}
	if st.Files == nil {
		st.Files = map[string]fileState{}
	}
	return st
}

func (s *Shipper) save(st *state) {
	if s.cfg.StateFile == "" {
		return
	}
	for p := range st.Files {
		if _, err := os.Stat(p); err != nil {
			delete(st.Files, p)
		}
	}
	st.SavedAt = time.Now().Unix()
	b, _ := json.Marshal(st)
	tmp := s.cfg.StateFile + ".tmp"
	if err := os.MkdirAll(filepath.Dir(s.cfg.StateFile), 0o700); err == nil {
		if err := os.WriteFile(tmp, b, 0o600); err == nil {
			_ = os.Rename(tmp, s.cfg.StateFile)
		}
	}
}

// pos is where a reader is after a line.
type pos struct {
	file   string // "" = journal
	cursor string
	ts     int64
	fs     fileState
}

type item struct {
	rec *fleetv1.LogRecord
	pos *pos // nil for lines with no position (agent notices)
}

// notice is a line from the agent itself about what it skipped.
func notice(format string, a ...any) item {
	return item{rec: &fleetv1.LogRecord{
		TsUnixNs: time.Now().UnixNano(), Source: "agent", Unit: "fleet-agent", Ident: "fleet-agent",
		Priority: 4, Message: fmt.Sprintf(format, a...),
	}}
}

// ------------------------------------------------------------------ run

// Run reads logs until ctx ends. send hands a batch to the stream and
// reports whether it was accepted; Run stops when it is not.
func (s *Shipper) Run(ctx context.Context, send func(*fleetv1.LogsBatch) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	st := s.load()
	items := make(chan item, 2*batchSize)
	var wg sync.WaitGroup
	if s.cfg.Journal {
		wg.Add(1)
		go func() { defer wg.Done(); s.journal(ctx, st.Cursor, st.JTime, items) }()
	}
	globs := append([]string(nil), s.cfg.Files...)
	if s.cfg.Docker {
		globs = append(globs, dockerGlob)
	}
	if len(globs) > 0 {
		files := make(map[string]fileState, len(st.Files))
		for k, v := range st.Files {
			files[k] = v
		}
		wg.Add(1)
		go func() { defer wg.Done(); s.files(ctx, globs, files, st.SavedAt, items) }()
	}
	defer wg.Wait() // after cancel(): readers stop on ctx

	lim := newLimiter(s.cfg.Rate)
	tick := time.NewTicker(s.cfg.Flush)
	defer tick.Stop()
	var recs []*fleetv1.LogRecord
	pending := map[string]*pos{}
	dirty, lastSave := false, time.Now()

	flush := func() bool {
		if len(recs) == 0 {
			return true
		}
		if !send(&fleetv1.LogsBatch{Records: recs}) {
			return false
		}
		for _, p := range pending {
			if p.file == "" {
				st.Cursor, st.JTime = p.cursor, p.ts
			} else {
				st.Files[p.file] = p.fs
			}
		}
		recs, pending, dirty = nil, map[string]*pos{}, true
		return true
	}
	defer func() {
		if dirty {
			s.save(st)
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case it := <-items:
			if !lim.wait(ctx) {
				return
			}
			recs = append(recs, it.rec)
			if it.pos != nil {
				pending[it.pos.file] = it.pos
			}
			if len(recs) >= batchSize && !flush() {
				return
			}
		case <-tick.C:
			if !flush() {
				return
			}
			if dirty && time.Since(lastSave) > 5*time.Second {
				s.save(st)
				dirty, lastSave = false, time.Now()
			}
		}
	}
}

func emit(ctx context.Context, out chan<- item, it item) bool {
	select {
	case out <- it:
		return true
	case <-ctx.Done():
		return false
	}
}

// ------------------------------------------------------------------ limiter

type limiter struct {
	rate, tokens, burst float64
	last                time.Time
}

func newLimiter(perSec int) *limiter {
	r := float64(perSec)
	return &limiter{rate: r, tokens: r * 5, burst: r * 5, last: time.Now()}
}

// wait takes one token, sleeping when the bucket is empty, so a flood is
// slowed down rather than dropped: the journal and files keep the rest.
func (l *limiter) wait(ctx context.Context) bool {
	now := time.Now()
	l.tokens = min(l.burst, l.tokens+now.Sub(l.last).Seconds()*l.rate)
	l.last = now
	if l.tokens >= 1 {
		l.tokens--
		return true
	}
	d := time.Duration((1 - l.tokens) / l.rate * float64(time.Second))
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
	}
	l.tokens = 0
	l.last = time.Now()
	return true
}
