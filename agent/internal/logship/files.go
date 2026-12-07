package logship

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

const (
	maxFiles    = 500       // tailed at once
	readPerPoll = 256 << 10 // per file per poll, so one busy file can't starve the rest
)

type lineMeta struct {
	source, unit, ident string
	fields              map[string]string
	access              bool // combined-format access log: level from the status code
	docker              bool // json-file container log
}

type tail struct {
	path     string
	f        *os.File
	fs       fileState // Off = just after the last complete line
	rd       int64     // read offset (includes buf)
	buf      []byte    // incomplete last line
	skipping bool      // discarding the rest of a line that was too long
	meta     lineMeta
	dpart    []byte // docker: a line split into 16 KiB parts
	dts      int64
}

// files tails every regular file matching globs until ctx ends.
func (s *Shipper) files(ctx context.Context, globs []string, saved map[string]fileState, savedAt int64, out chan<- item) {
	tails := map[string]*tail{}
	defer func() {
		for _, t := range tails {
			t.f.Close()
		}
	}()
	warned := false
	first := true
	scan := func() bool {
		for _, g := range globs {
			paths, _ := filepath.Glob(g)
			for _, p := range paths {
				if _, ok := tails[p]; ok {
					continue
				}
				if len(tails) >= maxFiles {
					if !warned {
						warned = true
						s.log.Warn("log files: tailing the first files only", "limit", maxFiles)
					}
					continue
				}
				fi, err := os.Stat(p)
				if err != nil || !fi.Mode().IsRegular() {
					continue
				}
				t, ok := s.open(ctx, p, fi, saved, savedAt, first, out)
				if !ok {
					return false
				}
				if t != nil {
					tails[p] = t
				}
			}
		}
		first = false
		return true
	}
	if !scan() {
		return
	}
	poll := time.NewTicker(s.cfg.Poll)
	defer poll.Stop()
	rescan := time.NewTicker(s.cfg.Rescan)
	defer rescan.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-rescan.C:
			if !scan() {
				return
			}
		case <-poll.C:
			for p, t := range tails {
				fi, err := os.Stat(p)
				if err == nil {
					dev, ino := ids(fi)
					if dev == t.fs.Dev && ino == t.fs.Ino {
						if !s.read(ctx, t, readPerPoll, out) {
							return
						}
						continue
					}
				}
				// Rotated or removed: finish the old file, then start the new one
				// (if any) from the beginning.
				if !s.read(ctx, t, -1, out) {
					return
				}
				t.f.Close()
				delete(tails, p)
				if err == nil && fi.Mode().IsRegular() {
					if nt := s.tailFrom(p, fi, 0); nt != nil {
						tails[p] = nt
					}
				}
			}
		}
	}
}

// open decides where to start reading a file found by a scan.
func (s *Shipper) open(ctx context.Context, p string, fi os.FileInfo, saved map[string]fileState, savedAt int64, first bool, out chan<- item) (*tail, bool) {
	dev, ino := ids(fi)
	sv, had := saved[p]
	delete(saved, p)
	var start int64
	switch {
	case had && sv.Dev == dev && sv.Ino == ino:
		start = sv.Off
		if fi.Size() < start { // truncated while we were away
			start = 0
		}
	case had:
		// Rotated while we were away: the rest of the old file is usually at
		// <path>.1.
		if ofi, err := os.Stat(p + ".1"); err == nil {
			if od, oi := ids(ofi); od == sv.Dev && oi == sv.Ino && ofi.Size() > sv.Off {
				if ot := s.tailFrom(p+".1", ofi, sv.Off); ot != nil {
					ot.meta = metaFor(p)
					ok := s.read(ctx, ot, -1, out)
					ot.f.Close()
					if !ok {
						return nil, false
					}
				}
			}
		}
	case first && (savedAt == 0 || fi.ModTime().Unix() <= savedAt):
		start = fi.Size() // existed before we started: don't replay its history
	}
	if behind := fi.Size() - start; behind > s.cfg.MaxBehind {
		if !emit(ctx, out, notice("skipped %d MiB of %s that was written while the agent was away", behind>>20, p)) {
			return nil, false
		}
		start = fi.Size()
	}
	return s.tailFrom(p, fi, start), true
}

func (s *Shipper) tailFrom(p string, fi os.FileInfo, off int64) *tail {
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	dev, ino := ids(fi)
	return &tail{path: p, f: f, fs: fileState{Dev: dev, Ino: ino, Off: off}, rd: off, meta: metaFor(p)}
}

// read hands over complete lines added to t since the last read, up to limit
// bytes (-1: to the end of the file).
func (s *Shipper) read(ctx context.Context, t *tail, limit int, out chan<- item) bool {
	if fi, err := t.f.Stat(); err == nil && fi.Size() < t.rd {
		// truncated in place (copytruncate)
		t.rd, t.fs.Off, t.buf, t.skipping, t.dpart = 0, 0, nil, false, nil
	}
	chunk := make([]byte, 32<<10)
	total := 0
	for limit < 0 || total < limit {
		n, err := t.f.ReadAt(chunk, t.rd)
		if n > 0 {
			total += n
			if !s.consume(ctx, t, chunk[:n], out) {
				return false
			}
		}
		if err != nil || n == 0 {
			if err != nil && !errors.Is(err, io.EOF) {
				s.log.Debug("read log file", "path", t.path, "err", err)
			}
			break
		}
	}
	return true
}

func (s *Shipper) consume(ctx context.Context, t *tail, data []byte, out chan<- item) bool {
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			t.rd += int64(len(data))
			if !t.skipping {
				t.buf = append(t.buf, data...)
				if len(t.buf) > maxLine {
					line := string(t.buf)
					t.buf, t.skipping = nil, true
					if !s.line(ctx, t, line, t.rd, out) {
						return false
					}
				}
			}
			return true
		}
		seg := data[:i]
		data = data[i+1:]
		t.rd += int64(i + 1)
		if t.skipping {
			t.skipping = false
			t.fs.Off = t.rd
			continue
		}
		line := string(append(t.buf, seg...))
		t.buf = t.buf[:0]
		if !s.line(ctx, t, line, t.rd, out) {
			return false
		}
	}
	return true
}

// line hands over one complete line that ends at offset end.
func (s *Shipper) line(ctx context.Context, t *tail, line string, end int64, out chan<- item) bool {
	t.fs.Off = end
	line = strings.TrimRight(line, "\r")
	ts := time.Now().UnixNano()
	m := t.meta
	fields := m.fields
	if m.docker {
		var d struct {
			Log    string `json:"log"`
			Stream string `json:"stream"`
			Time   string `json:"time"`
		}
		if json.Unmarshal([]byte(line), &d) != nil {
			return true
		}
		if len(t.dpart) == 0 {
			if tt, err := time.Parse(time.RFC3339Nano, d.Time); err == nil {
				t.dts = tt.UnixNano()
			}
		}
		t.dpart = append(t.dpart, d.Log...)
		if !strings.HasSuffix(d.Log, "\n") && len(t.dpart) <= maxLine {
			return true // a part; the rest follows
		}
		line = strings.TrimRight(string(t.dpart), "\r\n")
		t.dpart = t.dpart[:0]
		if t.dts != 0 {
			ts = t.dts
		}
		fields = with(fields, "stream", d.Stream)
	}
	if line == "" {
		return true
	}
	var prio uint32
	if m.access {
		var code string
		prio, code = accessLevel(line)
		if code != "" {
			fields = with(fields, "status", code)
		}
	} else {
		prio = detectLevel(line, 6)
	}
	p := &pos{file: t.path, fs: t.fs}
	return emit(ctx, out, item{
		rec: &fleetv1.LogRecord{TsUnixNs: ts, Source: m.source, Unit: m.unit, Ident: m.ident, Priority: prio, Message: clip(line), Fields: fields},
		pos: p,
	})
}

func with(f map[string]string, k, v string) map[string]string {
	if v == "" {
		return f
	}
	n := make(map[string]string, len(f)+1)
	for a, b := range f {
		n[a] = b
	}
	n[k] = v
	return n
}

// metaFor names a log file's source: which server or site it belongs to.
func metaFor(p string) lineMeta {
	base := filepath.Base(p)
	m := lineMeta{source: "file", unit: p, ident: strings.TrimSuffix(base, ".log"), fields: map[string]string{}}
	m.access = strings.Contains(base, "access")
	vhost := func() {
		if strings.HasPrefix(base, "fleet-") {
			v := strings.TrimPrefix(base, "fleet-")
			v = strings.TrimSuffix(strings.TrimSuffix(v, ".access.log"), ".error.log")
			m.fields["vhost"] = v
		}
	}
	switch {
	case strings.HasPrefix(p, "/var/lib/docker/containers/"):
		m.source, m.docker, m.access = "docker", true, false
		dockerMeta(&m, filepath.Dir(p))
	case strings.HasPrefix(p, "/var/www/"):
		parts := strings.Split(strings.TrimPrefix(p, "/var/www/"), "/")
		m.fields["site"] = parts[0]
		m.ident = "site"
		if base == "node.log" {
			m.ident = "node"
		} else if strings.HasPrefix(base, "php") {
			m.ident = "php"
		}
	case strings.HasPrefix(p, "/var/log/nginx/"):
		m.ident = "nginx"
		vhost()
	case strings.HasPrefix(p, "/var/log/apache2/"):
		m.ident = "apache2"
		vhost()
	case strings.HasPrefix(p, "/usr/local/lsws/"):
		m.ident = "openlitespeed"
		vhost()
	case strings.Contains(base, "fpm"):
		m.ident = "php-fpm"
	case strings.HasPrefix(p, "/var/log/mysql/"):
		m.ident = "mysql"
	case strings.HasPrefix(p, "/var/log/caddy/"):
		m.ident = "caddy"
	}
	return m
}

// dockerMeta names a container from its config.v2.json.
func dockerMeta(m *lineMeta, dir string) {
	id := filepath.Base(dir)
	m.unit = id[:min(12, len(id))]
	b, err := os.ReadFile(filepath.Join(dir, "config.v2.json"))
	if err != nil {
		return
	}
	var c struct {
		Name   string
		Config struct {
			Image  string
			Labels map[string]string
		}
	}
	if json.Unmarshal(b, &c) != nil {
		return
	}
	if n := strings.TrimPrefix(c.Name, "/"); n != "" {
		m.unit = n
	}
	m.ident = m.unit
	m.fields["container"] = m.unit
	if c.Config.Image != "" {
		m.fields["image"] = c.Config.Image
	}
	if v := c.Config.Labels["com.docker.compose.project"]; v != "" {
		m.fields["compose_project"] = v
	}
	if v := c.Config.Labels["com.docker.compose.service"]; v != "" {
		m.fields["compose_service"] = v
	}
}
