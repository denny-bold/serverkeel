package logship

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

var journalFields = "MESSAGE,PRIORITY,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,_COMM,_PID,_TRANSPORT,CONTAINER_NAME,IMAGE_NAME"

// journal follows journalctl until ctx ends, restarting it if it exits.
func (s *Shipper) journal(ctx context.Context, cursor string, lastTS int64, out chan<- item) {
	if _, err := exec.LookPath(s.cfg.Journalctl); err != nil {
		return
	}
	if cursor != "" && time.Since(time.Unix(0, lastTS)) > s.cfg.CatchUp {
		if !emit(ctx, out, notice("journal entries from %s until now were not shipped (the agent was away longer than %s)",
			time.Unix(0, lastTS).UTC().Format(time.RFC3339), s.cfg.CatchUp)) {
			return
		}
		cursor = ""
	}
	for ctx.Err() == nil {
		args := []string{"-f", "-o", "json", "--no-pager", "--output-fields=" + journalFields}
		if cursor != "" {
			args = append(args, "--after-cursor="+cursor)
		} else {
			args = append(args, "-n", "0")
		}
		last, err := s.follow(ctx, args, out)
		if last != "" {
			cursor = last
		}
		if ctx.Err() != nil {
			return
		}
		s.log.Warn("journalctl stopped; restarting", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}

func (s *Shipper) follow(ctx context.Context, args []string, out chan<- item) (string, error) {
	cmd := exec.CommandContext(ctx, s.cfg.Journalctl, args...)
	cmd.WaitDelay = 2 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64<<10), 8<<20)
	last := ""
	for sc.Scan() {
		it, ok := journalEntry(sc.Bytes())
		if !ok {
			continue
		}
		last = it.pos.cursor
		if !emit(ctx, out, it) {
			return last, ctx.Err()
		}
	}
	if err := sc.Err(); err != nil {
		return last, err
	}
	return last, cmd.Wait()
}

// journalEntry turns one line of `journalctl -o json` into a record.
func journalEntry(line []byte) (item, bool) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(line, &m); err != nil {
		return item{}, false
	}
	f := func(k string) string { return jstr(m[k]) }
	cur := f("__CURSOR")
	if cur == "" {
		return item{}, false
	}
	us, _ := strconv.ParseInt(f("__REALTIME_TIMESTAMP"), 10, 64)
	ts := us * 1000
	if ts == 0 {
		ts = time.Now().UnixNano()
	}
	msg := clip(strings.TrimRight(f("MESSAGE"), "\r\n"))
	prio := uint32(6)
	if p, err := strconv.Atoi(f("PRIORITY")); err == nil && p >= 0 && p <= 7 {
		prio = uint32(p)
	}
	unit := f("_SYSTEMD_UNIT")
	ident := f("SYSLOG_IDENTIFIER")
	if ident == "" {
		ident = f("_COMM")
	}
	fields := map[string]string{}
	if pid := f("_PID"); pid != "" {
		fields["pid"] = pid
	}
	if c := f("CONTAINER_NAME"); c != "" {
		// Docker's journald driver: the container is what people search by,
		// and its stdout/stderr say nothing about severity.
		fields["container"] = c
		if img := f("IMAGE_NAME"); img != "" {
			fields["image"] = img
		}
		unit = c
		prio = detectLevel(msg, 6)
	}
	if unit == "" && f("_TRANSPORT") == "kernel" {
		unit, ident = "kernel", "kernel"
	}
	rec := &fleetv1.LogRecord{TsUnixNs: ts, Source: "journal", Unit: unit, Ident: ident, Priority: prio, Message: msg, Fields: fields}
	return item{rec: rec, pos: &pos{cursor: cur, ts: ts}}, true
}

// jstr reads a journal JSON value: a string, or an array of bytes when the
// field was not valid UTF-8 (journalctl's encoding for binary data).
func jstr(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] == 'n' {
		return ""
	}
	if raw[0] == '"' {
		var s string
		_ = json.Unmarshal(raw, &s)
		return s
	}
	if raw[0] == '[' {
		var b []int
		if json.Unmarshal(raw, &b) == nil {
			buf := make([]byte, len(b))
			for i, v := range b {
				buf[i] = byte(v)
			}
			return strings.ToValidUTF8(string(buf), "�")
		}
		// a field repeated in one entry: ["a","b"] — take the first
		var ss []json.RawMessage
		if json.Unmarshal(raw, &ss) == nil && len(ss) > 0 {
			return jstr(ss[0])
		}
	}
	return ""
}

// clip cuts a message at maxLine bytes on a rune boundary.
func clip(s string) string {
	if len(s) <= maxLine {
		return s
	}
	cut := maxLine
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + " …[cut]"
}
