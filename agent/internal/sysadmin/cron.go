package sysadmin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Crontab is one user's crontab as text; the panel edits it line by line.
type Crontab struct {
	User    string `json:"user"`
	Content string `json:"content"`
	SHA256  string `json:"sha256"`
}

// CronFile is a system cron file (/etc/crontab, /etc/cron.d/*), shown read-only.
type CronFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// Timer is a systemd timer.
type Timer struct {
	Unit        string `json:"unit"`
	Activates   string `json:"activates"`
	Description string `json:"description,omitempty"`
	Next        int64  `json:"next,omitempty"` // unix seconds
	Last        int64  `json:"last,omitempty"`
	Active      bool   `json:"active"`
}

// Cron is everything scheduled on the machine.
type Cron struct {
	Crontabs []Crontab  `json:"crontabs"`
	Files    []CronFile `json:"files"`
	Timers   []Timer    `json:"timers"`
	Users    []string   `json:"users"` // users who may have a crontab (login users)
}

var userRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}\$?$`)

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// ListCron reads crontabs, system cron files and timers.
func (s *System) ListCron(ctx context.Context) (*Cron, error) {
	c := &Cron{Crontabs: []Crontab{}, Files: []CronFile{}, Timers: []Timer{}}
	if !s.look("crontab") && !s.look("systemctl") {
		return nil, fmt.Errorf("%w: neither cron nor systemd here", ErrUnsupported)
	}
	users := map[string]bool{"root": true}
	for _, dir := range []string{"/var/spool/cron/crontabs", "/var/spool/cron"} {
		if ents, err := s.readDir(dir); err == nil {
			for _, e := range ents {
				if !e.IsDir() && userRe.MatchString(e.Name()) {
					users[e.Name()] = true
				}
			}
		}
	}
	if pw, err := s.passwd(); err == nil {
		for _, u := range pw {
			if u.human() {
				c.Users = append(c.Users, u.Name)
			}
		}
	}
	if s.look("crontab") {
		var names []string
		for u := range users {
			names = append(names, u)
		}
		sort.Strings(names)
		for _, u := range names {
			out, code, err := s.code(ctx, "crontab", "-l", "-u", u)
			if err != nil || (code != 0 && out != "") {
				continue
			}
			if code != 0 { // "no crontab for x"
				out = ""
			}
			if out == "" && u != "root" {
				continue
			}
			c.Crontabs = append(c.Crontabs, Crontab{User: u, Content: out, SHA256: sum(out)})
		}
	}
	paths := []string{"/etc/crontab"}
	if ents, err := s.readDir("/etc/cron.d"); err == nil {
		for _, e := range ents {
			if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				paths = append(paths, "/etc/cron.d/"+e.Name())
			}
		}
	}
	for _, p := range paths {
		if b, err := s.read(p); err == nil && len(b) < 256<<10 {
			c.Files = append(c.Files, CronFile{Path: p, Content: string(b)})
		}
	}
	if s.look("systemctl") {
		c.Timers = s.timers(ctx)
	}
	return c, nil
}

func (s *System) timers(ctx context.Context) []Timer {
	out, err := s.out(ctx, "systemctl", "list-units", "--type=timer", "--all", "--no-legend", "--no-pager", "--plain")
	if err != nil {
		return []Timer{}
	}
	var units []string
	for _, l := range lines(out) {
		if f := strings.Fields(l); len(f) > 0 && strings.HasSuffix(f[0], ".timer") {
			units = append(units, f[0])
		}
	}
	if len(units) == 0 {
		return []Timer{}
	}
	args := append([]string{"show"}, units...)
	args = append(args, "-p", "Id", "-p", "Unit", "-p", "Description", "-p", "ActiveState", "-p", "NextElapseUSecRealtime", "-p", "LastTriggerUSec")
	out, err = s.out(ctx, "systemctl", args...)
	if err != nil {
		return []Timer{}
	}
	var list []Timer
	for _, block := range strings.Split(out, "\n\n") {
		t := Timer{}
		for _, l := range lines(block) {
			k, v, _ := strings.Cut(l, "=")
			switch k {
			case "Id":
				t.Unit = v
			case "Unit":
				t.Activates = v
			case "Description":
				t.Description = v
			case "ActiveState":
				t.Active = v == "active"
			case "NextElapseUSecRealtime":
				t.Next = systemdTime(v)
			case "LastTriggerUSec":
				t.Last = systemdTime(v)
			}
		}
		if t.Unit != "" {
			list = append(list, t)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Unit < list[j].Unit })
	return list
}

// systemdTime reads "Sat 2026-11-28 10:00:00 EST" (or "n/a", or plain microseconds).
func systemdTime(v string) int64 {
	v = strings.TrimSpace(v)
	if v == "" || v == "n/a" || v == "0" {
		return 0
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		return n / 1e6
	}
	f := strings.Fields(v)
	if len(f) >= 3 {
		if t, err := time.Parse("2006-01-02 15:04:05 MST", strings.Join(f[1:4], " ")); err == nil {
			return t.Unix()
		}
		if t, err := time.Parse("2006-01-02 15:04:05", f[1]+" "+f[2]); err == nil {
			return t.Unix()
		}
	}
	return 0
}

// SaveCrontab installs a user's crontab, only over the version that was
// read. crontab itself checks the syntax and refuses a broken one.
func (s *System) SaveCrontab(ctx context.Context, user, content, expect string) error {
	if !userRe.MatchString(user) {
		return fmt.Errorf("%w: bad user name", ErrInvalid)
	}
	if _, ok := s.lookupUser(user); !ok {
		return fmt.Errorf("%w: no user %s", ErrNotFound, user)
	}
	if len(content) > 256<<10 || strings.ContainsRune(content, 0) {
		return fmt.Errorf("%w: crontab too big", ErrInvalid)
	}
	cur, code, err := s.code(ctx, "crontab", "-l", "-u", user)
	if err != nil {
		return err
	}
	if code != 0 {
		cur = ""
	}
	if expect != "" && sum(cur) != expect {
		return fmt.Errorf("%w: %s's crontab changed on the server since it was read", ErrConflict, user)
	}
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	var b bytes.Buffer
	r, err := s.run(ctx, Cmd{Name: "crontab", Args: []string{"-u", user, "-"}, Stdin: strings.NewReader(content), Stdout: &b})
	if err != nil {
		return err
	}
	if r.Code != 0 {
		msg := strings.TrimSpace(r.Stderr + "\n" + b.String())
		return fmt.Errorf("%w: cron refused it: %s", ErrInvalid, msg)
	}
	return nil
}
