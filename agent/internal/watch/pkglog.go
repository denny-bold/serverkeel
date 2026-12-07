package watch

import (
	"io"
	"os"
	"sort"
	"strings"
)

type pkgChange struct {
	Action string // install, upgrade, remove
	Name   string
}

// checkPackages reads new lines from dpkg/dnf/yum logs and emits ONE event
// per tick summarizing what changed (an apt upgrade of 80 packages is one
// timeline entry, not 80).
func (w *Watcher) checkPackages() {
	var changes []pkgChange
	for _, path := range w.P.PkgLogs {
		cur, seen := w.st.PkgLogs[path]
		lines, next, ok := readLinesSince(path, cur, seen)
		if !ok {
			continue
		}
		w.st.PkgLogs[path] = next
		for _, l := range lines {
			if c, ok := parsePkgLine(l); ok {
				changes = append(changes, c)
			}
		}
	}
	if len(changes) == 0 {
		return
	}
	by := map[string][]string{}
	for _, c := range changes {
		by[c.Action] = append(by[c.Action], c.Name)
	}
	var parts []string
	data := map[string]string{"count": itoa(len(changes))}
	for _, a := range []string{"upgrade", "install", "remove"} {
		names := uniq(by[a])
		if len(names) == 0 {
			continue
		}
		verb := map[string]string{"upgrade": "upgraded", "install": "installed", "remove": "removed"}[a]
		parts = append(parts, verb+" "+itoa(len(names)))
		data[verb] = strings.Join(first(names, 60), " ")
	}
	sample := uniq(append(append(by["upgrade"], by["install"]...), by["remove"]...))
	summary := "Packages " + strings.Join(parts, ", ") + ": " + strings.Join(first(sample, 4), ", ")
	if len(sample) > 4 {
		summary += ", …"
	}
	w.emit(w.Now(), "package", "info", summary, data)
}

// parsePkgLine understands:
//
//	dpkg:  2026-11-26 10:15:01 upgrade openssl:amd64 3.0.2-0ubuntu1.15 3.0.2-0ubuntu1.18
//	dnf:   2026-11-26T10:15:01-0500 SUBDEBUG Upgrade: openssl-1:3.0.7-27.el9.x86_64
//	yum:   Nov 26 10:15:01 Updated: openssl-1.0.2k-26.el7_9.x86_64
func parsePkgLine(line string) (pkgChange, bool) {
	f := strings.Fields(line)
	if len(f) >= 4 && (f[2] == "install" || f[2] == "upgrade" || f[2] == "remove" || f[2] == "purge") {
		name, _, _ := strings.Cut(f[3], ":")
		a := f[2]
		if a == "purge" {
			a = "remove"
		}
		return pkgChange{a, name}, true
	}
	for i, tok := range f {
		var a string
		switch tok {
		case "Install:", "Installed:", "Reinstall:":
			a = "install"
		case "Upgrade:", "Updated:", "Downgrade:":
			a = "upgrade"
		case "Erase:", "Erased:", "Removed:", "Obsolete:":
			a = "remove"
		default:
			continue
		}
		if i+1 < len(f) {
			return pkgChange{a, rpmName(f[i+1])}, true
		}
	}
	return pkgChange{}, false
}

// rpmName strips epoch:version-release.arch from an NEVRA string.
func rpmName(nevra string) string {
	parts := strings.Split(nevra, "-")
	if len(parts) >= 3 {
		return strings.Join(parts[:len(parts)-2], "-")
	}
	return nevra
}

// readLinesSince returns complete lines appended after cur. A log seen for the
// first time is baselined at its end (no history replay).
func readLinesSince(path string, cur fileCursor, seen bool) ([]string, fileCursor, bool) {
	f, err := os.Open(path)
	if err != nil {
		if !seen {
			return nil, fileCursor{}, true // appears later: read from the start
		}
		return nil, cur, false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, cur, false
	}
	ino, size, h := inode(fi), fi.Size(), headOf(f)
	if !seen {
		return nil, fileCursor{Inode: ino, Offset: size, Head: h}, true
	}
	off := cur.Offset
	if rotated(&cur, ino, size, h) {
		off = 0
	}
	if size-off > 1<<20 {
		off = size - 1<<20
	}
	buf := make([]byte, size-off)
	if _, err := f.ReadAt(buf, off); err != nil && err != io.EOF {
		return nil, cur, false
	}
	end := strings.LastIndexByte(string(buf), '\n')
	if end < 0 {
		return nil, fileCursor{Inode: ino, Offset: off, Head: h}, true // partial line: wait
	}
	return strings.Split(string(buf[:end]), "\n"), fileCursor{Inode: ino, Offset: off + int64(end) + 1, Head: h}, true
}

func uniq(s []string) []string {
	m := map[string]bool{}
	var out []string
	for _, v := range s {
		if !m[v] {
			m[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

func first(s []string, n int) []string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
