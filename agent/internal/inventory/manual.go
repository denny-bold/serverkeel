package inventory

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Manual is the packages someone installed on purpose (not pulled in as
// dependencies or part of the base system): apt-mark showmanual, dnf's
// user-installed list, or apk's world file. Blueprints start from it.
type Manual struct {
	Manager string   `json:"manager"`
	Names   []string `json:"names"`
}

var pkgNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_:-]{0,127}$`)

func (l *Lister) Manual(ctx context.Context) (Manual, error) {
	m := Manual{Names: []string{}}
	add := func(out []byte) {
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			n := strings.TrimSpace(sc.Text())
			// apk world entries may pin versions (name=1.2, name>1.0).
			if i := strings.IndexAny(n, "=<>~"); i > 0 {
				n = n[:i]
			}
			if pkgNameRe.MatchString(n) {
				m.Names = append(m.Names, n)
			}
		}
	}
	switch {
	case l.has(ctx, "apt-mark"):
		out, err := l.run(ctx, "apt-mark", "showmanual")
		if err != nil {
			return m, err
		}
		m.Manager = "dpkg"
		add(out)
	case l.has(ctx, "dnf"):
		out, err := l.run(ctx, "dnf", "repoquery", "--userinstalled", "--qf", "%{name}\n", "-q")
		if err != nil {
			return m, err
		}
		m.Manager = "rpm"
		add(out)
	default:
		b, err := os.ReadFile(l.Root + "/etc/apk/world")
		if err != nil {
			return m, errors.New("no apt-mark, dnf or apk world file on this server")
		}
		m.Manager = "apk"
		add(b)
	}
	sort.Strings(m.Names)
	out := m.Names[:0]
	for i, n := range m.Names {
		if i == 0 || n != m.Names[i-1] {
			out = append(out, n)
		}
	}
	m.Names = out
	return m, nil
}

func (l *Lister) has(ctx context.Context, name string) bool {
	if l.Exec != nil {
		_, err := l.Exec(ctx, "which", name)
		return err == nil
	}
	_, err := l.run(ctx, "sh", "-c", "command -v "+name)
	return err == nil
}
