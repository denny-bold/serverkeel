// Package inventory lists the packages installed on a server (dpkg, rpm or
// apk) with the OS release, for the panel's fleet-wide software search and
// end-of-life checks. Read only.
package inventory

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// OS is the release from /etc/os-release.
type OS struct {
	ID        string `json:"id"`
	VersionID string `json:"versionId"`
	Pretty    string `json:"pretty"`
	Like      string `json:"like,omitempty"`
}

// Report is what packages.list returns.
type Report struct {
	Manager  string      `json:"manager"`
	OS       OS          `json:"os"`
	Packages [][3]string `json:"packages"` // name, version, arch
}

// Exec runs a program and returns its output.
type Exec func(ctx context.Context, name string, args ...string) ([]byte, error)

// Lister reads packages. Root and Exec are for tests.
type Lister struct {
	Root string
	Exec Exec
}

func (l *Lister) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if l.Exec != nil {
		return l.Exec(ctx, name, args...)
	}
	if _, err := exec.LookPath(name); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	return c.Output()
}

// ReadOS parses an os-release file.
func ReadOS(b []byte) OS {
	var o OS
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			o.ID = strings.ToLower(v)
		case "VERSION_ID":
			o.VersionID = v
		case "PRETTY_NAME":
			o.Pretty = v
		case "ID_LIKE":
			o.Like = strings.ToLower(v)
		}
	}
	return o
}

var apkRe = regexp.MustCompile(`^(.+)-([^-]+-r\d+)\s+(\S+)`)

// List returns the installed packages, sorted by name.
func (l *Lister) List(ctx context.Context) (Report, error) {
	osr, _ := os.ReadFile(l.Root + "/etc/os-release")
	r := Report{OS: ReadOS(osr), Packages: [][3]string{}}
	if out, err := l.run(ctx, "dpkg-query", "-W", "-f=${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n"); err == nil {
		r.Manager = "dpkg"
		sc := bufio.NewScanner(bytes.NewReader(out))
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			f := strings.Split(sc.Text(), "\t")
			if len(f) >= 4 && strings.HasPrefix(f[3], "ii") {
				r.Packages = append(r.Packages, [3]string{f[0], f[1], f[2]})
			}
		}
	} else if out, err := l.run(ctx, "rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"); err == nil {
		r.Manager = "rpm"
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			f := strings.Split(sc.Text(), "\t")
			if len(f) < 4 || f[0] == "gpg-pubkey" {
				continue
			}
			v := f[2]
			if e, _ := strconv.Atoi(f[1]); e > 0 {
				v = f[1] + ":" + v
			}
			r.Packages = append(r.Packages, [3]string{f[0], v, f[3]})
		}
	} else if out, err := l.run(ctx, "apk", "list", "-I"); err == nil {
		r.Manager = "apk"
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			if m := apkRe.FindStringSubmatch(sc.Text()); m != nil {
				r.Packages = append(r.Packages, [3]string{m[1], m[2], m[3]})
			}
		}
	} else {
		return r, errors.New("no dpkg, rpm or apk on this server")
	}
	sort.Slice(r.Packages, func(i, j int) bool { return r.Packages[i][0] < r.Packages[j][0] })
	return r, nil
}

// RegisterCommands installs packages.list and packages.manual. enabled follows the system switch.
func RegisterCommands(d *dispatch.Dispatcher, l *Lister, enabled bool) {
	d.Register("packages.list", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "OS management is turned off on this server (system: false in agent.yaml)."}}
		}
		r, err := l.List(ctx)
		if err != nil {
			return &fleetv1.CommandResult{Error: "failed", Data: map[string]string{"message": err.Error()}}
		}
		b, _ := json.Marshal(r)
		for len(b) > 0 {
			n := min(len(b), 32<<10)
			out(fleetv1.CommandOutput_STREAM_STDOUT, b[:n])
			b = b[n:]
		}
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"count": strconv.Itoa(len(r.Packages)), "manager": r.Manager}}
	})
	d.Register("packages.manual", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "OS management is turned off on this server (system: false in agent.yaml)."}}
		}
		m, err := l.Manual(ctx)
		if err != nil {
			return &fleetv1.CommandResult{Error: "failed", Data: map[string]string{"message": err.Error()}}
		}
		b, _ := json.Marshal(m)
		out(fleetv1.CommandOutput_STREAM_STDOUT, b)
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"count": strconv.Itoa(len(m.Names)), "manager": m.Manager}}
	})
}
