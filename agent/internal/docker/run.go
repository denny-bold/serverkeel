package docker

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// RunSpec starts one container from an image (docker.run).
type RunSpec struct {
	Image   string   // nginx:1.27, ghcr.io/acme/tool:latest
	Name    string   // optional container name
	Ports   []string // "8080:80", "5353:53/udp"
	Public  bool     // publish on every address; else 127.0.0.1 only
	Volumes []string // "data:/var/lib/x", "/srv/x:/data:ro"
	Env     []byte   // KEY=VALUE lines (never on the command line)
	Restart string   // no | always | unless-stopped (default) | on-failure
	Memory  string   // "512m", "2g"; empty = no limit
	Network string   // an existing network; empty = the default bridge
	Command string   // optional, split on spaces
	By      string   // panel user, as a label
}

var (
	reCName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
	rePort    = regexp.MustCompile(`^(\d{1,5}):(\d{1,5})(/(tcp|udp))?$`)
	reVolName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	reCPath   = regexp.MustCompile(`^/[A-Za-z0-9._@+/-]{0,500}$`)
	reMem     = regexp.MustCompile(`^\d{1,6}[mg]$`)
	reEnvKey  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]{0,127}$`)
	reLabel   = regexp.MustCompile(`[^A-Za-z0-9 ._@+-]`)

	// Host folders a container may not get: they hand it the server.
	blockedHost = []string{"/", "/etc", "/root", "/boot", "/proc", "/sys", "/dev", "/run", "/var/run", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/var/lib/docker", "/var/lib/fleet-agent", "/etc/fleet-agent"}
)

func (r RunSpec) args(envFile string) ([]string, error) {
	if !reImage.MatchString(r.Image) {
		return nil, fmt.Errorf("%w: bad image name", ErrInvalid)
	}
	a := []string{"run", "-d", "--label", "serverkeel.run=1"}
	if by := strings.TrimSpace(reLabel.ReplaceAllString(r.By, "")); by != "" {
		a = append(a, "--label", "serverkeel.by="+by)
	}
	if r.Name != "" {
		if !reCName.MatchString(r.Name) {
			return nil, fmt.Errorf("%w: a container name is letters, digits, . _ and -", ErrInvalid)
		}
		a = append(a, "--name", r.Name)
	}
	switch r.Restart {
	case "":
		a = append(a, "--restart", "unless-stopped")
	case "no", "always", "unless-stopped", "on-failure":
		a = append(a, "--restart", r.Restart)
	default:
		return nil, fmt.Errorf("%w: restart is no, always, unless-stopped or on-failure", ErrInvalid)
	}
	if len(r.Ports) > 20 || len(r.Volumes) > 20 {
		return nil, fmt.Errorf("%w: at most 20 ports and 20 volumes", ErrInvalid)
	}
	for _, p := range r.Ports {
		m := rePort.FindStringSubmatch(p)
		if m == nil {
			return nil, fmt.Errorf("%w: ports look like 8080:80 or 5353:53/udp (%q)", ErrInvalid, p)
		}
		for _, n := range m[1:3] {
			if v, _ := strconv.Atoi(n); v < 1 || v > 65535 {
				return nil, fmt.Errorf("%w: port %s is out of range", ErrInvalid, n)
			}
		}
		bind := "127.0.0.1:"
		if r.Public {
			bind = ""
		}
		a = append(a, "-p", bind+p)
	}
	for _, v := range r.Volumes {
		parts := strings.Split(v, ":")
		if len(parts) == 3 && parts[2] != "ro" && parts[2] != "rw" || len(parts) < 2 || len(parts) > 3 {
			return nil, fmt.Errorf("%w: volumes look like name:/path or /host/path:/path[:ro] (%q)", ErrInvalid, v)
		}
		src, dst := parts[0], parts[1]
		if !reCPath.MatchString(dst) || strings.Contains(dst, "..") {
			return nil, fmt.Errorf("%w: %q isn't a path in the container", ErrInvalid, dst)
		}
		if strings.HasPrefix(src, "/") {
			clean := filepath.Clean(src)
			if !reCPath.MatchString(src) || strings.Contains(src, "..") {
				return nil, fmt.Errorf("%w: %q isn't a folder on the server", ErrInvalid, src)
			}
			for _, b := range blockedHost {
				if clean == b || (b != "/" && strings.HasPrefix(clean, b+"/")) || strings.HasSuffix(clean, "docker.sock") {
					return nil, fmt.Errorf("%w: %s can't be given to a container from here (it would hand over the server); use a compose project for that", ErrInvalid, clean)
				}
			}
		} else if !reVolName.MatchString(src) {
			return nil, fmt.Errorf("%w: %q isn't a volume name", ErrInvalid, src)
		}
		a = append(a, "-v", v)
	}
	if r.Memory != "" {
		if !reMem.MatchString(r.Memory) {
			return nil, fmt.Errorf("%w: memory looks like 512m or 2g", ErrInvalid)
		}
		a = append(a, "--memory", r.Memory)
	}
	if r.Network != "" {
		if !reVolName.MatchString(r.Network) {
			return nil, fmt.Errorf("%w: bad network name", ErrInvalid)
		}
		a = append(a, "--network", r.Network)
	}
	if envFile != "" {
		a = append(a, "--env-file", envFile)
	}
	a = append(a, r.Image)
	if c := strings.Fields(r.Command); len(c) > 0 {
		if len(c) > 64 {
			return nil, fmt.Errorf("%w: the command is too long", ErrInvalid)
		}
		a = append(a, c...)
	}
	return a, nil
}

// envFile checks KEY=VALUE lines and writes them for --env-file (0600, removed after).
func envFile(env []byte) (string, func(), error) {
	var b bytes.Buffer
	for _, line := range strings.Split(strings.ReplaceAll(string(env), "\r\n", "\n"), "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		l = strings.TrimPrefix(l, "export ")
		k, _, found := strings.Cut(l, "=")
		if !found || !reEnvKey.MatchString(strings.TrimSpace(k)) {
			return "", nil, fmt.Errorf("%w: environment lines are KEY=value (%q)", ErrInvalid, k)
		}
		b.WriteString(l + "\n")
	}
	if b.Len() == 0 {
		return "", func() {}, nil
	}
	f, err := os.CreateTemp("", "sk-run-*.env")
	if err != nil {
		return "", nil, err
	}
	_ = f.Chmod(0o600)
	_, werr := f.Write(b.Bytes())
	cerr := f.Close()
	done := func() { _ = os.Remove(f.Name()) }
	if werr != nil || cerr != nil {
		done()
		return "", nil, fmt.Errorf("writing the environment: %v %v", werr, cerr)
	}
	return f.Name(), done, nil
}

// RunImage pulls the image and starts the container. Returns its id.
func (d *Docker) RunImage(ctx context.Context, r RunSpec, out io.Writer) (string, error) {
	if err := d.ready(); err != nil {
		return "", err
	}
	if _, err := r.args(""); err != nil { // validate before pulling
		return "", err
	}
	ef, done, err := envFile(r.Env)
	if err != nil {
		return "", err
	}
	defer done()
	args, _ := r.args(ef)
	fmt.Fprintf(out, "→ Pulling %s\n", r.Image)
	if err := d.run(ctx, "", out, "pull", r.Image); err != nil {
		return "", err
	}
	fmt.Fprintf(out, "→ Starting the container\n")
	var b bytes.Buffer
	if err := d.run(ctx, "", io.MultiWriter(&b, out), args...); err != nil {
		return "", err
	}
	id := strings.TrimSpace(lastLine(b.String()))
	return id, nil
}
