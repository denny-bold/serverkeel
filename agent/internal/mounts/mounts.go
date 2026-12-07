// Package mounts attaches NAS shares (NFS and SMB) under /srv/media so media
// apps installed from the App Store can read them. Each share gets a line in
// /etc/fstab marked "# serverkeel-mount <name>" (nothing else in fstab is
// touched) and, for SMB, a credentials file only root can read.
package mounts

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Base is where shares are mounted; media apps see it read-only.
const Base = "/srv/media"

const marker = "# serverkeel-mount "

// Share is one mount.
type Share struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`   // nfs | smb
	Source   string `json:"source"` // nas:/volume1/media or //nas/media
	Path     string `json:"path"`   // /srv/media/<name>
	ReadOnly bool   `json:"read_only"`
	Options  string `json:"options,omitempty"`  // extra options the user chose
	Username string `json:"username,omitempty"` // SMB
	Mounted  bool   `json:"mounted"`
	Total    uint64 `json:"total_bytes,omitempty"`
	Used     uint64 `json:"used_bytes,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Spec is what to add or test.
type Spec struct {
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Source   string `json:"source"`
	ReadOnly bool   `json:"read_only"`
	Options  string `json:"options"`
	Username string `json:"username"`
	Password string `json:"-"`
	Domain   string `json:"domain"`
}

// Manager edits fstab and runs mount. Root and Run are for tests.
type Manager struct {
	Root string
	Run  func(ctx context.Context, name string, args ...string) ([]byte, error)
	// Mounted reports whether a path is a mount point (tests replace it).
	Mounted func(path string) bool
	Usage   func(path string) (total, used uint64)
}

var (
	ErrInvalid  = errors.New("invalid")
	ErrNotFound = errors.New("not_found")
	ErrMissing  = errors.New("missing_tool")

	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	nfsRe    = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9.-]{0,252}|\[[0-9A-Fa-f:]{2,45}\]):/[A-Za-z0-9._/ +@()-]{0,1000}$`)
	smbRe    = regexp.MustCompile(`^//[A-Za-z0-9][A-Za-z0-9.-]{0,252}/[^\x00-\x1f#,\\"'` + "`" + `]{1,1000}$`)
	userRe   = regexp.MustCompile(`^[^\x00-\x1f,=]{1,128}$`)
	optKeyRe = regexp.MustCompile(`^(vers|nfsvers|sec|timeo|retrans|rsize|wsize|port|cache|actimeo|uid|gid|file_mode|dir_mode)=[A-Za-z0-9._:]{1,32}$|^(noatime|nolock|hard|soft|seal|noserverino|nobrl|tcp)$`)
)

func (m *Manager) root() string {
	if m.Root == "" {
		return "/"
	}
	return m.Root
}

func (m *Manager) p(path string) string { return filepath.Join(m.root(), path) }

func (m *Manager) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if m.Run != nil {
		return m.Run(ctx, name, args...)
	}
	c := exec.CommandContext(ctx, name, args...)
	c.Env = append(os.Environ(), "LC_ALL=C")
	out, err := c.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return out, errors.New(trim(msg, 600))
	}
	return out, nil
}

func (m *Manager) isMounted(path string) bool {
	if m.Mounted != nil {
		return m.Mounted(path)
	}
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	for _, ln := range strings.Split(string(b), "\n") {
		f := strings.Fields(ln)
		if len(f) > 4 && unescape(f[4]) == path {
			return true
		}
	}
	return false
}

func (m *Manager) usage(path string) (uint64, uint64) {
	if m.Usage != nil {
		return m.Usage(path)
	}
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) != nil {
		return 0, 0
	}
	total := st.Blocks * uint64(st.Bsize)
	return total, total - st.Bfree*uint64(st.Bsize)
}

// Validate checks a spec and fills defaults.
func (s *Spec) Validate() error {
	s.Name = strings.ToLower(strings.TrimSpace(s.Name))
	s.Source = strings.TrimSpace(s.Source)
	if !nameRe.MatchString(s.Name) {
		return fmt.Errorf("%w: the name is a folder under %s: lowercase letters, digits, - and _ (like movies)", ErrInvalid, Base)
	}
	switch s.Kind {
	case "nfs":
		if !nfsRe.MatchString(s.Source) {
			return fmt.Errorf("%w: an NFS share looks like nas.local:/volume1/media", ErrInvalid)
		}
		if s.Username != "" || s.Password != "" {
			return fmt.Errorf("%w: NFS shares don't take a user name or password", ErrInvalid)
		}
	case "smb":
		s.Source = strings.ReplaceAll(s.Source, `\`, "/")
		if !smbRe.MatchString(s.Source) {
			return fmt.Errorf("%w: an SMB share looks like //nas.local/media", ErrInvalid)
		}
		for _, v := range []string{s.Username, s.Domain} {
			if v != "" && !userRe.MatchString(v) {
				return fmt.Errorf("%w: the user name or domain has characters SMB can't take", ErrInvalid)
			}
		}
		if strings.ContainsAny(s.Password, "\n\r\x00") || len(s.Password) > 256 {
			return fmt.Errorf("%w: the password can't contain line breaks", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: kind must be nfs or smb", ErrInvalid)
	}
	var opts []string
	for _, o := range strings.Split(s.Options, ",") {
		o = strings.TrimSpace(o)
		if o == "" {
			continue
		}
		if !optKeyRe.MatchString(o) {
			return fmt.Errorf("%w: option %q isn't allowed (allowed: vers, sec, timeo, rsize, wsize, uid, gid, file_mode, dir_mode, noatime, nolock, hard, soft…)", ErrInvalid, o)
		}
		opts = append(opts, o)
	}
	s.Options = strings.Join(opts, ",")
	return nil
}

func (m *Manager) credPath(name string) string { return "/etc/fleet-agent/mounts/" + name + ".cred" }

func (m *Manager) options(s Spec) string {
	o := []string{"_netdev", "nofail", "x-systemd.mount-timeout=30s"}
	if s.ReadOnly {
		o = append(o, "ro")
	} else {
		o = append(o, "rw")
	}
	switch s.Kind {
	case "nfs":
		o = append(o, "soft", "timeo=150", "retrans=3")
	case "smb":
		o = append(o, "credentials="+m.credPath(s.Name), "iocharset=utf8")
		if !strings.Contains(s.Options, "uid=") {
			o = append(o, "uid=1000")
		}
		if !strings.Contains(s.Options, "gid=") {
			o = append(o, "gid=1000")
		}
	}
	if s.Options != "" {
		o = append(o, s.Options)
	}
	return strings.Join(o, ",")
}

func fstype(kind string) string {
	if kind == "smb" {
		return "cifs"
	}
	return "nfs"
}

func (m *Manager) needTool(kind string) error {
	tool, pkg := "mount.nfs", "nfs-common"
	if kind == "smb" {
		tool, pkg = "mount.cifs", "cifs-utils"
	}
	for _, d := range []string{"sbin", "usr/sbin", "usr/bin", "bin"} {
		if _, err := os.Stat(m.p(d + "/" + tool)); err == nil {
			return nil
		}
	}
	return fmt.Errorf("%w: this server needs %s for %s shares (install the %s package)", ErrMissing, tool, strings.ToUpper(kind), pkg)
}

// fstab line fields escape spaces as \040.
func escape(s string) string {
	r := strings.NewReplacer(`\`, `\134`, " ", `\040`, "\t", `\011`)
	return r.Replace(s)
}

func unescape(s string) string {
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\134`, `\`)
	return r.Replace(s)
}

type line struct {
	text  string
	share *Share
}

func (m *Manager) readFstab() ([]line, error) {
	b, err := os.ReadFile(m.p("etc/fstab"))
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	var out []line
	for _, ln := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		if b == nil {
			break
		}
		l := line{text: ln}
		if i := strings.Index(ln, marker); i > 0 {
			name := strings.TrimSpace(ln[i+len(marker):])
			f := strings.Fields(ln[:i])
			if nameRe.MatchString(name) && len(f) >= 4 {
				sh := &Share{Name: name, Source: unescape(f[0]), Path: unescape(f[1]), Kind: "nfs"}
				if f[2] == "cifs" || f[2] == "smb3" {
					sh.Kind = "smb"
				}
				for _, o := range strings.Split(f[3], ",") {
					switch {
					case o == "ro":
						sh.ReadOnly = true
					case optKeyRe.MatchString(o) && !isDefault(sh.Kind, o):
						sh.Options = strings.TrimPrefix(sh.Options+","+o, ",")
					}
				}
				l.share = sh
			}
		}
		out = append(out, l)
	}
	return out, nil
}

func isDefault(kind, o string) bool {
	switch kind {
	case "nfs":
		return o == "soft" || o == "timeo=150" || o == "retrans=3"
	case "smb":
		return o == "uid=1000" || o == "gid=1000"
	}
	return false
}

func (m *Manager) writeFstab(lines []line) error {
	path := m.p("etc/fstab")
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l.text)
		b.WriteByte('\n')
	}
	mode := os.FileMode(0o644)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".serverkeel.tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// List returns the shares ServerKeel manages, with their state.
func (m *Manager) List(ctx context.Context) ([]Share, error) {
	lines, err := m.readFstab()
	if err != nil {
		return nil, err
	}
	out := []Share{}
	for _, l := range lines {
		if l.share == nil {
			continue
		}
		sh := *l.share
		if sh.Kind == "smb" {
			if b, err := os.ReadFile(m.p(m.credPath(sh.Name))); err == nil {
				for _, ln := range strings.Split(string(b), "\n") {
					if v, ok := strings.CutPrefix(ln, "username="); ok {
						sh.Username = v
					}
				}
			}
		}
		sh.Mounted = m.isMounted(sh.Path)
		if sh.Mounted {
			sh.Total, sh.Used = m.usage(sh.Path)
		}
		out = append(out, sh)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Add writes the fstab line (and credentials) and mounts the share. If the
// mount fails, nothing is left behind.
func (m *Manager) Add(ctx context.Context, s Spec) (Share, error) {
	if err := s.Validate(); err != nil {
		return Share{}, err
	}
	if err := m.needTool(s.Kind); err != nil {
		return Share{}, err
	}
	lines, err := m.readFstab()
	if err != nil {
		return Share{}, err
	}
	path := Base + "/" + s.Name
	for _, l := range lines {
		if l.share != nil && l.share.Name == s.Name {
			return Share{}, fmt.Errorf("%w: there's already a share called %s", ErrInvalid, s.Name)
		}
		if f := strings.Fields(l.text); len(f) >= 2 && !strings.HasPrefix(f[0], "#") && unescape(f[1]) == path {
			return Share{}, fmt.Errorf("%w: %s is already in /etc/fstab", ErrInvalid, path)
		}
	}
	if m.isMounted(path) {
		return Share{}, fmt.Errorf("%w: something is already mounted at %s", ErrInvalid, path)
	}
	if err := os.MkdirAll(m.p(path), 0o755); err != nil {
		return Share{}, err
	}
	if ents, _ := os.ReadDir(m.p(path)); len(ents) > 0 {
		return Share{}, fmt.Errorf("%w: %s isn't empty; pick another name", ErrInvalid, path)
	}
	undo := func() {}
	if s.Kind == "smb" {
		if err := m.writeCred(s); err != nil {
			return Share{}, err
		}
		undo = func() { _ = os.Remove(m.p(m.credPath(s.Name))) }
	}
	entry := fmt.Sprintf("%s %s %s %s 0 0 %s%s", escape(s.Source), escape(path), fstype(s.Kind), m.options(s), marker, s.Name)
	if err := m.writeFstab(append(lines, line{text: entry})); err != nil {
		undo()
		return Share{}, err
	}
	_, _ = m.run(ctx, "systemctl", "daemon-reload")
	mctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if _, err := m.run(mctx, "mount", path); err != nil {
		_ = m.writeFstab(lines)
		_, _ = m.run(ctx, "systemctl", "daemon-reload")
		undo()
		_ = os.Remove(m.p(path))
		return Share{}, fmt.Errorf("mounting failed, nothing was saved: %s", explain(err.Error()))
	}
	sh := Share{Name: s.Name, Kind: s.Kind, Source: s.Source, Path: path, ReadOnly: s.ReadOnly, Options: s.Options, Username: s.Username, Mounted: true}
	sh.Total, sh.Used = m.usage(path)
	return sh, nil
}

func (m *Manager) writeCred(s Spec) error {
	p := m.p(m.credPath(s.Name))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if err := m.writeCredAt(p+".tmp", s); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

// Test mounts the share read-only in a scratch folder, counts what's at the
// top and unmounts it. fstab is not touched.
func (m *Manager) Test(ctx context.Context, s Spec) (entries int, sample []string, err error) {
	if s.Name == "" {
		s.Name = "test"
	}
	if err := s.Validate(); err != nil {
		return 0, nil, err
	}
	if err := m.needTool(s.Kind); err != nil {
		return 0, nil, err
	}
	dir, err := os.MkdirTemp(m.p("tmp"), "serverkeel-mount-")
	if err != nil {
		return 0, nil, err
	}
	defer os.Remove(dir)
	opts := "ro"
	var cred string
	if s.Kind == "nfs" {
		opts += ",soft,timeo=100,retrans=2"
	} else {
		f, err := os.CreateTemp(m.p("tmp"), "serverkeel-cred-")
		if err != nil {
			return 0, nil, err
		}
		cred = f.Name()
		defer os.Remove(cred)
		_ = f.Chmod(0o600)
		_ = f.Close()
		s2 := s
		s2.Name = filepath.Base(cred)
		if err := m.writeCredAt(cred, s2); err != nil {
			return 0, nil, err
		}
		opts += ",credentials=" + cred + ",iocharset=utf8"
	}
	if s.Options != "" {
		opts += "," + s.Options
	}
	mctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	if _, err := m.run(mctx, "mount", "-t", fstype(s.Kind), "-o", opts, s.Source, dir); err != nil {
		return 0, nil, errors.New(explain(err.Error()))
	}
	defer func() { _, _ = m.run(context.Background(), "umount", dir) }()
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0, nil, fmt.Errorf("mounted, but listing it failed: %v", err)
	}
	for i, e := range ents {
		if i >= 12 {
			break
		}
		sample = append(sample, e.Name())
	}
	return len(ents), sample, nil
}

func (m *Manager) writeCredAt(path string, s Spec) error {
	var b strings.Builder
	if s.Username != "" {
		b.WriteString("username=" + s.Username + "\npassword=" + s.Password + "\n")
	} else {
		b.WriteString("username=guest\npassword=\n")
	}
	if s.Domain != "" {
		b.WriteString("domain=" + s.Domain + "\n")
	}
	return os.WriteFile(path, []byte(b.String()), 0o600)
}

// Remove unmounts a share and takes it out of fstab.
func (m *Manager) Remove(ctx context.Context, name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("%w: bad name", ErrInvalid)
	}
	lines, err := m.readFstab()
	if err != nil {
		return err
	}
	var keep []line
	var sh *Share
	for _, l := range lines {
		if l.share != nil && l.share.Name == name {
			sh = l.share
			continue
		}
		keep = append(keep, l)
	}
	if sh == nil {
		return fmt.Errorf("%w: no share called %s", ErrNotFound, name)
	}
	if m.isMounted(sh.Path) {
		if _, err := m.run(ctx, "umount", sh.Path); err != nil {
			if strings.Contains(err.Error(), "busy") {
				return fmt.Errorf("%s is in use (an app is reading it); stop the app first: %w", sh.Path, ErrInvalid)
			}
			return fmt.Errorf("unmounting %s failed: %v", sh.Path, err)
		}
	}
	if err := m.writeFstab(keep); err != nil {
		return err
	}
	_, _ = m.run(ctx, "systemctl", "daemon-reload")
	_ = os.Remove(m.p(m.credPath(name)))
	_ = os.Remove(m.p(sh.Path)) // only if empty
	return nil
}

func explain(s string) string {
	switch {
	case strings.Contains(s, "Permission denied") || strings.Contains(s, "error(13)"):
		return "the NAS refused access (check the user name and password, or that this server's IP may use the share): " + s
	case strings.Contains(s, "No such file or directory") || strings.Contains(s, "error(2)"):
		return "the share or path wasn't found on the NAS: " + s
	case strings.Contains(s, "timed out") || strings.Contains(s, "error(112)") || strings.Contains(s, "No route"):
		return "the NAS didn't answer (is it on and reachable from this server?): " + s
	case strings.Contains(s, "access denied by server"):
		return "the NAS doesn't export this share to this server's IP: " + s
	}
	return s
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// Size formats bytes for messages.
func Size(b uint64) string {
	const g = 1 << 30
	if b >= 1<<40 {
		return strconv.FormatFloat(float64(b)/(1<<40), 'f', 1, 64) + " TB"
	}
	return strconv.FormatFloat(float64(b)/g, 'f', 1, 64) + " GB"
}
