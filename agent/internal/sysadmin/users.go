package sysadmin

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Account is one /etc/passwd entry.
type Account struct {
	Name  string `json:"name"`
	UID   int    `json:"uid"`
	GID   int    `json:"gid"`
	Gecos string `json:"gecos,omitempty"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
}

func (a Account) human() bool {
	if a.UID == 0 {
		return true
	}
	return a.UID >= 1000 && a.UID < 60000 && !strings.HasSuffix(a.Shell, "nologin") && !strings.HasSuffix(a.Shell, "/false") && a.Shell != ""
}

// Key is one line of authorized_keys.
type Key struct {
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"` // SHA256:… like ssh-keygen -l
	Comment     string `json:"comment,omitempty"`
	Options     string `json:"options,omitempty"`
	Bits        int    `json:"bits,omitempty"`
}

// User is a login user with what the panel shows about it.
type User struct {
	Account
	Groups   []string `json:"groups"`
	Sudo     bool     `json:"sudo"`
	Password string   `json:"password"` // set | none | locked
	Keys     []Key    `json:"keys"`
	KeyError string   `json:"keyError,omitempty"`
	System   bool     `json:"system,omitempty"`
}

// SSHD is the SSH server's effective login settings.
type SSHD struct {
	Port                   []string          `json:"port"`
	PermitRootLogin        string            `json:"permitRootLogin"`
	PasswordAuthentication string            `json:"passwordAuthentication"`
	PubkeyAuthentication   string            `json:"pubkeyAuthentication"`
	DropIn                 bool              `json:"dropIn"`            // sshd_config includes sshd_config.d
	Managed                map[string]string `json:"managed,omitempty"` // what Fleet Console set
	Error                  string            `json:"error,omitempty"`
}

var (
	keyTypeRe  = regexp.MustCompile(`^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)$`)
	sudoGroups = map[string]bool{"sudo": true, "wheel": true, "admin": true}
)

func (s *System) passwd() ([]Account, error) {
	b, err := s.read("/etc/passwd")
	if err != nil {
		return nil, err
	}
	var out []Account
	for _, l := range lines(string(b)) {
		f := strings.Split(l, ":")
		if len(f) < 7 || strings.HasPrefix(f[0], "#") {
			continue
		}
		uid, _ := strconv.Atoi(f[2])
		gid, _ := strconv.Atoi(f[3])
		out = append(out, Account{Name: f[0], UID: uid, GID: gid, Gecos: f[4], Home: f[5], Shell: f[6]})
	}
	return out, nil
}

func (s *System) lookupUser(name string) (Account, bool) {
	pw, err := s.passwd()
	if err != nil {
		return Account{}, false
	}
	for _, a := range pw {
		if a.Name == name {
			return a, true
		}
	}
	return Account{}, false
}

func (s *System) groups() (map[string][]string, map[int]string) {
	members := map[string][]string{}
	byGID := map[int]string{}
	b, err := s.read("/etc/group")
	if err != nil {
		return members, byGID
	}
	for _, l := range lines(string(b)) {
		f := strings.Split(l, ":")
		if len(f) < 4 {
			continue
		}
		gid, _ := strconv.Atoi(f[2])
		byGID[gid] = f[0]
		for _, m := range strings.Split(f[3], ",") {
			if m = strings.TrimSpace(m); m != "" {
				members[m] = append(members[m], f[0])
			}
		}
	}
	return members, byGID
}

// Users lists login users (root and uid 1000+ with a shell), their groups, password state and keys.
func (s *System) Users(ctx context.Context) ([]User, error) {
	pw, err := s.passwd()
	if err != nil {
		return nil, err
	}
	members, byGID := s.groups()
	shadow := map[string]string{}
	if b, err := s.read("/etc/shadow"); err == nil {
		for _, l := range lines(string(b)) {
			f := strings.Split(l, ":")
			if len(f) >= 2 {
				shadow[f[0]] = f[1]
			}
		}
	}
	var out []User
	for _, a := range pw {
		if !a.human() {
			continue
		}
		u := User{Account: a, Groups: []string{}, Keys: []Key{}}
		if g, ok := byGID[a.GID]; ok {
			u.Groups = append(u.Groups, g)
		}
		for _, g := range members[a.Name] {
			if !contains(u.Groups, g) {
				u.Groups = append(u.Groups, g)
			}
		}
		for _, g := range u.Groups {
			u.Sudo = u.Sudo || sudoGroups[g]
		}
		u.Sudo = u.Sudo || a.UID == 0
		switch h := shadow[a.Name]; {
		case h == "" || h == "*" || h == "!*" || h == "!!":
			u.Password = "none"
		case strings.HasPrefix(h, "!"):
			u.Password = "locked"
		default:
			u.Password = "set"
		}
		keys, err := s.readKeys(a)
		if err != nil {
			u.KeyError = err.Error()
		}
		u.Keys = keys
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UID < out[j].UID })
	return out, nil
}

func contains(l []string, x string) bool {
	for _, v := range l {
		if v == x {
			return true
		}
	}
	return false
}

func keysPath(a Account) string { return strings.TrimRight(a.Home, "/") + "/.ssh/authorized_keys" }

func (s *System) readKeys(a Account) ([]Key, error) {
	b, err := s.read(keysPath(a))
	if err != nil {
		if os.IsNotExist(err) {
			return []Key{}, nil
		}
		return []Key{}, err
	}
	keys := []Key{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, ok := ParseKey(l); ok {
			keys = append(keys, k)
		}
	}
	return keys, nil
}

// ParseKey reads one authorized_keys line ("[options] type base64 [comment]").
func ParseKey(line string) (Key, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return Key{}, false
	}
	f := splitKeyLine(line)
	for i := 0; i < len(f)-1; i++ {
		if !keyTypeRe.MatchString(f[i]) {
			continue
		}
		blob, err := base64.StdEncoding.DecodeString(f[i+1])
		if err != nil || len(blob) < 16 {
			return Key{}, false
		}
		h := sha256.Sum256(blob)
		k := Key{Type: f[i], Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:]), Options: strings.Join(f[:i], " "), Comment: strings.Join(f[i+2:], " ")}
		if f[i] == "ssh-rsa" {
			k.Bits = rsaBits(blob)
		}
		return k, true
	}
	return Key{}, false
}

// splitKeyLine splits on spaces outside double quotes (options may hold quoted spaces).
func splitKeyLine(l string) []string {
	var out []string
	var cur strings.Builder
	q := false
	for _, r := range l {
		switch {
		case r == '"':
			q = !q
			cur.WriteRune(r)
		case (r == ' ' || r == '\t') && !q:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func rsaBits(blob []byte) int {
	// string "ssh-rsa", mpint e, mpint n
	read := func(b []byte) ([]byte, []byte, bool) {
		if len(b) < 4 {
			return nil, nil, false
		}
		n := int(b[0])<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3])
		if len(b) < 4+n {
			return nil, nil, false
		}
		return b[4 : 4+n], b[4+n:], true
	}
	_, rest, ok := read(blob)
	if !ok {
		return 0
	}
	_, rest, ok = read(rest)
	if !ok {
		return 0
	}
	n, _, ok := read(rest)
	if !ok {
		return 0
	}
	for len(n) > 0 && n[0] == 0 {
		n = n[1:]
	}
	return len(n) * 8
}

func (s *System) humanUser(name string, allowRoot bool) (Account, error) {
	if !userRe.MatchString(name) {
		return Account{}, fmt.Errorf("%w: user names are lowercase letters, digits, _ and -", ErrInvalid)
	}
	a, ok := s.lookupUser(name)
	if !ok {
		return Account{}, fmt.Errorf("%w: no user %s", ErrNotFound, name)
	}
	if !a.human() {
		return Account{}, fmt.Errorf("%w: %s is a system account", ErrDenied, name)
	}
	if a.UID == 0 && !allowRoot {
		return Account{}, fmt.Errorf("%w: that can't be done to root", ErrDenied)
	}
	return a, nil
}

// AddKey appends a public key to the user's authorized_keys (creating ~/.ssh as needed).
func (s *System) AddKey(ctx context.Context, user, line string) (Key, error) {
	a, err := s.humanUser(user, true)
	if err != nil {
		return Key{}, err
	}
	line = strings.TrimSpace(line)
	if strings.ContainsAny(line, "\r\n\x00") || len(line) > 16<<10 {
		return Key{}, fmt.Errorf("%w: one key, on one line", ErrInvalid)
	}
	k, ok := ParseKey(line)
	if !ok {
		return Key{}, fmt.Errorf("%w: that isn't an SSH public key (ssh-ed25519, ssh-rsa or ecdsa, as in a .pub file)", ErrInvalid)
	}
	existing, _ := s.readKeys(a)
	for _, e := range existing {
		if e.Fingerprint == k.Fingerprint {
			return Key{}, fmt.Errorf("%w: %s already has that key", ErrConflict, user)
		}
	}
	if err := s.mkdirAll(strings.TrimRight(a.Home, "/")+"/.ssh", 0o700, a.UID, a.GID); err != nil {
		return Key{}, err
	}
	cur, err := s.read(keysPath(a))
	if err != nil && !os.IsNotExist(err) {
		return Key{}, err
	}
	content := string(cur)
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	content += line + "\n"
	return k, s.write(keysPath(a), []byte(content), 0o600, a.UID, a.GID)
}

// RemoveKey removes the key with this fingerprint; other lines stay as they are.
func (s *System) RemoveKey(ctx context.Context, user, fingerprint string) error {
	a, err := s.humanUser(user, true)
	if err != nil {
		return err
	}
	cur, err := s.read(keysPath(a))
	if err != nil {
		return fmt.Errorf("%w: %s has no authorized_keys", ErrNotFound, user)
	}
	var keep []string
	found := false
	for _, l := range strings.Split(strings.TrimRight(string(cur), "\n"), "\n") {
		if k, ok := ParseKey(l); ok && k.Fingerprint == fingerprint {
			found = true
			continue
		}
		keep = append(keep, l)
	}
	if !found {
		return fmt.Errorf("%w: no such key for %s", ErrNotFound, user)
	}
	content := strings.Join(keep, "\n")
	if content != "" {
		content += "\n"
	}
	return s.write(keysPath(a), []byte(content), 0o600, a.UID, a.GID)
}

// CreateUser adds a login user with a home folder and bash, optionally an
// admin (sudo/wheel), a password and a first key.
func (s *System) CreateUser(ctx context.Context, name string, sudo bool, password, key string) error {
	if !userRe.MatchString(name) || strings.HasSuffix(name, "$") {
		return fmt.Errorf("%w: user names are lowercase letters, digits, _ and -, starting with a letter", ErrInvalid)
	}
	if _, ok := s.lookupUser(name); ok {
		return fmt.Errorf("%w: %s already exists", ErrConflict, name)
	}
	if key != "" {
		if _, ok := ParseKey(key); !ok {
			return fmt.Errorf("%w: that isn't an SSH public key", ErrInvalid)
		}
	}
	if password != "" {
		if err := checkLinuxPassword(password); err != nil {
			return err
		}
	}
	shell := "/bin/bash"
	if !s.exists(shell) {
		shell = "/bin/sh"
	}
	if _, err := s.out(ctx, "useradd", "-m", "-s", shell, name); err != nil {
		return fmt.Errorf("useradd: %w", err)
	}
	if sudo {
		if err := s.SetSudo(ctx, name, true); err != nil {
			return err
		}
	}
	if password != "" {
		if err := s.SetPassword(ctx, name, password); err != nil {
			return err
		}
	}
	if key != "" {
		if _, err := s.AddKey(ctx, name, key); err != nil {
			return err
		}
	}
	return nil
}

func checkLinuxPassword(p string) error {
	if len(p) < 10 || len(p) > 200 || strings.ContainsAny(p, ":\r\n\x00") {
		return fmt.Errorf("%w: passwords are 10 to 200 characters, without colons or line breaks", ErrInvalid)
	}
	return nil
}

// SetPassword sets a user's password through chpasswd (on stdin).
func (s *System) SetPassword(ctx context.Context, name, password string) error {
	if _, err := s.humanUser(name, true); err != nil {
		return err
	}
	if err := checkLinuxPassword(password); err != nil {
		return err
	}
	r, err := s.run(ctx, Cmd{Name: "chpasswd", Stdin: strings.NewReader(name + ":" + password + "\n")})
	if err != nil {
		return err
	}
	if r.Code != 0 {
		return fmt.Errorf("chpasswd: %s", r.Stderr)
	}
	return nil
}

// SetLocked locks or unlocks a user's password (keys keep working unless the account is expired; we don't expire it).
func (s *System) SetLocked(ctx context.Context, name string, locked bool) error {
	if _, err := s.humanUser(name, false); err != nil {
		return err
	}
	flag := map[bool]string{true: "-L", false: "-U"}[locked]
	_, err := s.out(ctx, "usermod", flag, name)
	return err
}

// SetSudo adds the user to (or removes it from) the admin group: sudo on Debian, wheel on Red Hat.
func (s *System) SetSudo(ctx context.Context, name string, on bool) error {
	if _, err := s.humanUser(name, false); err != nil {
		return err
	}
	_, byGID := s.groups()
	group := ""
	for _, g := range byGID {
		if g == "sudo" {
			group = "sudo"
		} else if g == "wheel" && group == "" {
			group = "wheel"
		}
	}
	if group == "" {
		return fmt.Errorf("%w: no sudo or wheel group on this machine", ErrUnsupported)
	}
	if on {
		_, err := s.out(ctx, "usermod", "-aG", group, name)
		return err
	}
	if _, err := s.out(ctx, "gpasswd", "-d", name, group); err != nil {
		return err
	}
	if group == "sudo" {
		_, _, _ = s.code(ctx, "gpasswd", "-d", name, "admin")
	}
	return nil
}

// DeleteUser removes a user, and its home folder when asked.
func (s *System) DeleteUser(ctx context.Context, name string, removeHome bool) error {
	if _, err := s.humanUser(name, false); err != nil {
		return err
	}
	args := []string{name}
	if removeHome {
		args = []string{"-r", name}
	}
	if _, err := s.out(ctx, "userdel", args...); err != nil {
		return fmt.Errorf("userdel: %w", err)
	}
	return nil
}

// SSHDDropIn is the file the panel's SSH settings go in. sshd keeps the
// first value it reads, so the name sorts before cloud images' drop-ins.
const SSHDDropIn = "/etc/ssh/sshd_config.d/00-fleet-console.conf"

// SSHDSettings reads the effective login settings (sshd -T).
func (s *System) SSHDSettings(ctx context.Context) (*SSHD, error) {
	if !s.look("sshd") && !s.exists("/usr/sbin/sshd") {
		return nil, fmt.Errorf("%w: no OpenSSH server here", ErrUnsupported)
	}
	st := &SSHD{Port: []string{}, Managed: map[string]string{}}
	out, err := s.out(ctx, s.sshdBin(), "-T")
	if err != nil {
		st.Error = firstLine(err.Error())
	}
	for _, l := range lines(out) {
		k, v, _ := strings.Cut(l, " ")
		switch k {
		case "port":
			st.Port = append(st.Port, v)
		case "permitrootlogin":
			st.PermitRootLogin = v
		case "passwordauthentication":
			st.PasswordAuthentication = v
		case "pubkeyauthentication":
			st.PubkeyAuthentication = v
		}
	}
	if b, err := s.read("/etc/ssh/sshd_config"); err == nil {
		st.DropIn = regexp.MustCompile(`(?mi)^\s*Include\s+/etc/ssh/sshd_config\.d/`).Match(b)
	}
	if b, err := s.read(SSHDDropIn); err == nil {
		for _, l := range lines(string(b)) {
			if f := strings.Fields(l); len(f) == 2 && !strings.HasPrefix(f[0], "#") {
				st.Managed[f[0]] = f[1]
			}
		}
	}
	return st, nil
}

func (s *System) sshdBin() string {
	if s.look("sshd") {
		return "sshd"
	}
	return "/usr/sbin/sshd"
}

// SetSSHD writes root login / password login settings to the drop-in,
// checks the whole config with sshd -t (putting the old file back if it
// fails) and reloads the SSH server. Empty values are left to sshd_config.
func (s *System) SetSSHD(ctx context.Context, rootLogin, passwordAuth string) (*SSHD, error) {
	okRoot := map[string]bool{"": true, "yes": true, "no": true, "prohibit-password": true}
	okPw := map[string]bool{"": true, "yes": true, "no": true}
	if !okRoot[rootLogin] || !okPw[passwordAuth] {
		return nil, fmt.Errorf("%w: root login is yes, no or prohibit-password; password login yes or no", ErrInvalid)
	}
	cur, err := s.SSHDSettings(ctx)
	if err != nil {
		return nil, err
	}
	if !cur.DropIn {
		return nil, fmt.Errorf("%w: /etc/ssh/sshd_config doesn't include sshd_config.d/*.conf (OpenSSH 8.2+), so settings can't be added safely; change it in the file", ErrUnsupported)
	}
	old, oldErr := s.read(SSHDDropIn)
	content := "# Written by Fleet Console. sshd keeps the first value it reads, so this file sorts first.\n"
	if rootLogin != "" {
		content += "PermitRootLogin " + rootLogin + "\n"
	}
	if passwordAuth != "" {
		content += "PasswordAuthentication " + passwordAuth + "\nKbdInteractiveAuthentication " + passwordAuth + "\n"
	}
	if err := s.mkdirAll("/etc/ssh/sshd_config.d", 0o755, -1, -1); err != nil {
		return nil, err
	}
	if err := s.write(SSHDDropIn, []byte(content), 0o644, -1, -1); err != nil {
		return nil, err
	}
	restore := func() {
		if oldErr == nil {
			_ = s.write(SSHDDropIn, old, 0o644, -1, -1)
		} else {
			_ = os.Remove(SSHDDropIn)
		}
	}
	if _, err := s.out(ctx, s.sshdBin(), "-t"); err != nil {
		restore()
		return nil, fmt.Errorf("sshd rejected the settings, so nothing changed: %s", firstLine(err.Error()))
	}
	reloaded := false
	for _, unit := range []string{"ssh", "sshd"} {
		if _, code, err := s.code(ctx, "systemctl", "reload", unit); err == nil && code == 0 {
			reloaded = true
			break
		}
	}
	if !reloaded { // no systemd: signal the daemon directly
		if pid, err := s.read("/run/sshd.pid"); err == nil && strings.TrimSpace(string(pid)) != "" {
			if _, code, err := s.code(ctx, "kill", "-HUP", strings.TrimSpace(string(pid))); err == nil && code == 0 {
				reloaded = true
			}
		}
	}
	if !reloaded {
		return nil, fmt.Errorf("settings written, but reloading the SSH server failed; it picks them up on its next restart")
	}
	return s.SSHDSettings(ctx)
}
