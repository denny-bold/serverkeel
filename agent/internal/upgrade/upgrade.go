// Package upgrade lets the agent replace itself with a newer signed release.
//
//	agent.upgrade {manifest (base64 manifest.json), signature, url (console base URL), force}
//
// The agent checks the manifest's signature against the vendor key built into
// it, so neither the console nor the network can hand it a binary the vendor
// didn't sign. It downloads the binary for its own architecture, checks size
// and sha256 against the manifest, runs `<new> version` to make sure it starts
// on this machine, keeps the old binary as <exe>.prev, swaps the new one in
// and restarts through systemd.
//
// A marker in the state folder guards the restart: the new agent removes it
// once it is connected. If it keeps crashing, or never connects within
// ConfirmWithin, it puts <exe>.prev back and exits so systemd starts the old
// one again.
package upgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/denny-bold/fleet-console/protocol/release"
)

// ConfirmWithin is how long a freshly upgraded agent has to reach the gateway.
const ConfirmWithin = 5 * time.Minute

// MaxStarts is how many times the new agent may start without connecting.
const MaxStarts = 3

// Request is what the console sends.
type Request struct {
	Manifest  []byte
	Signature string
	BaseURL   string
	Force     bool // allow the same or an older version
}

// Parse reads agent.upgrade args.
func Parse(a map[string]string) (Request, error) {
	raw, err := base64.StdEncoding.DecodeString(a["manifest"])
	if err != nil || len(raw) == 0 || len(raw) > 64<<10 {
		return Request{}, errors.New("manifest must be base64 (up to 64 KB)")
	}
	u, err := url.Parse(a["url"])
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return Request{}, errors.New("url must be the console's http(s) address")
	}
	if a["signature"] == "" {
		return Request{}, errors.New("signature is required")
	}
	return Request{Manifest: raw, Signature: a["signature"], BaseURL: strings.TrimRight(a["url"], "/"), Force: a["force"] == "1"}, nil
}

// Upgrader swaps the running binary for a newer signed one.
type Upgrader struct {
	PubKey   string // vendor key, base64url (buildinfo.LicensePubKey)
	Version  string // running version (buildinfo.Version)
	StateDir string
	Exe      string // path of the running binary; "" = os.Executable
	CAFile   string // extra CA (agent.yaml ca_file), added to the system roots

	Client     *http.Client                                          // nil = built from CAFile
	Systemd    func() bool                                           // nil = INVOCATION_ID is set
	RunVersion func(ctx context.Context, bin string) (string, error) // nil = runs `bin version`
}

// Result is what happened.
type Result struct {
	From, To string
}

// Error carries a code for the console and a sentence for people.
type Error struct{ Code, Msg string }

func (e *Error) Error() string { return e.Msg }

func fail(code, format string, a ...any) error { return &Error{code, fmt.Sprintf(format, a...)} }

type marker struct {
	From     string    `json:"from"`
	To       string    `json:"to"`
	Exe      string    `json:"exe"`
	Prev     string    `json:"prev"`
	Starts   int       `json:"starts"`
	Upgraded time.Time `json:"upgraded"`
}

func (u *Upgrader) markerPath() string { return filepath.Join(u.StateDir, "upgrade.json") }

func (u *Upgrader) exe() (string, error) {
	if u.Exe != "" {
		return u.Exe, nil
	}
	p, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// Arch is this build's name in the manifest.
func Arch() string {
	if runtime.GOARCH == "arm" {
		return "armv7"
	}
	return runtime.GOARCH
}

// Apply verifies, downloads and swaps in the new binary. The caller restarts.
func (u *Upgrader) Apply(ctx context.Context, r Request, log io.Writer) (Result, error) {
	pub, err := base64.RawURLEncoding.DecodeString(u.PubKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return Result{}, fail("no_key", "This agent was built without the vendor key, so it can't check a release. Re-run the installer.")
	}
	if err := release.Verify(ed25519.PublicKey(pub), r.Manifest, r.Signature); err != nil {
		return Result{}, fail("bad_signature", "The release signature doesn't match the vendor key. Nothing was changed.")
	}
	var m release.Manifest
	if err := json.Unmarshal(r.Manifest, &m); err != nil || m.Product != "fleet-agent" {
		return Result{}, fail("bad_manifest", "The release manifest isn't a fleet-agent release.")
	}
	if !versionRe.MatchString(m.Version) {
		return Result{}, fail("bad_manifest", "The release version %q isn't valid.", m.Version)
	}
	if !r.Force && Compare(m.Version, u.Version) <= 0 {
		return Result{}, fail("not_newer", "This agent already runs %s; the release is %s.", u.Version, m.Version)
	}
	sys := u.Systemd
	if sys == nil {
		sys = supervised
	}
	if !sys() {
		return Result{}, fail("no_systemd", notSupervised)
	}
	var file *release.File
	for i := range m.Files {
		if m.Files[i].OS == runtime.GOOS && m.Files[i].Arch == Arch() {
			file = &m.Files[i]
		}
	}
	if file == nil {
		return Result{}, fail("no_build", "Release %s has no build for %s/%s.", m.Version, runtime.GOOS, Arch())
	}
	exe, err := u.exe()
	if err != nil {
		return Result{}, fail("exe", "Can't find the running binary: %v", err)
	}
	dir := filepath.Dir(exe)
	tmp, err := os.CreateTemp(dir, ".fleet-agent-upgrade-*")
	if err != nil {
		return Result{}, fail("not_writable", "Can't write next to %s: %v", exe, err)
	}
	newPath := tmp.Name()
	defer os.Remove(newPath) // no-op once renamed

	src := fmt.Sprintf("%s/agent/download/%s/%s", r.BaseURL, url.PathEscape(m.Version), url.PathEscape(file.Name))
	fmt.Fprintf(log, "downloading %s (%d bytes)\n", src, file.Size)
	if err := u.download(ctx, src, file, tmp); err != nil {
		tmp.Close()
		return Result{}, err
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return Result{}, fail("write", "chmod: %v", err)
	}
	if err := tmp.Close(); err != nil {
		return Result{}, fail("write", "%v", err)
	}
	fmt.Fprintln(log, "sha256 matches the signed manifest")

	run := u.RunVersion
	if run == nil {
		run = runVersion
	}
	vctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	out, err := run(vctx, newPath)
	cancel()
	if err != nil || !strings.Contains(out, m.Version) {
		return Result{}, fail("wont_start", "The new binary didn't start on this machine (%s). Nothing was changed.", strings.TrimSpace(firstLine(out, err)))
	}
	fmt.Fprintf(log, "new binary runs: %s\n", strings.TrimSpace(out))

	prev := exe + ".prev"
	mk := marker{From: u.Version, To: m.Version, Exe: exe, Prev: prev, Upgraded: time.Now().UTC()}
	if err := u.writeMarker(mk); err != nil {
		return Result{}, fail("state", "Can't write %s: %v", u.markerPath(), err)
	}
	if code, err := swap(exe, newPath, prev); err != nil {
		_ = os.Remove(u.markerPath())
		return Result{}, fail(code, "Can't replace %s: %v", exe, err)
	}
	fmt.Fprintf(log, "installed %s over %s (old binary kept as %s); restarting\n", m.Version, u.Version, prev)
	return Result{From: u.Version, To: m.Version}, nil
}

func (u *Upgrader) client() (*http.Client, error) {
	if u.Client != nil {
		return u.Client, nil
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if u.CAFile != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if pem, err := os.ReadFile(u.CAFile); err == nil {
			pool.AppendCertsFromPEM(pem)
		}
		tc.RootCAs = pool
	}
	return &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: tc}}, nil
}

func (u *Upgrader) download(ctx context.Context, src string, f *release.File, w io.Writer) error {
	c, _ := u.client()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return fail("download", "%v", err)
	}
	resp, err := c.Do(req)
	if err != nil {
		return fail("download", "Download failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fail("download", "The console answered %s for %s.", resp.Status, src)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(resp.Body, f.Size+1))
	if err != nil {
		return fail("download", "Download failed: %v", err)
	}
	if n != f.Size || hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return fail("bad_hash", "The downloaded binary doesn't match the signed manifest (size %d, expected %d). Nothing was changed.", n, f.Size)
	}
	return nil
}

func (u *Upgrader) writeMarker(m marker) error {
	b, _ := json.Marshal(m)
	tmp := u.markerPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, u.markerPath())
}

func (u *Upgrader) readMarker() (marker, bool) {
	b, err := os.ReadFile(u.markerPath())
	if err != nil {
		return marker{}, false
	}
	var m marker
	if json.Unmarshal(b, &m) != nil {
		return marker{}, false
	}
	return m, true
}

// Startup runs before the agent connects. It counts starts of a fresh
// upgrade and rolls back after MaxStarts. rolledBack means the old binary is
// back in place and the process should exit so systemd starts it.
func (u *Upgrader) Startup() (pending bool, rolledBack bool, err error) {
	m, ok := u.readMarker()
	if !ok {
		return false, false, nil
	}
	if m.To != u.Version { // the marker is about another binary: an older agent was put back
		_ = os.Remove(u.markerPath())
		return false, false, nil
	}
	m.Starts++
	if m.Starts > MaxStarts {
		if err := u.Rollback("started %d times without connecting", MaxStarts); err != nil {
			return false, false, err
		}
		return false, true, nil
	}
	return true, false, u.writeMarker(m)
}

// Confirmed is called once the new agent is connected.
func (u *Upgrader) Confirmed() {
	if m, ok := u.readMarker(); ok && m.To == u.Version {
		_ = os.Remove(u.markerPath())
	}
}

// Pending reports whether this run still has to prove itself.
func (u *Upgrader) Pending() bool {
	m, ok := u.readMarker()
	return ok && m.To == u.Version
}

// Rollback puts the previous binary back.
func (u *Upgrader) Rollback(why string, a ...any) error {
	m, ok := u.readMarker()
	if !ok {
		return errors.New("no upgrade to roll back")
	}
	if err := putBack(m.Prev, m.Exe); err != nil {
		return fmt.Errorf("roll back %s: %w", m.Exe, err)
	}
	_ = os.WriteFile(filepath.Join(u.StateDir, "upgrade-rolled-back.txt"),
		[]byte(fmt.Sprintf("%s: %s -> %s rolled back: %s\n", time.Now().UTC().Format(time.RFC3339), m.From, m.To, fmt.Sprintf(why, a...))), 0o600)
	return os.Remove(u.markerPath())
}

var versionRe = regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`)

// Compare orders x.y.z versions; a pre-release sorts before its release.
func Compare(a, b string) int {
	pa, preA, _ := strings.Cut(a, "-")
	pb, preB, _ := strings.Cut(b, "-")
	na, nb := strings.Split(pa, "."), strings.Split(pb, ".")
	for i := 0; i < 3; i++ {
		x, y := num(na, i), num(nb, i)
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case preA == preB:
		return 0
	case preA == "":
		return 1
	case preB == "":
		return -1
	}
	return strings.Compare(preA, preB)
}

func num(p []string, i int) int {
	if i >= len(p) {
		return 0
	}
	n, _ := strconv.Atoi(p[i])
	return n
}

func runVersion(ctx context.Context, bin string) (string, error) {
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, "version")
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func firstLine(out string, err error) string {
	if l, _, _ := strings.Cut(strings.TrimSpace(out), "\n"); l != "" {
		return l
	}
	if err != nil {
		return err.Error()
	}
	return "no output"
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
