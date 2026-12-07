package topology

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Installer puts the Fleet agent inside a Proxmox guest on this node, without
// SSH: `pct exec` for containers, `qm guest exec` (QEMU guest agent) for VMs.
// The panel sends only the install URL, its hash and a single-use enrollment
// token; the script that runs in the guest is built here, so the panel cannot
// make the host run anything else.
type Installer struct {
	PveRoot string // /etc/pve (the local node's view)
	// Run executes a command, streaming its output; nil runs the real binary.
	Run func(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) (exit int, err error)
}

// InstallError carries a short code for the panel and a sentence for people.
type InstallError struct{ Code, Msg string }

func (e *InstallError) Error() string { return e.Msg }

const (
	alreadyEnrolled = 10
	notEnrolled     = 11
)

var (
	reToken = regexp.MustCompile(`^fe1\.[A-Za-z0-9_-]{8,512}\.[A-Za-z0-9_-]{16,128}$`)
	reSHA   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reURL   = regexp.MustCompile(`^https?://[A-Za-z0-9.\-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?/agent/install\.sh$`)
)

type InstallRequest struct {
	Kind   string // lxc | qemu
	VMID   int
	URL    string
	SHA256 string
	Token  string
	// Upgrade replaces the binary of an agent that is already enrolled in the
	// guest (agents older than 1.6.1 can't upgrade themselves). No token.
	Upgrade bool
}

type InstallResult struct {
	Already bool
	Exit    int
}

func (r InstallRequest) validate() error {
	if r.Kind != "lxc" && r.Kind != "qemu" {
		return &InstallError{"invalid", "Only Proxmox containers and VMs can get the agent this way."}
	}
	if r.VMID < 100 || r.VMID > 999999999 {
		return &InstallError{"invalid", "That is not a Proxmox guest ID."}
	}
	if u, err := url.Parse(r.URL); err != nil || !reURL.MatchString(r.URL) || u.User != nil {
		return &InstallError{"invalid", "The install script URL is not one this agent accepts."}
	}
	if !reSHA.MatchString(r.SHA256) {
		return &InstallError{"invalid", "The install script hash is missing."}
	}
	if r.Upgrade {
		if r.Token != "" {
			return &InstallError{"invalid", "An upgrade takes no enrollment token."}
		}
		return nil
	}
	if !reToken.MatchString(r.Token) {
		return &InstallError{"invalid", "The enrollment token is not valid."}
	}
	return nil
}

// Script is what runs inside the guest: make sure curl is there, fetch the
// panel's install.sh, check its hash, enroll with the token.
func (r InstallRequest) Script() string {
	check := `if [ -s /var/lib/fleet-agent/identity.json ]; then echo "The Fleet agent is already enrolled in this guest."; exit ` + strconv.Itoa(alreadyEnrolled) + `; fi`
	run := `FLEET_ENROLL_TOKEN='` + r.Token + `' bash /tmp/fleet-install.sh`
	if r.Upgrade {
		check = `if [ ! -s /var/lib/fleet-agent/identity.json ]; then echo "No enrolled Fleet agent in this guest to upgrade." >&2; exit ` + strconv.Itoa(notEnrolled) + `; fi`
		run = `bash /tmp/fleet-install.sh`
	}
	return `set -e
` + check + `
if ! command -v curl >/dev/null 2>&1; then
  echo "Installing curl..."
  if command -v apt-get >/dev/null 2>&1; then DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl ca-certificates >/dev/null
  elif command -v dnf >/dev/null 2>&1; then dnf -y -q install curl
  elif command -v yum >/dev/null 2>&1; then yum -y -q install curl
  elif command -v apk >/dev/null 2>&1; then apk add -q --no-cache curl bash
  elif command -v zypper >/dev/null 2>&1; then zypper -q -n install curl
  fi
fi
command -v bash >/dev/null 2>&1 || { echo "bash is not installed in this guest." >&2; exit 3; }
command -v sha256sum >/dev/null 2>&1 || { echo "sha256sum is not installed in this guest." >&2; exit 3; }
curl -fsSL '` + r.URL + `' -o /tmp/fleet-install.sh
echo '` + r.SHA256 + ` */tmp/fleet-install.sh' | sha256sum -c --quiet
` + run + `
rm -f /tmp/fleet-install.sh
`
}

func (in *Installer) root() string {
	if in.PveRoot == "" {
		return "/etc/pve"
	}
	return in.PveRoot
}

func (in *Installer) run(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) (int, error) {
	if in.Run != nil {
		return in.Run(ctx, stdout, stderr, name, args...)
	}
	c := exec.CommandContext(ctx, name, args...)
	c.Stdout, c.Stderr = stdout, stderr
	err := c.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), nil
	}
	if err != nil {
		return -1, err
	}
	return 0, nil
}

func (in *Installer) Install(ctx context.Context, r InstallRequest, stdout, stderr io.Writer) (InstallResult, error) {
	if err := r.validate(); err != nil {
		return InstallResult{}, err
	}
	id := strconv.Itoa(r.VMID)
	dir := map[string]string{"lxc": "lxc", "qemu": "qemu-server"}[r.Kind]
	conf := mainSection(filepath.Join(in.root(), dir, id+".conf"))
	if conf == nil {
		if _, err := os.Stat(filepath.Join(in.root(), dir)); err != nil {
			return InstallResult{}, &InstallError{"not_proxmox", "This machine is not a Proxmox node."}
		}
		return InstallResult{}, &InstallError{"guest_not_found", fmt.Sprintf("Guest %d is not on this node (it may have moved to another node in the cluster).", r.VMID)}
	}
	if conf["template"] == "1" {
		return InstallResult{}, &InstallError{"template", "This guest is a template. Clone it first."}
	}
	tool := map[string]string{"lxc": "pct", "qemu": "qm"}[r.Kind]
	var st strings.Builder
	if code, err := in.run(ctx, &st, io.Discard, tool, "status", id); err != nil || code != 0 || !strings.Contains(st.String(), "running") {
		return InstallResult{}, &InstallError{"not_running", "The guest is not running. Start it, then try again."}
	}

	script := r.Script()
	if r.Kind == "lxc" {
		code, err := in.run(ctx, stdout, stderr, "pct", "exec", id, "--", "sh", "-c", script)
		return in.finish(code, err)
	}

	if !agentEnabled(conf["agent"]) {
		return InstallResult{}, &InstallError{"no_guest_agent", "This VM has no QEMU guest agent, so the host cannot reach inside it. Run the install command in the VM yourself, or install qemu-guest-agent and enable it under Options."}
	}
	if code, err := in.run(ctx, io.Discard, io.Discard, "qm", "agent", id, "ping"); err != nil || code != 0 {
		return InstallResult{}, &InstallError{"no_guest_agent", "The QEMU guest agent is enabled but not answering. Install and start qemu-guest-agent in the VM, or run the install command in the VM yourself."}
	}
	var buf strings.Builder
	code, err := in.run(ctx, &buf, stderr, "qm", "guest", "exec", id, "--timeout", "590", "--", "sh", "-c", script)
	if err != nil || code != 0 && buf.Len() == 0 {
		return in.finish(code, err)
	}
	var res struct {
		Exit   int    `json:"exitcode"`
		Exited int    `json:"exited"`
		Out    string `json:"out-data"`
		Err    string `json:"err-data"`
	}
	if json.Unmarshal([]byte(buf.String()), &res) != nil {
		_, _ = io.WriteString(stdout, buf.String())
		return in.finish(code, nil)
	}
	_, _ = io.WriteString(stdout, res.Out)
	_, _ = io.WriteString(stderr, res.Err)
	if res.Exited == 0 {
		return InstallResult{}, &InstallError{"timeout", "The install did not finish inside the VM in time."}
	}
	return in.finish(res.Exit, nil)
}

func (in *Installer) finish(code int, err error) (InstallResult, error) {
	switch {
	case err != nil:
		return InstallResult{}, &InstallError{"exec_failed", "The host could not run the installer in the guest: " + err.Error()}
	case code == notEnrolled:
		return InstallResult{Exit: code}, &InstallError{"not_enrolled", "There is no enrolled agent in this guest to upgrade."}
	case code == alreadyEnrolled:
		return InstallResult{Already: true, Exit: code}, nil
	case code != 0:
		return InstallResult{Exit: code}, &InstallError{"install_failed", fmt.Sprintf("The installer stopped with exit code %d. Its output is below.", code)}
	}
	return InstallResult{Exit: 0}, nil
}
