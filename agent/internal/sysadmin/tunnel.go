package sysadmin

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Cloudflare Tunnel connector (cloudflared) on this server. The tunnel itself,
// its public hostnames and Access policies live in Cloudflare; the panel
// manages those through the API and only asks the agent to install, run or
// remove the connector with a tunnel token.

const (
	cloudflaredUnit   = "/etc/systemd/system/cloudflared.service"
	cloudflaredConfig = "/etc/cloudflared/config.yml"
	cfKeyURL          = "https://pkg.cloudflare.com/cloudflare-main.gpg"
	cfKeyPath         = "/usr/share/keyrings/cloudflare-main.gpg"
	cfAptList         = "/etc/apt/sources.list.d/cloudflared.list"
	cfAptLine         = "deb [signed-by=" + cfKeyPath + "] https://pkg.cloudflare.com/cloudflared any main\n"
	cfRepoURL         = "https://pkg.cloudflare.com/cloudflared-ascii.repo"
	cfRepoPath        = "/etc/yum.repos.d/cloudflared.repo"
)

// TunnelStatus is what runs here.
type TunnelStatus struct {
	Installed bool   `json:"installed"`
	Version   string `json:"version"`
	Service   bool   `json:"service"` // cloudflared.service exists
	Active    bool   `json:"active"`
	TunnelID  string `json:"tunnel_id"` // from the service token or config.yml
	AccountID string `json:"account_id"`
	Manager   string `json:"manager"` // apt | dnf | yum | ""
}

var (
	reCfVersion = regexp.MustCompile(`cloudflared version (\S+)`)
	reToken     = regexp.MustCompile(`--token\s+(\S+)`)
	reTunnelCfg = regexp.MustCompile(`(?m)^\s*tunnel:\s*"?([0-9a-fA-F-]{36})"?\s*$`)
	reUUID      = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reTunnelTok = regexp.MustCompile(`^[A-Za-z0-9+/_=-]{40,1000}$`)
)

// tunnelToken is the decoded connector token: account, tunnel and secret.
type tunnelToken struct {
	A string `json:"a"`
	T string `json:"t"`
	S string `json:"s"`
}

func decodeTunnelToken(tok string) (tunnelToken, bool) {
	var t tunnelToken
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(tok); err == nil && json.Unmarshal(b, &t) == nil && reUUID.MatchString(t.T) {
			return t, true
		}
	}
	return tunnelToken{}, false
}

func (s *System) TunnelStatus(ctx context.Context) TunnelStatus {
	st := TunnelStatus{Manager: s.Manager()}
	if s.look("cloudflared") {
		st.Installed = true
		if out, err := s.out(ctx, "cloudflared", "--version"); err == nil {
			if m := reCfVersion.FindStringSubmatch(out); m != nil {
				st.Version = m[1]
			}
		}
	}
	if b, err := s.read(cloudflaredUnit); err == nil {
		st.Service = true
		if m := reToken.FindSubmatch(b); m != nil {
			if t, ok := decodeTunnelToken(string(m[1])); ok {
				st.TunnelID, st.AccountID = strings.ToLower(t.T), t.A
			}
		}
		_, code, _ := s.code(ctx, "systemctl", "is-active", "--quiet", "cloudflared")
		st.Active = code == 0
	}
	if st.TunnelID == "" {
		if b, err := s.read(cloudflaredConfig); err == nil {
			if m := reTunnelCfg.FindSubmatch(b); m != nil {
				st.TunnelID = strings.ToLower(string(m[1]))
			}
		}
	}
	return st
}

// fetch downloads a small file over HTTPS.
func (s *System) fetch(ctx context.Context, url string) ([]byte, error) {
	if s.Fetch != nil {
		return s.Fetch(ctx, url)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// InstallCloudflared adds Cloudflare's signed package repository and installs cloudflared.
func (s *System) InstallCloudflared(ctx context.Context, w io.Writer) error {
	if s.look("cloudflared") {
		return nil
	}
	switch m := s.Manager(); m {
	case "apt":
		fmt.Fprintln(w, "Adding Cloudflare's package repository (signed with "+cfKeyURL+").")
		key, err := s.fetch(ctx, cfKeyURL)
		if err != nil {
			return fmt.Errorf("downloading Cloudflare's signing key: %w", err)
		}
		if len(key) < 100 {
			return fmt.Errorf("%w: Cloudflare's signing key looks wrong (%d bytes)", ErrInvalid, len(key))
		}
		if err := s.mkdirAll("/usr/share/keyrings", 0o755, -1, -1); err != nil {
			return err
		}
		if err := s.write(cfKeyPath, key, 0o644, -1, -1); err != nil {
			return err
		}
		if err := s.write(cfAptList, []byte(cfAptLine), 0o644, -1, -1); err != nil {
			return err
		}
		env := []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a"}
		if r, err := s.run(ctx, Cmd{Name: "apt-get", Args: []string{"-q", "update", "-o", "Dir::Etc::sourcelist=" + cfAptList, "-o", "Dir::Etc::sourceparts=-", "-o", "APT::Get::List-Cleanup=0"}, Env: env, Stdout: w}); err != nil || r.Code != 0 {
			return fmt.Errorf("apt-get update for the Cloudflare repository failed: %s", lastLine(r.Stderr))
		}
		if r, err := s.run(ctx, Cmd{Name: "apt-get", Args: []string{"-y", "-q", "install", "cloudflared"}, Env: env, Stdout: w}); err != nil || r.Code != 0 {
			return fmt.Errorf("installing cloudflared failed: %s", lastLine(r.Stderr))
		}
	case "dnf", "yum":
		fmt.Fprintln(w, "Adding Cloudflare's package repository ("+cfRepoURL+").")
		repo, err := s.fetch(ctx, cfRepoURL)
		if err != nil {
			return fmt.Errorf("downloading the repository file: %w", err)
		}
		if !bytes.HasPrefix(bytes.TrimSpace(repo), []byte("[")) || !bytes.Contains(repo, []byte("gpgcheck=1")) {
			return fmt.Errorf("%w: the repository file from Cloudflare doesn't look right", ErrInvalid)
		}
		if err := s.write(cfRepoPath, repo, 0o644, -1, -1); err != nil {
			return err
		}
		if r, err := s.run(ctx, Cmd{Name: m, Args: []string{"-y", "install", "cloudflared"}, Stdout: w}); err != nil || r.Code != 0 {
			return fmt.Errorf("installing cloudflared failed: %s", lastLine(r.Stderr))
		}
	default:
		return fmt.Errorf("%w: no apt, dnf or yum here; install cloudflared yourself, then try again", ErrUnsupported)
	}
	if !s.look("cloudflared") {
		return fmt.Errorf("cloudflared was installed but isn't on the PATH")
	}
	return nil
}

// InstallTunnel installs cloudflared if needed and runs it as a service for the tunnel in token.
// replace swaps out a service that runs another tunnel.
func (s *System) InstallTunnel(ctx context.Context, token string, replace bool, w io.Writer) (TunnelStatus, error) {
	if len(token) > 4096 || !reTunnelTok.MatchString(token) {
		return TunnelStatus{}, fmt.Errorf("%w: that isn't a tunnel token", ErrInvalid)
	}
	want, ok := decodeTunnelToken(token)
	if !ok {
		return TunnelStatus{}, fmt.Errorf("%w: that isn't a tunnel token", ErrInvalid)
	}
	if err := s.InstallCloudflared(ctx, w); err != nil {
		return TunnelStatus{}, err
	}
	cur := s.TunnelStatus(ctx)
	if cur.Service {
		if cur.TunnelID != "" && strings.EqualFold(cur.TunnelID, want.T) && !replace {
			fmt.Fprintln(w, "cloudflared already runs this tunnel here; restarting it.")
			if r, err := s.run(ctx, Cmd{Name: "systemctl", Args: []string{"restart", "cloudflared"}, Stdout: w}); err != nil || r.Code != 0 {
				return cur, fmt.Errorf("restarting cloudflared failed: %s", lastLine(r.Stderr))
			}
			return s.waitActive(ctx), nil
		}
		if !replace {
			return cur, fmt.Errorf("%w: cloudflared here already runs another tunnel (%s). Replace it to switch", ErrConflict, orUnknown(cur.TunnelID))
		}
		fmt.Fprintln(w, "Removing the cloudflared service for tunnel "+orUnknown(cur.TunnelID)+".")
		if r, err := s.run(ctx, Cmd{Name: "cloudflared", Args: []string{"service", "uninstall"}, Stdout: w}); err != nil || r.Code != 0 {
			return cur, fmt.Errorf("removing the old cloudflared service failed: %s", lastLine(r.Stderr))
		}
	}
	fmt.Fprintln(w, "Installing the cloudflared service for tunnel "+want.T+".")
	if r, err := s.run(ctx, Cmd{Name: "cloudflared", Args: []string{"service", "install", token}, Stdout: w}); err != nil || r.Code != 0 {
		return TunnelStatus{}, fmt.Errorf("cloudflared service install failed: %s", lastLine(redact(r.Stderr, token)))
	}
	return s.waitActive(ctx), nil
}

func (s *System) waitActive(ctx context.Context) TunnelStatus {
	var st TunnelStatus
	for i := 0; i < 10; i++ {
		st = s.TunnelStatus(ctx)
		if st.Active {
			return st
		}
		select {
		case <-ctx.Done():
			return st
		case <-time.After(time.Second):
		}
	}
	return st
}

// UninstallTunnel stops and removes the cloudflared service (the package stays).
func (s *System) UninstallTunnel(ctx context.Context, w io.Writer) error {
	if !s.exists(cloudflaredUnit) {
		return nil
	}
	if r, err := s.run(ctx, Cmd{Name: "cloudflared", Args: []string{"service", "uninstall"}, Stdout: w}); err != nil || r.Code != 0 {
		return fmt.Errorf("cloudflared service uninstall failed: %s", lastLine(r.Stderr))
	}
	return nil
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func redact(s, secret string) string {
	if secret == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "[token]")
}
