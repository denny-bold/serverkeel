package stack

import (
	"context"
	"fmt"
	"io"
	"runtime"
)

// PrepareArgs readies a fresh server for apps from Git: Git, Docker Engine
// with the compose plugin, and Caddy as the host's web server. Every step is
// skipped when it's already there, so it's safe to repeat.
type PrepareArgs struct {
	Docker bool
	Caddy  bool
}

// Prepare installs what PrepareArgs asks for (and Git, always).
func (s *Stack) Prepare(ctx context.Context, a PrepareArgs, out io.Writer) error {
	o := s.osRelease()
	if !supported(o) {
		return fmt.Errorf("%w: preparing runs on Debian 12/13 and Ubuntu 22.04/24.04/26.04 (this is %s)", ErrUnsupported, orUnknown(o.Pretty))
	}
	step(out, "Preparing %s", orUnknown(o.Pretty))
	if err := s.apt(ctx, out, "update"); err != nil {
		return err
	}
	if err := s.apt(ctx, out, "install", "-y", "--no-install-recommends", "ca-certificates", "curl", "gnupg", "git"); err != nil {
		return err
	}
	if a.Docker {
		if err := s.installDocker(ctx, o, out); err != nil {
			return err
		}
	}
	if a.Caddy {
		if err := s.installCaddy(ctx, o, out); err != nil {
			return err
		}
	}
	step(out, "Ready")
	return nil
}

func (s *Stack) hasDocker(ctx context.Context) bool {
	if _, err := s.quiet(ctx, "docker", "version", "--format", "{{.Server.Version}}"); err != nil {
		return false
	}
	_, err := s.quiet(ctx, "docker", "compose", "version")
	return err == nil
}

// installDocker uses Docker's own apt repository (signed), with the
// distribution's packages as the fallback.
func (s *Stack) installDocker(ctx context.Context, o OS, out io.Writer) error {
	if s.hasDocker(ctx) {
		step(out, "Docker is already installed")
		return nil
	}
	step(out, "Installing Docker")
	arch := map[string]string{"amd64": "amd64", "arm64": "arm64"}[runtime.GOARCH]
	if arch == "" {
		arch = runtime.GOARCH
	}
	err := s.addRepo(ctx, "docker", "https://download.docker.com/linux/"+o.ID+"/gpg", true,
		"deb [arch="+arch+" signed-by={keyring}] https://download.docker.com/linux/"+o.ID+" "+o.Codename+" stable", out)
	if err == nil {
		err = s.apt(ctx, out, "install", "-y", "docker-ce", "docker-ce-cli", "containerd.io", "docker-buildx-plugin", "docker-compose-plugin")
	}
	if err != nil {
		fmt.Fprintln(out, "Docker's own repository didn't work; using the distribution's packages:", err)
		compose := "docker-compose-v2"
		if !s.hasCandidate(ctx, compose) {
			compose = "docker-compose"
		}
		if err := s.apt(ctx, out, "install", "-y", "docker.io", compose); err != nil {
			return err
		}
	}
	_ = s.sh(ctx, out, "systemctl", "enable", "--now", "docker")
	if !s.hasDocker(ctx) {
		return fmt.Errorf("Docker is installed but doesn't answer (in a Proxmox container it needs the nesting and keyctl features)")
	}
	return nil
}
