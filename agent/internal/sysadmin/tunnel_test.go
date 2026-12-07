package sysadmin

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

const (
	tunA = "6ff42ae2-765d-4adf-8112-31c55c1551ef"
	tunB = "0b2f6d55-0000-4c1e-9a4e-7d1f00000002"
)

func tok(tunnel string) string {
	return base64.StdEncoding.EncodeToString([]byte(`{"a":"acc123","t":"` + tunnel + `","s":"c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0"}`))
}

func TestInstallTunnelOnApt(t *testing.T) {
	f := newOS("apt-get", "systemctl")
	s := f.sys()
	var fetched []string
	s.Fetch = func(_ context.Context, url string) ([]byte, error) {
		fetched = append(fetched, url)
		return bytes.Repeat([]byte{0x99}, 1200), nil
	}
	f.after = func(line string) {
		switch {
		case strings.HasPrefix(line, "apt-get -y -q install cloudflared"):
			f.progs["cloudflared"] = true
		case strings.HasPrefix(line, "cloudflared service install "):
			f.files[cloudflaredUnit] = "[Service]\nExecStart=/usr/bin/cloudflared --no-autoupdate tunnel run --token " + tok(tunA) + "\n"
		}
	}
	f.ans["cloudflared --version"] = answer{out: "cloudflared version 2026.11.0 (built 2026-11-01)\n"}
	var out bytes.Buffer
	st, err := s.InstallTunnel(context.Background(), tok(tunA), false, &out)
	if err != nil {
		t.Fatal(err)
	}
	if st.TunnelID != tunA || !st.Active || st.Version != "2026.11.0" || st.AccountID != "acc123" {
		t.Fatalf("status %+v", st)
	}
	if len(fetched) != 1 || fetched[0] != cfKeyURL {
		t.Fatalf("fetched %v", fetched)
	}
	if f.files[cfAptList] != cfAptLine || len(f.files[cfKeyPath]) != 1200 {
		t.Fatalf("repo not written: %q", f.files[cfAptList])
	}
	if !f.called("apt-get -q update -o Dir::Etc::sourcelist=" + cfAptList) {
		t.Fatalf("calls %v", f.calls)
	}
	if strings.Contains(out.String(), "c2VjcmV0") {
		t.Fatal("token in output")
	}
}

func TestInstallTunnelConflictsAndReplace(t *testing.T) {
	f := newOS("cloudflared", "systemctl")
	f.files[cloudflaredUnit] = "ExecStart=/usr/bin/cloudflared tunnel run --token " + tok(tunB) + "\n"
	s := f.sys()
	_, err := s.InstallTunnel(context.Background(), tok(tunA), false, &bytes.Buffer{})
	if !errors.Is(err, ErrConflict) || !strings.Contains(err.Error(), tunB) {
		t.Fatalf("want conflict, got %v", err)
	}
	if f.called("cloudflared service") {
		t.Fatal("touched the service on conflict")
	}

	f.after = func(line string) {
		switch {
		case line == "cloudflared service uninstall":
			delete(f.files, cloudflaredUnit)
		case strings.HasPrefix(line, "cloudflared service install "):
			f.files[cloudflaredUnit] = "ExecStart=/usr/bin/cloudflared tunnel run --token " + tok(tunA) + "\n"
		}
	}
	st, err := s.InstallTunnel(context.Background(), tok(tunA), true, &bytes.Buffer{})
	if err != nil || st.TunnelID != tunA {
		t.Fatalf("replace: %v %+v", err, st)
	}
	if !f.called("cloudflared service uninstall") {
		t.Fatal("old service not removed")
	}
}

func TestInstallSameTunnelRestarts(t *testing.T) {
	f := newOS("cloudflared", "systemctl")
	f.files[cloudflaredUnit] = "ExecStart=/usr/bin/cloudflared tunnel run --token " + tok(tunA) + "\n"
	st, err := f.sys().InstallTunnel(context.Background(), tok(tunA), false, &bytes.Buffer{})
	if err != nil || st.TunnelID != tunA || !f.called("systemctl restart cloudflared") || f.called("cloudflared service install") {
		t.Fatalf("%v %+v %v", err, st, f.calls)
	}
}

func TestTunnelStatusFromConfigAndBadTokens(t *testing.T) {
	f := newOS("cloudflared")
	f.files[cloudflaredConfig] = "tunnel: " + strings.ToUpper(tunB) + "\ncredentials-file: /root/.cloudflared/x.json\n"
	st := f.sys().TunnelStatus(context.Background())
	if st.TunnelID != tunB || st.Service || !st.Installed {
		t.Fatalf("%+v", st)
	}
	for _, bad := range []string{"", "short", "x; rm -rf /" + strings.Repeat("a", 50), base64.StdEncoding.EncodeToString([]byte(`{"a":"x","t":"not-a-uuid","s":"y"}`))} {
		if _, err := f.sys().InstallTunnel(context.Background(), bad, false, &bytes.Buffer{}); !errors.Is(err, ErrInvalid) {
			t.Errorf("accepted %q: %v", bad, err)
		}
	}
}

func TestInstallCloudflaredNeedsAPackageManager(t *testing.T) {
	f := newOS("systemctl")
	if err := f.sys().InstallCloudflared(context.Background(), &bytes.Buffer{}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("got %v", err)
	}
}
