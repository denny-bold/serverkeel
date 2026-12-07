//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDropIns(t *testing.T) {
	root := t.TempDir()
	read := func(name string) string {
		b, _ := os.ReadFile(filepath.Join(root, dropInDir, name))
		return string(b)
	}
	if changed, err := writeDropIns(root); err != nil || !changed {
		t.Fatalf("first write: changed=%v err=%v", changed, err)
	}
	if read("packages.conf") != pkgDropIn || read("proxmox.conf") != "" {
		t.Fatal("a server that isn't Proxmox gets only packages.conf")
	}
	if changed, _ := writeDropIns(root); changed {
		t.Fatal("second write should change nothing (no restart loop)")
	}
	if err := os.MkdirAll(filepath.Join(root, "etc/pve"), 0o755); err != nil {
		t.Fatal(err)
	}
	if changed, err := writeDropIns(root); err != nil || !changed || read("proxmox.conf") != pveDropIn {
		t.Fatalf("Proxmox host: changed=%v err=%v", changed, err)
	}
	if changed, _ := writeDropIns(root); changed {
		t.Fatal("no restart loop on Proxmox either")
	}
}

// The installer writes the same drop-in for new installs.
func TestInstallerDropInMatches(t *testing.T) {
	b, err := os.ReadFile("../../../panel/resources/fleet/install.sh")
	if err != nil {
		t.Skip("installer not in this checkout")
	}
	s := string(b)
	start := strings.Index(s, "<<'DROPIN'\n")
	end := strings.Index(s, "\nDROPIN\n")
	if start < 0 || end < start {
		t.Fatal("installer has no Proxmox drop-in")
	}
	if got := s[start+len("<<'DROPIN'\n") : end+1]; got != pveDropIn {
		t.Fatalf("installer drop-in differs:\n%s\nagent:\n%s", got, pveDropIn)
	}
}
