package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestBuildSignVerifyTamper(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"fleet-agent-linux-amd64", "fleet-agent-linux-arm64", "README"} {
		_ = os.WriteFile(filepath.Join(dir, n), []byte("bin:"+n), 0o755)
	}
	m, err := Build(dir, "1.2.3", "2026-11-26")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != 2 {
		t.Fatalf("files: %+v", m.Files)
	}
	raw, _ := m.Marshal()
	_ = os.WriteFile(filepath.Join(dir, "manifest.json"), raw, 0o644)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_ = os.WriteFile(filepath.Join(dir, "manifest.sig"), []byte(Sign(priv, raw)), 0o644)

	if _, err := VerifyDir(pub, dir); err != nil {
		t.Fatalf("verify: %v", err)
	}

	// A license-style signature over the raw bytes (no context) must not verify.
	plain := ed25519.Sign(priv, raw)
	if Verify(pub, raw, string(plain)) == nil {
		t.Fatal("context-free signature accepted")
	}

	// Swapped binary.
	_ = os.WriteFile(filepath.Join(dir, "fleet-agent-linux-arm64"), []byte("evil"), 0o755)
	if _, err := VerifyDir(pub, dir); err == nil {
		t.Fatal("tampered binary accepted")
	}

	if _, err := Build(dir, "v1", ""); err == nil {
		t.Fatal("bad version accepted")
	}
}

func TestBuildWindows(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"fleet-agent-linux-amd64", "fleet-agent-windows-amd64.exe", "fleet-agent-windows-amd64", "fleet-agent-linux-amd64.exe"} {
		_ = os.WriteFile(filepath.Join(dir, n), []byte("bin:"+n), 0o755)
	}
	m, err := Build(dir, "1.2.3", "2026-11-26")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != 2 || m.Files[1].OS != "windows" || m.Files[1].Arch != "amd64" || m.Files[1].Name != "fleet-agent-windows-amd64.exe" || m.Files[0].OS != "linux" {
		t.Fatalf("files: %+v", m.Files)
	}
}
