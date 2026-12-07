// Package release defines the signed agent release manifest. The vendor signs
// manifest.json with the same ed25519 key that signs licenses, but over a
// domain-separated message so a manifest can never be passed off as a license
// (or vice versa):
//
//	signature = ed25519.Sign(vendorKey, "fleet-release-v1\n" + manifestBytes)
//	manifest.sig = base64url(signature)   (no padding, no newline)
//
// The panel verifies this (PHP sodium) before it will serve a release, and
// pins each binary's sha256 into the install script it hands out.
package release

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const SignContext = "fleet-release-v1\n"

type File struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type Manifest struct {
	Product  string `json:"product"`  // "fleet-agent"
	Version  string `json:"version"`  // semver without "v"
	Released string `json:"released"` // YYYY-MM-DD, checked against license updates_until
	Files    []File `json:"files"`
}

var (
	versionRe = regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`)
	nameRe    = regexp.MustCompile(`^fleet-agent-(?:(linux)-(amd64|arm64|armv7)|(windows)-(amd64|arm64)\.exe)$`)
)

// Build hashes every fleet-agent-<os>-<arch> binary in dir into a manifest
// (fleet-agent-linux-amd64, fleet-agent-windows-amd64.exe, ...).
func Build(dir, version, released string) (*Manifest, error) {
	if !versionRe.MatchString(version) {
		return nil, fmt.Errorf("version %q is not semver (e.g. 1.2.3)", version)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	m := &Manifest{Product: "fleet-agent", Version: version, Released: released}
	for _, e := range entries {
		mm := nameRe.FindStringSubmatch(e.Name())
		if mm == nil || e.IsDir() {
			continue
		}
		sum, size, err := HashFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		goos, arch := mm[1], mm[2]
		if goos == "" {
			goos, arch = mm[3], mm[4]
		}
		m.Files = append(m.Files, File{OS: goos, Arch: arch, Name: e.Name(), SHA256: sum, Size: size})
	}
	if len(m.Files) == 0 {
		return nil, errors.New("no fleet-agent-linux-* binaries found")
	}
	return m, nil
}

func (m *Manifest) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func Sign(priv ed25519.PrivateKey, manifest []byte) string {
	return base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, append([]byte(SignContext), manifest...)))
}

func Verify(pub ed25519.PublicKey, manifest []byte, sigB64 string) error {
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil || len(pub) != ed25519.PublicKeySize ||
		!ed25519.Verify(pub, append([]byte(SignContext), manifest...), sig) {
		return errors.New("release signature invalid")
	}
	return nil
}

// VerifyDir checks manifest.sig and every listed file's size and hash.
func VerifyDir(pub ed25519.PublicKey, dir string) (*Manifest, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, err
	}
	sig, err := os.ReadFile(filepath.Join(dir, "manifest.sig"))
	if err != nil {
		return nil, err
	}
	if err := Verify(pub, raw, string(sig)); err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	for _, f := range m.Files {
		sum, size, err := HashFile(filepath.Join(dir, f.Name))
		if err != nil {
			return nil, err
		}
		if sum != f.SHA256 || size != f.Size {
			return nil, fmt.Errorf("%s: hash/size mismatch", f.Name)
		}
	}
	return &m, nil
}

func HashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
