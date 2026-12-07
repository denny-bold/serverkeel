// Command fleet-release builds and signs agent release manifests.
//
//	fleet-release manifest -dir bin -version 1.2.3 [-released 2026-11-26]
//	fleet-release sign     -dir bin -key license/php/keys/license_secret.key
//	                       (or FLEET_SIGNING_KEY_B64 = base64 of the 64-byte key, for CI)
//	fleet-release verify   -dir bin -pubkey <b64url>
//	fleet-release catalog  -dir catalog -out dist/catalog [-key ...] [-version 2026.11.27]
//	                       validates every app, writes catalog.json + catalog.sig
//	fleet-release catalog  -dir catalog -out dist -unsigned
//	                       catalog.json with empty signatures, for the vendor portal to sign
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/denny-bold/fleet-console/protocol/catalog"
	"github.com/denny-bold/fleet-console/protocol/release"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: fleet-release manifest|sign|verify [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "manifest":
		err = cmdManifest(os.Args[2:])
	case "sign":
		err = cmdSign(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	case "catalog":
		err = cmdCatalog(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fleet-release:", err)
		os.Exit(1)
	}
}

func cmdManifest(args []string) error {
	fs := flag.NewFlagSet("manifest", flag.ExitOnError)
	dir := fs.String("dir", "bin", "directory with fleet-agent-linux-* binaries")
	version := fs.String("version", "", "release version, semver without v")
	released := fs.String("released", time.Now().UTC().Format("2006-01-02"), "release date YYYY-MM-DD")
	_ = fs.Parse(args)
	m, err := release.Build(*dir, strings.TrimPrefix(*version, "v"), *released)
	if err != nil {
		return err
	}
	b, err := m.Marshal()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*dir, "manifest.json"), b, 0o644); err != nil {
		return err
	}
	fmt.Printf("manifest.json: %s, %d files\n", m.Version, len(m.Files))
	return nil
}

func loadKey(keyPath string) (ed25519.PrivateKey, error) {
	var key []byte
	var err error
	if b64 := os.Getenv("FLEET_SIGNING_KEY_B64"); b64 != "" {
		key, err = base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	} else if keyPath != "" {
		key, err = os.ReadFile(keyPath)
	} else {
		return nil, errors.New("need -key or FLEET_SIGNING_KEY_B64")
	}
	if err != nil {
		return nil, err
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("signing key must be %d bytes, got %d", ed25519.PrivateKeySize, len(key))
	}
	return ed25519.PrivateKey(key), nil
}

func cmdCatalog(args []string) error {
	fs := flag.NewFlagSet("catalog", flag.ExitOnError)
	dir := fs.String("dir", "catalog", "catalog source (apps/<id>/app.yaml + compose.yml)")
	out := fs.String("out", "dist/catalog", "output directory")
	keyPath := fs.String("key", "", "raw 64-byte ed25519 secret key file; without a key only validates")
	version := fs.String("version", time.Now().UTC().Format("2006.01.02"), "catalog version")
	unsigned := fs.Bool("unsigned", false, "write catalog.json without signatures (the vendor portal signs it)")
	_ = fs.Parse(args)
	if *unsigned {
		c, raw, _, err := catalog.Build(*dir, *version, nil)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(*out, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*out, "catalog.json"), raw, 0o644); err != nil {
			return err
		}
		fmt.Printf("catalog %s: %d apps, unsigned, in %s/catalog.json\n", c.Version, len(c.Apps), *out)
		return nil
	}
	var key ed25519.PrivateKey
	if *keyPath != "" || os.Getenv("FLEET_SIGNING_KEY_B64") != "" {
		k, err := loadKey(*keyPath)
		if err != nil {
			return err
		}
		key = k
	}
	c, raw, sig, err := catalog.Build(*dir, *version, key)
	if err != nil {
		return err
	}
	if key == nil {
		fmt.Printf("catalog OK: %d apps (not signed: no key)\n", len(c.Apps))
		return nil
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "catalog.json"), raw, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "catalog.sig"), []byte(sig), 0o644); err != nil {
		return err
	}
	fmt.Printf("catalog %s: %d apps signed into %s\n", c.Version, len(c.Apps), *out)
	return nil
}

func cmdSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	dir := fs.String("dir", "bin", "release directory")
	keyPath := fs.String("key", "", "raw 64-byte ed25519 secret key file (from keygen.php)")
	_ = fs.Parse(args)

	key, err := loadKey(*keyPath)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(filepath.Join(*dir, "manifest.json"))
	if err != nil {
		return err
	}
	sig := release.Sign(key, raw)
	if err := os.WriteFile(filepath.Join(*dir, "manifest.sig"), []byte(sig), 0o644); err != nil {
		return err
	}
	pub := key.Public().(ed25519.PublicKey)
	fmt.Println("manifest.sig written; signer public key:", base64.RawURLEncoding.EncodeToString(pub))
	return nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	dir := fs.String("dir", "bin", "release directory")
	pubB64 := fs.String("pubkey", os.Getenv("LICENSE_PUBKEY"), "vendor public key, base64url")
	_ = fs.Parse(args)
	pub, err := base64.RawURLEncoding.DecodeString(*pubB64)
	if err != nil {
		return err
	}
	m, err := release.VerifyDir(ed25519.PublicKey(pub), *dir)
	if err != nil {
		return err
	}
	fmt.Printf("OK — fleet-agent %s (%s), %d files verified\n", m.Version, m.Released, len(m.Files))
	return nil
}
