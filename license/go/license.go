// Package license verifies Fleet Console offline license keys inside the Go
// agent. Keys are issued by the PHP license server; the format is identical:
//
//	base64url(payloadJSON) "." base64url(ed25519Signature)
//
// The agent embeds only the public key — verification is fully offline.
// Standard library only (crypto/ed25519 + a small HKDF over crypto/hmac).
package license

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// ErrInvalid is returned for any malformed, tampered or badly-signed key.
var ErrInvalid = errors.New("invalid_license")

// Claims is the decoded license payload. Unknown fields are ignored.
type Claims struct {
	LID          string   `json:"lid"`
	Customer     string   `json:"customer"`
	Tier         string   `json:"tier"`
	MaxServers   int      `json:"max_servers"`
	Modules      []string `json:"modules"`
	Issued       string   `json:"issued"`
	Expires      *string  `json:"expires"`       // null => perpetual
	UpdatesUntil *string  `json:"updates_until"` // null => no cap
}

// Verified holds the decoded claims and the raw signature bytes. The signature
// is the HKDF salt used by DeriveSecret, so a swapped license changes every
// derived secret.
type Verified struct {
	Claims    Claims
	Signature []byte
}

// Verify checks a license against the embedded 32-byte ed25519 public key.
func Verify(licenseKey string, publicKey ed25519.PublicKey) (*Verified, error) {
	parts := strings.Split(licenseKey, ".")
	if len(parts) != 2 {
		return nil, ErrInvalid
	}
	payload, err := b64urlDecode(parts[0])
	if err != nil {
		return nil, ErrInvalid
	}
	sig, err := b64urlDecode(parts[1])
	if err != nil {
		return nil, ErrInvalid
	}
	if len(publicKey) != ed25519.PublicKeySize || !ed25519.Verify(publicKey, payload, sig) {
		return nil, ErrInvalid
	}
	var c Claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, ErrInvalid
	}
	return &Verified{Claims: c, Signature: sig}, nil
}

// Status returns "active", "grace" or "expired" — and NEVER a value that should
// stop monitoring. Perpetual licenses are always active. Callers may only block
// new-server enrollment and updates once "expired".
func Status(c Claims, graceDays int, now time.Time) string {
	if c.Expires == nil || *c.Expires == "" {
		return "active"
	}
	exp, err := time.Parse("2006-01-02", *c.Expires)
	if err != nil {
		return "active" // unreadable date => fail open, never lock out
	}
	exp = exp.Add(24*time.Hour - time.Second) // end of that day
	switch {
	case !now.After(exp):
		return "active"
	case !now.After(exp.Add(time.Duration(graceDays) * 24 * time.Hour)):
		return "grace"
	default:
		return "expired"
	}
}

// UpdatesAllowed reports whether a build released on releaseDate (YYYY-MM-DD)
// falls within the license's update window.
func UpdatesAllowed(c Claims, releaseDate string) bool {
	if c.UpdatesUntil == nil || *c.UpdatesUntil == "" {
		return true
	}
	until, err1 := time.Parse("2006-01-02", *c.UpdatesUntil)
	rel, err2 := time.Parse("2006-01-02", releaseDate)
	return err1 == nil && err2 == nil && !rel.After(until)
}

// DeriveSecret reproduces License::deriveSecret() from the PHP side:
// HKDF-SHA256 with ikm=installSecret, salt=licenseSig, info, length 32.
// A removed or forged license yields a different secret, breaking enrollment
// and the vault.
func DeriveSecret(installSecret, licenseSig []byte, info string) []byte {
	return hkdfSHA256(installSecret, licenseSig, []byte(info), 32)
}

// hkdfSHA256 is RFC 5869 extract-then-expand, kept tiny so the agent has no
// external deps.
func hkdfSHA256(ikm, salt, info []byte, length int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	ext := hmac.New(sha256.New, salt)
	ext.Write(ikm)
	prk := ext.Sum(nil)

	var out, t []byte
	for i := byte(1); len(out) < length; i++ {
		h := hmac.New(sha256.New, prk)
		h.Write(t)
		h.Write(info)
		h.Write([]byte{i})
		t = h.Sum(nil)
		out = append(out, t...)
	}
	return out[:length]
}

func b64urlDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}
