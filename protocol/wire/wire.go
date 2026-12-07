// Package wire holds the small pieces of the agent<->gateway protocol that both
// sides must agree on byte-for-byte: the enrollment token format and the
// signed Connect metadata. The PHP panel mints tokens with the same recipe
// (hash_hmac('sha256', ...)), so keep this file and agent.proto in sync.
package wire

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Connect metadata keys.
const (
	MDAgentID = "x-fleet-agent-id"
	MDTs      = "x-fleet-ts"
	MDNonce   = "x-fleet-nonce"
	MDSig     = "x-fleet-sig"

	// MaxClockSkew is how far x-fleet-ts may drift from the gateway clock.
	MaxClockSkew = 5 * time.Minute

	// EnrollInfo is the HKDF info string for the enrollment secret.
	EnrollInfo = "fleet-agent-enroll"

	// TerminalInfo is the HKDF info string for the terminal-token secret.
	TerminalInfo = "fleet-terminal"

	tokenPrefix = "fe1"
	tokenMACCtx = "fleet-enroll-token|"

	termPrefix = "ft1"
	termMACCtx = "fleet-terminal-token|"
)

var (
	ErrTokenInvalid = errors.New("enroll_token_invalid")
	ErrTokenExpired = errors.New("enroll_token_expired")
)

var b64 = base64.RawURLEncoding

// TokenPayload is the JSON body of an enrollment token.
type TokenPayload struct {
	TID string `json:"tid"` // token id; single-use, tracked by the gateway
	Exp int64  `json:"exp"` // unix seconds
}

// MintToken creates an enrollment token signed with the enrollment secret.
// Gateway/panel side only.
func MintToken(enrollSecret []byte, tid string, exp time.Time) (string, error) {
	body, err := json.Marshal(TokenPayload{TID: tid, Exp: exp.Unix()})
	if err != nil {
		return "", err
	}
	p := b64.EncodeToString(body)
	return tokenPrefix + "." + p + "." + b64.EncodeToString(tokenMAC(enrollSecret, p)), nil
}

// VerifyToken checks the MAC and expiry and returns the payload.
func VerifyToken(enrollSecret []byte, token string, now time.Time) (*TokenPayload, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != tokenPrefix {
		return nil, ErrTokenInvalid
	}
	mac, err := b64.DecodeString(parts[2])
	if err != nil || !hmac.Equal(mac, tokenMAC(enrollSecret, parts[1])) {
		return nil, ErrTokenInvalid
	}
	body, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, ErrTokenInvalid
	}
	var tp TokenPayload
	if err := json.Unmarshal(body, &tp); err != nil || tp.TID == "" {
		return nil, ErrTokenInvalid
	}
	if now.Unix() > tp.Exp {
		return nil, ErrTokenExpired
	}
	return &tp, nil
}

func tokenMAC(secret []byte, payloadB64 string) []byte {
	return mac(secret, tokenMACCtx, payloadB64)
}

func mac(secret []byte, ctx, payloadB64 string) []byte {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(ctx + payloadB64))
	return m.Sum(nil)
}

// TerminalToken lets one panel user open one shell on one server. The panel
// mints it (60 s, single use); the gateway checks it on the WebSocket upgrade.
type TerminalToken struct {
	ServerID int64  `json:"sid"`
	UserID   int64  `json:"uid"`
	User     string `json:"usr"` // display name for the audit trail
	JTI      string `json:"jti"` // single-use id
	Exp      int64  `json:"exp"`
	// Guest, when set, opens that Proxmox guest's console on the server
	// (a Proxmox host) instead of a shell. Signed with the rest of the link.
	Guest *TerminalGuest `json:"gst,omitempty"`
	// Container, when set, opens a shell inside that Docker container on the
	// server (docker exec) instead of a shell on the server.
	Container *TerminalContainer `json:"ctr,omitempty"`
	// Join, when set, attaches to someone else's live session (its
	// terminal_sessions id) instead of opening a new one: a shared terminal.
	// Invite is the invitation it was minted for; Write lets the guest type.
	Join   string `json:"join,omitempty"`
	Invite int64  `json:"inv,omitempty"`
	Write  bool   `json:"rw,omitempty"`
}

// TerminalGuest names the Proxmox guest whose console a terminal link opens.
type TerminalGuest struct {
	Kind string `json:"k"`  // "qemu" | "lxc"
	VMID int64  `json:"id"` // Proxmox VMID
}

// Valid reports whether the guest claim is well formed.
func (g *TerminalGuest) Valid() bool {
	return (g.Kind == "qemu" || g.Kind == "lxc") && g.VMID >= 1 && g.VMID <= 999999999
}

// TerminalContainer names the Docker container a terminal link opens a shell in.
type TerminalContainer struct {
	ID   string `json:"id"`          // container id or name
	User string `json:"u,omitempty"` // empty = the image's user
}

var (
	reContainer = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	reCUser     = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}(:[A-Za-z0-9_][A-Za-z0-9_.-]{0,31})?$`)
)

// Valid reports whether the container claim is well formed.
func (c *TerminalContainer) Valid() bool {
	return reContainer.MatchString(c.ID) && (c.User == "" || reCUser.MatchString(c.User))
}

// MintTerminalToken is used by tests; the panel mints with the same recipe.
func MintTerminalToken(secret []byte, t TerminalToken) (string, error) {
	body, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	p := b64.EncodeToString(body)
	return termPrefix + "." + p + "." + b64.EncodeToString(mac(secret, termMACCtx, p)), nil
}

func VerifyTerminalToken(secret []byte, token string, now time.Time) (*TerminalToken, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != termPrefix {
		return nil, ErrTokenInvalid
	}
	got, err := b64.DecodeString(parts[2])
	if err != nil || !hmac.Equal(got, mac(secret, termMACCtx, parts[1])) {
		return nil, ErrTokenInvalid
	}
	body, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, ErrTokenInvalid
	}
	var t TerminalToken
	if err := json.Unmarshal(body, &t); err != nil || t.ServerID == 0 || t.JTI == "" {
		return nil, ErrTokenInvalid
	}
	if t.Guest != nil && !t.Guest.Valid() {
		return nil, ErrTokenInvalid
	}
	if t.Container != nil && (!t.Container.Valid() || t.Guest != nil) {
		return nil, ErrTokenInvalid
	}
	if t.Join != "" && (t.Invite <= 0 || t.Guest != nil || t.Container != nil) {
		return nil, ErrTokenInvalid
	}
	if now.Unix() > t.Exp {
		return nil, ErrTokenExpired
	}
	return &t, nil
}

// ConnectMessage is the exact byte string the agent signs for Connect auth.
func ConnectMessage(agentID string, ts int64, nonce string) []byte {
	return []byte("fleet-connect|" + agentID + "|" + strconv.FormatInt(ts, 10) + "|" + nonce)
}

// SignConnect builds the four metadata values for a Connect call.
func SignConnect(agentID string, priv ed25519.PrivateKey, now time.Time) (map[string]string, error) {
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		return nil, err
	}
	nonce := b64.EncodeToString(nb)
	ts := now.Unix()
	sig := ed25519.Sign(priv, ConnectMessage(agentID, ts, nonce))
	return map[string]string{
		MDAgentID: agentID,
		MDTs:      strconv.FormatInt(ts, 10),
		MDNonce:   nonce,
		MDSig:     b64.EncodeToString(sig),
	}, nil
}

// VerifyConnect checks a Connect signature and clock skew. Replay protection
// (nonce cache) is the caller's job.
func VerifyConnect(pub ed25519.PublicKey, agentID, tsStr, nonce, sigB64 string, now time.Time) error {
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return errors.New("bad_ts")
	}
	skew := now.Sub(time.Unix(ts, 0))
	if skew > MaxClockSkew || skew < -MaxClockSkew {
		return errors.New("clock_skew")
	}
	sig, err := b64.DecodeString(sigB64)
	if err != nil || len(pub) != ed25519.PublicKeySize ||
		!ed25519.Verify(pub, ConnectMessage(agentID, ts, nonce), sig) {
		return errors.New("bad_signature")
	}
	return nil
}
