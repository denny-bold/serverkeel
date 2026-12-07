// Package identity persists the agent's enrolled identity: agent id, ed25519
// private key and the panel license it enrolled against.
package identity

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

const fileName = "identity.json"

var ErrNotEnrolled = errors.New("agent is not enrolled")

type Identity struct {
	AgentID    string             `json:"agent_id"`
	PrivateKey ed25519.PrivateKey `json:"private_key"` // base64 (std) via encoding/json
	Gateway    string             `json:"gateway"`
	LicenseKey string             `json:"license_key"`
	EnrolledAt time.Time          `json:"enrolled_at"`
}

func Path(stateDir string) string { return filepath.Join(stateDir, fileName) }

func Load(stateDir string) (*Identity, error) {
	b, err := os.ReadFile(Path(stateDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, err
	}
	var id Identity
	if err := json.Unmarshal(b, &id); err != nil {
		return nil, err
	}
	if id.AgentID == "" || len(id.PrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("identity file is corrupt")
	}
	return &id, nil
}

// Save writes identity.json atomically, 0600, in a 0700 directory.
func Save(stateDir string, id *Identity) error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(id, "", "  ")
	if err != nil {
		return err
	}
	tmp := Path(stateDir) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, Path(stateDir))
}
