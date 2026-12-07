package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/buildinfo"
	"github.com/denny-bold/fleet-console/agent/internal/config"
	"github.com/denny-bold/fleet-console/agent/internal/identity"
	"github.com/denny-bold/fleet-console/agent/internal/sysinfo"
	"github.com/denny-bold/fleet-console/license"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// ErrNoLicenseKey means this binary has no embedded license public key and
// dev_mode is off — i.e. somebody built it without `make release`.
var ErrNoLicenseKey = errors.New("this build has no embedded license public key (use a release build, or dev_mode for testing)")

// Enroll registers this host with the gateway using a one-time token, verifies
// the panel's license against the key compiled into the binary, and persists
// the identity. It refuses to overwrite an existing identity unless force.
func Enroll(ctx context.Context, cfg config.Config, token string, force bool, log *slog.Logger) (*identity.Identity, error) {
	if !force {
		if _, err := identity.Load(cfg.StateDir); err == nil {
			return nil, fmt.Errorf("already enrolled (%s); use --force to re-enroll", identity.Path(cfg.StateDir))
		}
	}
	pubKey, err := embeddedPubKey(cfg)
	if err != nil {
		return nil, err
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	conn, err := dial(cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	h := sysinfo.ReadHost()
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := fleetv1.NewAgentGatewayClient(conn).Enroll(cctx, &fleetv1.EnrollRequest{
		Token:          token,
		AgentPublicKey: pub,
		AgentVersion:   buildinfo.Version,
		Host: &fleetv1.HostInfo{
			Hostname: h.Hostname, Os: h.OS, Arch: h.Arch,
			OsPretty: h.OSPretty, Kernel: h.Kernel, MachineId: h.MachineID,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("enroll rpc: %w", err)
	}
	if resp.GetAgentId() == "" {
		return nil, errors.New("gateway returned empty agent_id")
	}

	// The agent won't work for a panel whose license doesn't verify against
	// the vendor key baked into this binary.
	if pubKey != nil {
		v, err := license.Verify(resp.GetLicenseKey(), pubKey)
		if err != nil {
			return nil, fmt.Errorf("panel license rejected: %w", err)
		}
		log.Info("panel license verified",
			"customer", v.Claims.Customer, "tier", v.Claims.Tier,
			"status", license.Status(v.Claims, 14, time.Now()))
	} else {
		log.Warn("dev_mode: skipping panel license verification (no embedded key)")
	}

	id := &identity.Identity{
		AgentID:    resp.GetAgentId(),
		PrivateKey: priv,
		Gateway:    cfg.Gateway,
		LicenseKey: resp.GetLicenseKey(),
		EnrolledAt: time.Now().UTC(),
	}
	if err := identity.Save(cfg.StateDir, id); err != nil {
		return nil, fmt.Errorf("save identity: %w", err)
	}
	return id, nil
}

// embeddedPubKey returns the license key compiled into the binary; nil (no
// error) only in dev_mode.
func embeddedPubKey(cfg config.Config) (ed25519.PublicKey, error) {
	if buildinfo.LicensePubKey == "" {
		if cfg.DevMode {
			return nil, nil
		}
		return nil, ErrNoLicenseKey
	}
	b, err := base64.RawURLEncoding.DecodeString(buildinfo.LicensePubKey)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("embedded license public key is malformed")
	}
	return ed25519.PublicKey(b), nil
}
