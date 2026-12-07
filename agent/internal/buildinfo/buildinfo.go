// Package buildinfo carries values stamped in at link time by the Makefile:
//
//	-ldflags "-X .../buildinfo.Version=1.2.3 -X .../buildinfo.LicensePubKey=<b64url>"
package buildinfo

var (
	// Version of this agent build.
	Version = "dev"
	// LicensePubKey is the base64url ed25519 public key that verifies panel
	// licenses. Empty in dev builds; release builds refuse to be empty.
	LicensePubKey = ""
)
