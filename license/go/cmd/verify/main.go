// Command verify checks a license key and reproduces the derived enroll
// secret, so we can prove the Go agent agrees with the PHP license server.
//
//	LICENSE=... PUBKEY=... INSTALL_HEX=... go run ./cmd/verify
package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"time"

	"github.com/denny-bold/fleet-console/license"
)

func main() {
	pub, err := base64.RawURLEncoding.DecodeString(os.Getenv("PUBKEY"))
	must(err)
	install, err := hex.DecodeString(os.Getenv("INSTALL_HEX"))
	must(err)

	v, err := license.Verify(os.Getenv("LICENSE"), pub)
	if err != nil {
		fmt.Println("verify: FAILED —", err)
		os.Exit(1)
	}
	fmt.Printf("verify ok — customer: %s, tier: %s, servers: %d\n",
		v.Claims.Customer, v.Claims.Tier, v.Claims.MaxServers)
	fmt.Println("status:", license.Status(v.Claims, 14, time.Now()))

	secret := license.DeriveSecret(install, v.Signature, "fleet-agent-enroll")
	fmt.Println("enroll_secret:", hex.EncodeToString(secret))
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
