// Command devgateway runs the in-memory dev gateway so you can enroll and
// drive a real agent locally. Not for production.
//
//	devgateway -license "$LICENSE" -pubkey "$PUBKEY" -install-hex "$INSTALL_HEX"
//
// It prints a fresh enrollment token on start, sends every online agent a
// "ping" and a "sysinfo" every 30s, and logs heartbeats and results.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/devgateway"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:7443", "listen address (plaintext gRPC)")
	lic := flag.String("license", os.Getenv("LICENSE"), "panel license key")
	pub := flag.String("pubkey", os.Getenv("PUBKEY"), "license public key, base64url")
	inst := flag.String("install-hex", os.Getenv("INSTALL_HEX"), "install secret, hex")
	hb := flag.Uint("heartbeat", 15, "heartbeat interval seconds")
	debug := flag.Bool("debug", false, "log every heartbeat")
	flag.Parse()

	level := slog.LevelInfo
	if *debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	pk, err := base64.RawURLEncoding.DecodeString(*pub)
	fatal(err, "pubkey")
	install, err := hex.DecodeString(*inst)
	fatal(err, "install-hex")

	g, err := devgateway.New(devgateway.Options{
		LicenseKey: *lic, LicensePubKey: ed25519.PublicKey(pk), InstallSecret: install,
		HeartbeatIntervalS: uint32(*hb), Log: log,
	})
	fatal(err, "license")

	tok, err := g.MintToken(time.Hour)
	fatal(err, "mint")
	fmt.Printf("\nenroll token (1h, single use):\n  %s\n\n", tok)
	fmt.Printf("  FLEET_ENROLL_TOKEN=%s fleet-agent enroll --dev --insecure --gateway %s --config ./agent.yaml --state-dir ./state\n\n", tok, *listen)

	go func() { // drain events so logging stays the only consumer
		for range g.Events {
		}
	}()
	go func() {
		n := 0
		for range time.Tick(30 * time.Second) {
			for _, id := range g.Online() {
				for _, kind := range []string{"ping", "sysinfo"} {
					n++
					_ = g.Send(id, &fleetv1.PanelMessage{Body: &fleetv1.PanelMessage_Command{
						Command: &fleetv1.Command{Id: "c" + strconv.Itoa(n), Kind: kind},
					}})
				}
			}
		}
	}()

	ln, err := net.Listen("tcp", *listen)
	fatal(err, "listen")
	log.Info("devgateway listening", "addr", *listen)
	fatal(g.Server().Serve(ln), "serve")
}

func fatal(err error, what string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "devgateway: %s: %v\n", what, err)
		os.Exit(1)
	}
}
