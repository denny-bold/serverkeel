package agent

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"

	"github.com/denny-bold/fleet-console/agent/internal/config"
)

// dial opens a lazy gRPC client connection to the gateway. TLS 1.2+ by
// default; plaintext only with insecure+dev_mode (enforced by config).
func dial(cfg config.Config) (*grpc.ClientConn, error) { return dialAddr(cfg, cfg.Gateway) }

// dialAddr is dial for one of the console's addresses.
func dialAddr(cfg config.Config, addr string) (*grpc.ClientConn, error) {
	var creds credentials.TransportCredentials
	if cfg.Insecure {
		creds = insecure.NewCredentials()
	} else {
		tc := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: cfg.ServerName}
		if cfg.CAFile != "" {
			pem, err := os.ReadFile(cfg.CAFile)
			if err != nil {
				return nil, fmt.Errorf("read ca_file: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("ca_file has no certificates")
			}
			tc.RootCAs = pool
		}
		creds = credentials.NewTLS(tc)
	}
	return grpc.NewClient(addr,
		grpc.WithTransportCredentials(creds),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                30 * time.Second, // ping idle connections (NAT tables)
			Timeout:             10 * time.Second,
			PermitWithoutStream: true,
		}),
	)
}
