package caddy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// CheckResult is one probe of one site.
type CheckResult struct {
	ServerID     string
	Host         string
	At           time.Time
	OK           bool
	Status       int
	Latency      time.Duration
	Error        string
	CertNotAfter time.Time
	CertIssuer   string
	CertTrusted  bool
}

// target is where the probe connects: the server itself, not DNS.
func target(srv *Server, site Site) (string, bool) {
	port := site.Port
	if port == 0 {
		port = 443
	}
	if srv.Kind == "docker" {
		if len(srv.Addrs) > 0 {
			return net.JoinHostPort(srv.Addrs[0], strconv.Itoa(int(port))), true
		}
		if hp, ok := srv.Ports[port]; ok {
			return net.JoinHostPort("127.0.0.1", strconv.Itoa(int(hp))), true
		}
		return "", false
	}
	ip := site.ListenIP
	if ip == "" || ip == "0.0.0.0" || ip == "::" {
		ip = "127.0.0.1"
	}
	return net.JoinHostPort(ip, strconv.Itoa(int(port))), true
}

// Check connects to the server with the site's name (SNI + Host header),
// reads the certificate it presents and the status of GET /. Redirects are
// not followed: a 301/302 means the site answers.
func Check(ctx context.Context, srv *Server, site Site, timeout time.Duration) CheckResult {
	r := CheckResult{ServerID: srv.ID, Host: site.Host, At: time.Now()}
	addr, ok := target(srv, site)
	if !ok {
		r.Error = "no_address"
		return r
	}
	name := site.Host
	if strings.HasPrefix(name, ":") {
		name = "localhost"
	}
	useTLS := site.TLS != "off"
	scheme := "http"
	if useTLS {
		scheme = "https"
	}

	var peer []*x509.Certificate
	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		Proxy:                 nil, // never through the host's HTTP proxy
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: timeout,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{
			ServerName:         name,
			InsecureSkipVerify: true, // verified below, so internal-CA sites still get checked
			VerifyConnection: func(cs tls.ConnectionState) error {
				peer = cs.PeerCertificates
				return nil
			},
		},
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+name+"/", nil)
	req.Header.Set("User-Agent", "fleet-agent site check")
	start := time.Now()
	resp, err := client.Do(req)
	r.Latency = time.Since(start)
	if len(peer) > 0 {
		leaf := peer[0]
		r.CertNotAfter = leaf.NotAfter
		r.CertIssuer = issuerName(leaf)
		r.CertTrusted = trusted(peer, name)
	}
	if err != nil {
		r.Error = classify(err)
		return r
	}
	resp.Body.Close()
	r.Status = resp.StatusCode
	r.OK = resp.StatusCode < 500
	if !r.OK {
		r.Error = "http_" + strconv.Itoa(resp.StatusCode)
	}
	return r
}

func issuerName(c *x509.Certificate) string {
	if len(c.Issuer.Organization) > 0 {
		if c.Issuer.CommonName != "" && c.Issuer.CommonName != c.Issuer.Organization[0] {
			return c.Issuer.Organization[0] + " " + c.Issuer.CommonName
		}
		return c.Issuer.Organization[0]
	}
	return c.Issuer.CommonName
}

func trusted(chain []*x509.Certificate, name string) bool {
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{DNSName: name, Intermediates: inter})
	return err == nil
}

func classify(err error) string {
	var nerr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &nerr) && nerr.Timeout():
		return "timeout"
	case errors.Is(err, os.ErrDeadlineExceeded):
		return "timeout"
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "connection refused"):
		return "connection_refused"
	case strings.Contains(s, "tls:"), strings.Contains(s, "handshake"):
		return "tls_failed"
	case strings.Contains(s, "no such host"):
		return "dns_failed"
	}
	return "connect_failed"
}
