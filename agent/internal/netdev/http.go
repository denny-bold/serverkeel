package netdev

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ErrPinMismatch means the device answered with a different certificate
// than the one the console pinned.
var ErrPinMismatch = errors.New("the device's certificate changed since it was added; if that's expected (new certificate, device replaced), reset the pinned certificate in the console")

type api struct {
	t      Target
	base   string
	client *http.Client
	head   func(*http.Request)

	mu sync.Mutex
	fp string
}

const maxBody = 32 << 20

func newAPI(t Target, defPort int, prefix string, head func(*http.Request)) *api {
	a := &api{t: t, head: head}
	scheme := t.Scheme
	if scheme == "" {
		scheme = "https"
	}
	if scheme == "http" && defPort == 443 {
		defPort = 80
	}
	u := url.URL{Scheme: scheme, Host: t.addr(defPort), Path: prefix}
	a.base = strings.TrimRight(u.String(), "/")
	pin := strings.ToLower(strings.ReplaceAll(t.Pin, ":", ""))
	tr := &http.Transport{
		Proxy:                 nil, // devices are on the local network; never send credentials through a proxy
		DialContext:           (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		MaxIdleConnsPerHost:   4,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: !t.Verify, //nolint:gosec // replaced by the pin check below
			MinVersion:         tls.VersionTLS12,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("the device sent no certificate")
				}
				sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
				fp := hex.EncodeToString(sum[:])
				a.mu.Lock()
				a.fp = fp
				a.mu.Unlock()
				if pin != "" && fp != pin {
					return ErrPinMismatch
				}
				return nil
			},
		},
	}
	a.client = &http.Client{Transport: tr, Timeout: 45 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return a
}

func (a *api) fingerprint() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.fp
}

// HTTPError is a non-2xx answer.
type HTTPError struct {
	Status int
	Path   string
	Body   string
}

func (e *HTTPError) Error() string {
	switch e.Status {
	case 401:
		return "the device refused the credentials (401)"
	case 403:
		return "the credentials work but aren't allowed to read " + e.Path + " (403); give the user or key more rights"
	case 404:
		return "not found on the device: " + e.Path + " (404)"
	}
	msg := fmt.Sprintf("the device answered %d for %s", e.Status, e.Path)
	if b := trim(e.Body, 200); b != "" {
		msg += ": " + b
	}
	return msg
}

func (a *api) do(ctx context.Context, method, path string, body any) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.head != nil {
		a.head(req)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, explain(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, explain(err)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fmt.Errorf("the device redirects %s to %s: check the scheme and port", path, resp.Header.Get("Location"))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &HTTPError{Status: resp.StatusCode, Path: path, Body: string(b)}
	}
	return b, nil
}

func (a *api) getJSON(ctx context.Context, path string, v any) error {
	b, err := a.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("the device sent something other than JSON for %s", path)
	}
	return nil
}

func (a *api) postJSON(ctx context.Context, path string, body, v any) error {
	if body == nil {
		body = map[string]any{}
	}
	b, err := a.do(ctx, http.MethodPost, path, body)
	if err != nil {
		return err
	}
	if v == nil || len(strings.TrimSpace(string(b))) == 0 {
		return nil
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("the device sent something other than JSON for %s", path)
	}
	return nil
}

func explain(err error) error {
	if errors.Is(err, ErrPinMismatch) {
		return ErrPinMismatch
	}
	var ne net.Error
	s := err.Error()
	switch {
	case strings.Contains(s, "connection refused"):
		return errors.New("connection refused: the service isn't running on that port, or a firewall blocks it")
	case strings.Contains(s, "no such host"):
		return errors.New("the host name doesn't resolve from this server")
	case strings.Contains(s, "no route to host") || strings.Contains(s, "network is unreachable"):
		return errors.New("no route to the device from this server")
	case errors.As(err, &ne) && ne.Timeout():
		return errors.New("the device didn't answer in time")
	case strings.Contains(s, "certificate"):
		return fmt.Errorf("certificate problem: %s", trim(s, 200))
	case strings.Contains(s, "server gave HTTP response to HTTPS client"):
		return errors.New("the device speaks plain HTTP on that port: choose http, or the HTTPS port")
	}
	return errors.New(trim(s, 300))
}

// gone is true for the errors a device gives while it reboots: the request was received.
func gone(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "EOF") || strings.Contains(s, "connection reset") || strings.Contains(s, "didn't answer in time")
}
