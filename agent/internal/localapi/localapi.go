// Package localapi lets the panel call the management APIs of services that
// run on this server or its private network: Stalwart, PowerDNS, Headscale,
// wg-easy, Garage, SeaweedFS. Calls only reach loopback, private addresses
// and Docker containers on this host, and only the API paths of the kind
// named, so it can't be turned into a way out to the internet. Credentials
// arrive with each call and are never stored.
package localapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	ErrInvalid = errors.New("invalid")
	ErrRefused = errors.New("refused")
)

// Kind is what a service's API allows.
type Kind struct {
	Prefixes []string
	Methods  map[string]bool
}

var rw = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}

// Kinds are the services the panel may call, by their API path prefixes.
var Kinds = map[string]Kind{
	"stalwart":  {Prefixes: []string{"/api/"}, Methods: rw},
	"powerdns":  {Prefixes: []string{"/api/v1/servers/localhost"}, Methods: rw},
	"headscale": {Prefixes: []string{"/api/v1/"}, Methods: rw},
	"wgeasy":    {Prefixes: []string{"/api/"}, Methods: rw},
	"garage":    {Prefixes: []string{"/v1/", "/v2/", "/health"}, Methods: rw},
	"seaweedfs": {Prefixes: []string{"/cluster/status", "/dir/status", "/vol/status", "/status"}, Methods: map[string]bool{"GET": true}},
}

// Call is one request.
type Call struct {
	Kind      string            `json:"kind"`
	URL       string            `json:"url,omitempty"`       // http://127.0.0.1:8080 (loopback or private address)
	Container string            `json:"container,omitempty"` // or a container on this host…
	Port      int               `json:"port,omitempty"`      // …and its port
	Scheme    string            `json:"scheme,omitempty"`    // http (default) or https
	Insecure  bool              `json:"insecure,omitempty"`
	Method    string            `json:"method"`
	Path      string            `json:"path"`
	Query     map[string]string `json:"query,omitempty"`
	Body      string            `json:"body,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
}

// Answer is what came back.
type Answer struct {
	Status      int    `json:"status"`
	ContentType string `json:"content_type,omitempty"`
	Body        string `json:"body"`
	Truncated   bool   `json:"truncated,omitempty"`
}

// Client makes calls. Inspect and Dial are for tests.
type Client struct {
	// Inspect returns a container's IP addresses (docker inspect).
	Inspect func(ctx context.Context, name string) ([]string, error)
	// AllowAny skips the private-address check (tests with httptest on 127.0.0.1 don't need it).
	AllowAny bool
}

const maxBody = 4 << 20

var (
	containerRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	headerRe    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)
	pathRe      = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$`)
)

func (c *Client) inspect(ctx context.Context, name string) ([]string, error) {
	if c.Inspect != nil {
		return c.Inspect(ctx, name)
	}
	out, err := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", name).Output()
	if err != nil {
		return nil, fmt.Errorf("no container %s on this server", name)
	}
	return strings.Fields(string(out)), nil
}

// Private reports whether an address is loopback, private (RFC 1918 / ULA) or link-local.
func Private(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast()
}

// Do makes the call.
func (c *Client) Do(ctx context.Context, call Call) (*Answer, error) {
	k, ok := Kinds[call.Kind]
	if !ok {
		return nil, fmt.Errorf("%w: unknown kind %q", ErrInvalid, call.Kind)
	}
	method := strings.ToUpper(call.Method)
	if method == "" {
		method = "GET"
	}
	if !k.Methods[method] {
		return nil, fmt.Errorf("%w: %s isn't allowed for %s", ErrRefused, method, call.Kind)
	}
	if !pathRe.MatchString(call.Path) || strings.Contains(call.Path, "..") || strings.Contains(call.Path, "//") {
		return nil, fmt.Errorf("%w: bad path", ErrInvalid)
	}
	allowed := false
	for _, p := range k.Prefixes {
		if strings.HasPrefix(call.Path, p) || call.Path == strings.TrimSuffix(p, "/") {
			allowed = true
		}
	}
	if !allowed {
		return nil, fmt.Errorf("%w: %s isn't one of %s's API paths", ErrRefused, call.Path, call.Kind)
	}

	var base *url.URL
	switch {
	case call.Container != "":
		if !containerRe.MatchString(call.Container) || call.Port < 1 || call.Port > 65535 {
			return nil, fmt.Errorf("%w: bad container or port", ErrInvalid)
		}
		ips, err := c.inspect(ctx, call.Container)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("the container %s isn't running on this server", call.Container)
		}
		scheme := "http"
		if call.Scheme == "https" {
			scheme = "https"
		}
		base = &url.URL{Scheme: scheme, Host: net.JoinHostPort(ips[0], strconv.Itoa(call.Port))}
	default:
		u, err := url.Parse(strings.TrimRight(call.URL, "/"))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("%w: the address must be like http://127.0.0.1:8080", ErrInvalid)
		}
		base = u
	}

	u := *base
	u.Path = strings.TrimRight(base.Path, "/") + call.Path
	if len(call.Query) > 0 {
		q := url.Values{}
		for k, v := range call.Query {
			q.Set(k, v)
		}
		u.RawQuery = q.Encode()
	}
	var body io.Reader
	if call.Body != "" {
		if len(call.Body) > maxBody {
			return nil, fmt.Errorf("%w: body too large", ErrInvalid)
		}
		body = bytes.NewBufferString(call.Body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ServerKeel-agent")
	req.Header.Set("Accept", "application/json")
	if call.Body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range call.Headers {
		if !headerRe.MatchString(k) || strings.ContainsAny(v, "\r\n") || strings.EqualFold(k, "Host") {
			return nil, fmt.Errorf("%w: bad header %q", ErrInvalid, k)
		}
		req.Header.Set(k, v)
	}

	dialer := &net.Dialer{Timeout: 8 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("%s doesn't resolve from this server", host)
			}
			for _, ip := range ips {
				if !c.AllowAny && !Private(ip) {
					return nil, fmt.Errorf("%w: %s is a public address; only services on this server or its private network can be called", ErrRefused, ip)
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
		},
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: call.Insecure, MinVersion: tls.VersionTLS12}, //nolint:gosec // opt-in for self-signed local services
	}
	hc := &http.Client{Transport: tr, Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) && errors.Is(ue.Err, ErrRefused) {
			return nil, ue.Err
		}
		return nil, explain(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, explain(err)
	}
	a := &Answer{Status: resp.StatusCode, ContentType: resp.Header.Get("Content-Type")}
	if len(b) > maxBody {
		b, a.Truncated = b[:maxBody], true
	}
	a.Body = string(b)
	return a, nil
}

func explain(err error) error {
	s := err.Error()
	switch {
	case strings.Contains(s, "connection refused"):
		return errors.New("connection refused: is the service running?")
	case strings.Contains(s, "timeout"), strings.Contains(s, "deadline exceeded"):
		return errors.New("the service didn't answer in time")
	case strings.Contains(s, "certificate"):
		return errors.New("certificate problem: " + s)
	}
	if len(s) > 300 {
		s = s[:300]
	}
	return errors.New(s)
}
