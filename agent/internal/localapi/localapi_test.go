package localapi

import (
	"context"
	"errors"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestCallsOnlyAllowedPathsAndPrivateHosts(t *testing.T) {
	var got *http.Request
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		if r.URL.Path == "/api/v1/servers/localhost/zones" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"name":"example.com."}]`))
			return
		}
		w.WriteHeader(302)
	}))
	defer srv.Close()
	c := &Client{}
	a, err := c.Do(context.Background(), Call{Kind: "powerdns", URL: srv.URL, Method: "post", Path: "/api/v1/servers/localhost/zones", Body: `{"name":"x."}`,
		Query: map[string]string{"rrsets": "false"}, Headers: map[string]string{"X-API-Key": "k"}})
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != 200 || !strings.Contains(a.Body, "example.com.") || got.Header.Get("X-API-Key") != "k" || got.Method != "POST" || got.URL.Query().Get("rrsets") != "false" || body != `{"name":"x."}` {
		t.Fatalf("%+v %v", a, got)
	}
	// Redirects come back, not followed.
	a, err = c.Do(context.Background(), Call{Kind: "powerdns", URL: srv.URL, Method: "GET", Path: "/api/v1/servers/localhost/x"})
	if err != nil || a.Status != 302 {
		t.Fatal(a, err)
	}
	bad := []Call{
		{Kind: "powerdns", URL: srv.URL, Method: "GET", Path: "/metrics"},
		{Kind: "powerdns", URL: srv.URL, Method: "GET", Path: "/api/v1/servers/localhost/../../etc"},
		{Kind: "seaweedfs", URL: srv.URL, Method: "DELETE", Path: "/cluster/status"},
		{Kind: "nope", URL: srv.URL, Method: "GET", Path: "/"},
		{Kind: "garage", URL: "file:///etc/passwd", Method: "GET", Path: "/v1/status"},
		{Kind: "garage", URL: srv.URL, Method: "GET", Path: "/v1/status", Headers: map[string]string{"X-A": "a\r\nInjected: 1"}},
		{Kind: "garage", Container: "../x", Port: 3903, Method: "GET", Path: "/v1/status"},
		{Kind: "garage", URL: "http://1.1.1.1", Method: "GET", Path: "/v1/status"},
	}
	for _, b := range bad {
		if _, err := c.Do(context.Background(), b); err == nil {
			t.Errorf("%+v went through", b)
		}
	}
	if _, err := c.Do(context.Background(), bad[len(bad)-1]); !errors.Is(err, ErrRefused) {
		t.Fatalf("public address: %v", err)
	}
}

func TestContainerTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"ok":true}`)) }))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	ip, port, _ := strings.Cut(host, ":")
	c := &Client{Inspect: func(_ context.Context, name string) ([]string, error) {
		if name != "pdns-pdns-1" {
			return nil, errors.New("no")
		}
		return []string{ip}, nil
	}}
	p := 0
	for _, ch := range port {
		p = p*10 + int(ch-'0')
	}
	a, err := c.Do(context.Background(), Call{Kind: "garage", Container: "pdns-pdns-1", Port: p, Method: "GET", Path: "/v1/status"})
	if err != nil || a.Body != `{"ok":true}` {
		t.Fatal(a, err)
	}
	if _, err := c.Do(context.Background(), Call{Kind: "garage", Container: "other", Port: p, Method: "GET", Path: "/v1/status"}); err == nil {
		t.Fatal("unknown container answered")
	}
}

func TestPrivate(t *testing.T) {
	for s, want := range map[string]bool{"127.0.0.1": true, "10.1.2.3": true, "172.18.0.2": true, "192.168.1.1": true, "fd00::1": true, "::1": true, "8.8.8.8": false, "::ffff:8.8.8.8": false, "169.254.1.1": true} {
		if Private(netip.MustParseAddr(s)) != want {
			t.Errorf("%s", s)
		}
	}
}

func TestHeadscaleAPIKey(t *testing.T) {
	d := dispatch.New(1)
	var got []string
	RegisterHeadscale(d, func(_ context.Context, name string, args ...string) ([]byte, error) {
		got = append([]string{name}, args...)
		return []byte("2026-12-01T12:00:00Z INF something\nhskey-api-AbCdEf0123.abcdefghijklmnopqrstuvwxyz0123456789\n"), nil
	}, true)
	var out []byte
	h := d.Handler("headscale.apikey")
	res := h(context.Background(), &fleetv1.Command{Kind: "headscale.apikey", Args: map[string]string{"container": "hs-app-1"}}, func(_ fleetv1.CommandOutput_Stream, b []byte) { out = append(out, b...) })
	if !res.GetOk() || string(out) != "hskey-api-AbCdEf0123.abcdefghijklmnopqrstuvwxyz0123456789" || strings.Join(got, " ") != "docker exec hs-app-1 headscale apikeys create --expiration 3650d" {
		t.Fatalf("%v %q %v", res, out, got)
	}
	res = h(context.Background(), &fleetv1.Command{Kind: "headscale.apikey", Args: map[string]string{"container": "x; rm -rf /"}}, func(fleetv1.CommandOutput_Stream, []byte) {})
	if res.GetOk() {
		t.Fatal("bad container accepted")
	}
}
