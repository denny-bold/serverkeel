// Package probe runs uptime checks from this server, so the console can see a
// site or port from more than one place: HTTP (status, optionally a keyword),
// TCP connect, ping and DNS. The console sends a batch, gets one result each.
package probe

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// Spec is one check, as the console describes it.
type Spec struct {
	ID        int64  `json:"id"`
	Type      string `json:"type"` // http | keyword | tcp | ping | dns
	Target    string `json:"target"`
	Port      int    `json:"port,omitempty"`
	Method    string `json:"method,omitempty"`
	Expect    string `json:"expect,omitempty"` // "200-399,401"
	Keyword   string `json:"keyword,omitempty"`
	Absent    bool   `json:"absent,omitempty"`
	DNSType   string `json:"dns_type,omitempty"`
	DNSExpect string `json:"dns_expect,omitempty"`
	TimeoutS  int    `json:"timeout,omitempty"`
	VerifyTLS bool   `json:"verify_tls"`
	// ConnectTo sends http(s) checks to this IP whatever DNS says, with the
	// address's own host name (and TLS name): a site's origin behind a proxy
	// or load balancer, as used by failover.
	ConnectTo string `json:"connect_to,omitempty"`
}

// Result of one check from here.
type Result struct {
	ID      int64  `json:"id"`
	OK      bool   `json:"ok"`
	Status  int    `json:"status,omitempty"`
	Latency int64  `json:"latency_ms"`
	Error   string `json:"error,omitempty"`
}

// Prober runs checks. Dial, HTTP, Ping and Resolve are replaceable in tests.
type Prober struct {
	Dial    func(ctx context.Context, addr string) (net.Conn, error)
	HTTP    func(s Spec) *http.Client
	Ping    func(ctx context.Context, host string) error
	Resolve func(ctx context.Context, typ, name string) ([]string, error)
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9.:\[\]-]{1,253}$`)

// Run runs every spec at once (at most 20 in parallel) and returns results in order.
func (p *Prober) Run(ctx context.Context, specs []Spec) []Result {
	out := make([]Result, len(specs))
	sem := make(chan struct{}, 20)
	var wg sync.WaitGroup
	for i, s := range specs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = p.one(ctx, s)
		}()
	}
	wg.Wait()
	return out
}

func (p *Prober) one(ctx context.Context, s Spec) Result {
	t := time.Duration(min(max(s.TimeoutS, 1), 60)) * time.Second
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	start := time.Now()
	r := Result{ID: s.ID}
	var err error
	switch s.Type {
	case "http", "keyword":
		r.Status, err = p.http(ctx, s)
	case "tcp":
		err = p.tcp(ctx, s)
	case "ping":
		err = p.ping(ctx, s.Target)
	case "dns":
		err = p.dns(ctx, s)
	default:
		err = fmt.Errorf("unknown check type %q", s.Type)
	}
	r.Latency = time.Since(start).Milliseconds()
	if err != nil {
		r.Error = friendly(err)
	} else {
		r.OK = true
	}
	return r
}

func friendly(err error) string {
	m := err.Error()
	switch {
	case errors.Is(err, context.DeadlineExceeded), strings.Contains(m, "timeout"), strings.Contains(m, "deadline"):
		return "timed out"
	case strings.Contains(m, "no such host"):
		return "name not found"
	case strings.Contains(m, "connection refused"):
		return "connection refused"
	case strings.Contains(m, "certificate"):
		return "certificate problem"
	}
	if len(m) > 180 {
		m = m[:180]
	}
	return m
}

func (p *Prober) http(ctx context.Context, s Spec) (int, error) {
	if !strings.HasPrefix(s.Target, "http://") && !strings.HasPrefix(s.Target, "https://") {
		return 0, errors.New("not an http(s) address")
	}
	m := s.Method
	if m != "HEAD" && m != "POST" {
		m = "GET"
	}
	req, err := http.NewRequestWithContext(ctx, m, s.Target, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "ServerKeel-Check")
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: !s.VerifyTLS}, Proxy: nil} // #nosec G402: the check's own setting
	if s.ConnectTo != "" {
		ip := net.ParseIP(s.ConnectTo)
		if ip == nil {
			return 0, errors.New("connect_to is not an IP address")
		}
		d := &net.Dialer{Timeout: 10 * time.Second}
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
	}
	c := &http.Client{Transport: tr,
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return nil
		}}
	if p.HTTP != nil {
		c = p.HTTP(s)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if !statusOK(resp.StatusCode, s.Expect) {
		return resp.StatusCode, fmt.Errorf("answered %d", resp.StatusCode)
	}
	if s.Type == "keyword" && s.Keyword != "" {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		found := strings.Contains(string(body), s.Keyword)
		if found == s.Absent {
			if s.Absent {
				return resp.StatusCode, errors.New("the text is on the page")
			}
			return resp.StatusCode, errors.New("the text is missing")
		}
	}
	return resp.StatusCode, nil
}

// statusOK: "200-399,401" style lists; empty means 200-399.
func statusOK(code int, expect string) bool {
	if strings.TrimSpace(expect) == "" {
		expect = "200-399"
	}
	for _, part := range strings.Split(expect, ",") {
		lo, hi, isRange := strings.Cut(strings.TrimSpace(part), "-")
		a, err := strconv.Atoi(lo)
		if err != nil {
			continue
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(hi); err != nil {
				continue
			}
		}
		if code >= a && code <= b {
			return true
		}
	}
	return false
}

func (p *Prober) tcp(ctx context.Context, s Spec) error {
	if !hostRe.MatchString(s.Target) || s.Port < 1 || s.Port > 65535 {
		return errors.New("bad host or port")
	}
	dial := p.Dial
	if dial == nil {
		dial = func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}
	}
	c, err := dial(ctx, net.JoinHostPort(strings.Trim(s.Target, "[]"), strconv.Itoa(s.Port)))
	if err != nil {
		return err
	}
	return c.Close()
}

func (p *Prober) ping(ctx context.Context, host string) error {
	if !hostRe.MatchString(host) || strings.HasPrefix(host, "-") {
		return errors.New("bad host")
	}
	if p.Ping != nil {
		return p.Ping(ctx, host)
	}
	out, err := exec.CommandContext(ctx, "ping", "-c", "1", "-W", "5", host).CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if strings.Contains(string(out), "unknown host") || strings.Contains(string(out), "Name or service not known") {
			return errors.New("name not found")
		}
		return errors.New("no answer")
	}
	return nil
}

func (p *Prober) dns(ctx context.Context, s Spec) error {
	typ := strings.ToUpper(s.DNSType)
	if typ == "" {
		typ = "A"
	}
	res := p.Resolve
	if res == nil {
		res = resolve
	}
	vals, err := res(ctx, typ, s.Target)
	if err != nil {
		return err
	}
	if len(vals) == 0 {
		return fmt.Errorf("no %s record", typ)
	}
	if s.DNSExpect != "" {
		for _, v := range vals {
			if strings.Contains(strings.ToLower(v), strings.ToLower(s.DNSExpect)) {
				return nil
			}
		}
		return fmt.Errorf("no %s record contains %s", typ, s.DNSExpect)
	}
	return nil
}

func resolve(ctx context.Context, typ, name string) ([]string, error) {
	r := net.DefaultResolver
	switch typ {
	case "A", "AAAA":
		ips, err := r.LookupIP(ctx, map[string]string{"A": "ip4", "AAAA": "ip6"}[typ], name)
		out := []string{}
		for _, ip := range ips {
			out = append(out, ip.String())
		}
		return out, err
	case "CNAME":
		c, err := r.LookupCNAME(ctx, name)
		if err != nil || strings.TrimSuffix(c, ".") == strings.TrimSuffix(name, ".") {
			return nil, err
		}
		return []string{c}, nil
	case "MX":
		mx, err := r.LookupMX(ctx, name)
		out := []string{}
		for _, m := range mx {
			out = append(out, m.Host)
		}
		return out, err
	case "TXT":
		return r.LookupTXT(ctx, name)
	case "NS":
		ns, err := r.LookupNS(ctx, name)
		out := []string{}
		for _, n := range ns {
			out = append(out, n.Host)
		}
		return out, err
	}
	return nil, fmt.Errorf("unsupported record type %s", typ)
}

// RegisterCommands: probe.run {checks (JSON list of Spec)}. probes: false in agent.yaml refuses it.
func RegisterCommands(d *dispatch.Dispatcher, p *Prober, enabled bool) {
	d.Register("probe.run", func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
		if !enabled {
			return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "Checks from this server are turned off (probes: false in agent.yaml)."}}
		}
		var specs []Spec
		if err := json.Unmarshal([]byte(cmd.GetArgs()["checks"]), &specs); err != nil || len(specs) > 500 {
			return &fleetv1.CommandResult{Error: "invalid", Data: map[string]string{"message": "checks is a JSON list (at most 500)"}}
		}
		b, _ := json.Marshal(p.Run(ctx, specs))
		out(fleetv1.CommandOutput_STREAM_STDOUT, b)
		return &fleetv1.CommandResult{Ok: true, Data: map[string]string{"count": strconv.Itoa(len(specs))}}
	})
}
