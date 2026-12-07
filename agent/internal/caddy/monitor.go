package caddy

import (
	"context"
	"log/slog"
	"sync"
	"time"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// MaxSites caps how many sites are reported and checked per host.
const MaxSites = 500

// Monitor rescans web servers every ScanEvery (and on Rescan) and checks
// every site every CheckEvery. Reports and check batches wait in the monitor
// until a session takes them, so a disconnect loses nothing but stale checks.
type Monitor struct {
	D          *Discoverer
	ScanEvery  time.Duration
	CheckEvery time.Duration
	Timeout    time.Duration
	Log        *slog.Logger

	mu      sync.Mutex
	servers []*Server
	sites   map[string][]Site // server id -> sites
	report  *fleetv1.SitesReport
	reportN uint64 // bumps on every new report
	checks  []*fleetv1.SiteCheck
	notify  chan struct{}
	rescan  chan chan struct{}
}

func NewMonitor(log *slog.Logger) *Monitor {
	return &Monitor{D: &Discoverer{}, ScanEvery: 5 * time.Minute, CheckEvery: time.Minute, Timeout: 10 * time.Second,
		Log: log, sites: map[string][]Site{}, notify: make(chan struct{}, 1), rescan: make(chan chan struct{})}
}

// Notify fires when a report or checks are waiting.
func (m *Monitor) Notify() <-chan struct{} { return m.notify }

func (m *Monitor) poke() {
	select {
	case m.notify <- struct{}{}:
	default:
	}
}

// Run scans and checks until ctx ends.
func (m *Monitor) Run(ctx context.Context) {
	m.scan(ctx)
	scan := time.NewTicker(m.ScanEvery)
	defer scan.Stop()
	check := time.NewTicker(m.CheckEvery)
	defer check.Stop()
	m.checkAll(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case done := <-m.rescan:
			m.scan(ctx)
			close(done)
			m.checkAll(ctx)
		case <-scan.C:
			m.scan(ctx)
		case <-check.C:
			m.checkAll(ctx)
		}
	}
}

// Rescan runs a scan now and waits for it (used after a config change and
// by the sites.scan command). It returns early if ctx ends.
func (m *Monitor) Rescan(ctx context.Context) {
	done := make(chan struct{})
	select {
	case m.rescan <- done:
	case <-ctx.Done():
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (m *Monitor) scan(ctx context.Context) {
	servers := m.D.Discover(ctx)
	rep := &fleetv1.SitesReport{ScannedAtUnix: time.Now().Unix()}
	sites := map[string][]Site{}
	total := 0
	for _, s := range servers {
		if s.Error == "" && s.ConfigPath != "" {
			raw, err := s.Adapt(ctx)
			if err != nil {
				s.Error = err.Error()
			} else if list, err := ParseSites(raw); err != nil {
				s.Error = "parse adapted config: " + err.Error()
			} else {
				if total+len(list) > MaxSites {
					list = list[:max(0, MaxSites-total)]
				}
				total += len(list)
				sites[s.ID] = list
			}
		}
		rep.Servers = append(rep.Servers, &fleetv1.WebServer{
			Id: s.ID, Kind: s.Kind, Software: s.Software, Version: s.Version, ConfigPath: s.ConfigPath,
			Adapter: s.Adapter, Editable: s.Editable(), NotEditableReason: s.NotEditableReason, Unit: s.Unit, Error: s.Error,
		})
		for _, st := range sites[s.ID] {
			rep.Sites = append(rep.Sites, &fleetv1.Site{
				ServerId: s.ID, Host: st.Host, Group: st.Group, Port: st.Port, Tls: st.TLS,
				Upstreams: st.Upstreams, Handlers: st.Handlers, Root: st.Root, RedirectTo: st.RedirectTo,
			})
		}
	}
	m.mu.Lock()
	m.servers, m.sites, m.report = servers, sites, rep
	m.reportN++
	m.mu.Unlock()
	if m.Log != nil {
		m.Log.Debug("web servers scanned", "servers", len(servers), "sites", total)
	}
	m.poke()
}

func (m *Monitor) checkAll(ctx context.Context) {
	m.mu.Lock()
	type job struct {
		srv  *Server
		site Site
	}
	var jobs []job
	for _, s := range m.servers {
		for _, st := range m.sites[s.ID] {
			if st.Checkable() {
				jobs = append(jobs, job{s, st})
			}
		}
	}
	m.mu.Unlock()
	if len(jobs) == 0 {
		return
	}
	results := make([]*fleetv1.SiteCheck, len(jobs))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			r := Check(ctx, j.srv, j.site, m.Timeout)
			c := &fleetv1.SiteCheck{ServerId: r.ServerID, Host: r.Host, TsUnix: r.At.Unix(), Ok: r.OK,
				StatusCode: uint32(max(r.Status, 0)), LatencyMs: uint32(r.Latency.Milliseconds()), Error: r.Error,
				CertIssuer: r.CertIssuer, CertTrusted: r.CertTrusted}
			if !r.CertNotAfter.IsZero() {
				c.CertNotAfterUnix = r.CertNotAfter.Unix()
			}
			results[i] = c
		}()
	}
	wg.Wait()
	if ctx.Err() != nil {
		return
	}
	m.mu.Lock()
	m.checks = append(m.checks, results...)
	// Keep about an hour of checks while disconnected; older ones are stale.
	if limit := 60 * max(len(jobs), 1); len(m.checks) > limit {
		m.checks = m.checks[len(m.checks)-limit:]
	}
	m.mu.Unlock()
	m.poke()
}

// Take returns the newest report (if not yet taken by this caller, judged
// by lastN) and all waiting checks.
func (m *Monitor) Take(lastN uint64, maxChecks int) (rep *fleetv1.SitesReport, n uint64, checks []*fleetv1.SiteCheck) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.report != nil && m.reportN != lastN {
		rep = m.report
	}
	n = m.reportN
	k := min(len(m.checks), maxChecks)
	checks = m.checks[:k:k]
	m.checks = m.checks[k:]
	return
}

// Requeue puts checks back that could not be sent.
func (m *Monitor) Requeue(checks []*fleetv1.SiteCheck) {
	m.mu.Lock()
	m.checks = append(checks, m.checks...)
	m.mu.Unlock()
}

// Server returns the scanned server with this id.
func (m *Monitor) Server(id string) *Server {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.servers {
		if s.ID == id {
			return s
		}
	}
	return nil
}
