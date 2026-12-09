package agent

import (
	"context"
	"errors"
	"google.golang.org/grpc"
	"io"
	"log/slog"
	"math/rand/v2"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/denny-bold/fleet-console/agent/internal/buildinfo"
	"github.com/denny-bold/fleet-console/agent/internal/caddy"
	"github.com/denny-bold/fleet-console/agent/internal/config"
	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	"github.com/denny-bold/fleet-console/agent/internal/identity"
	"github.com/denny-bold/fleet-console/agent/internal/logship"
	"github.com/denny-bold/fleet-console/agent/internal/metrics"
	"github.com/denny-bold/fleet-console/agent/internal/stack"
	"github.com/denny-bold/fleet-console/agent/internal/sysinfo"
	"github.com/denny-bold/fleet-console/agent/internal/terminal"
	"github.com/denny-bold/fleet-console/agent/internal/upgrade"
	"github.com/denny-bold/fleet-console/agent/internal/watch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
	"github.com/denny-bold/fleet-console/protocol/wire"
)

const (
	minBackoff = 1 * time.Second
	maxBackoff = 60 * time.Second
	// A session that lived this long resets the backoff.
	healthySession = 30 * time.Second
	// Failed sessions in a row on one address before its connection is re-created.
	redialAfter = 3
	sendBuffer  = 256
)

// Agent keeps one Connect stream open to the gateway, forever, with backoff.
type Agent struct {
	cfg     config.Config
	id      *identity.Identity
	disp    *dispatch.Dispatcher
	term    *terminal.Manager
	metrics *metrics.Runner
	mq      *metrics.Queue
	watcher *watch.Watcher
	sites   *caddy.Monitor
	stack   *stack.Stack
	logs    *logship.Shipper
	log     *slog.Logger

	// Upgrader replaces this binary on agent.upgrade and guards the restart after one.
	Upgrader *upgrade.Upgrader

	// OnWelcome, if set, is called after each successful handshake (tests).
	OnWelcome func(*fleetv1.Welcome)
}

func New(cfg config.Config, id *identity.Identity, log *slog.Logger) *Agent {
	d := dispatch.New(cfg.MaxConcurrentCommands)
	dispatch.RegisterBuiltins(d)
	t := terminal.New(terminal.Config{
		Enabled:      cfg.AllowTerminal,
		Max:          cfg.MaxTerminals,
		Idle:         time.Duration(cfg.TerminalIdleMinutes) * time.Minute,
		GuestConsole: cfg.AllowGuestConsole,
		// A container shell is a terminal too: allowed wherever terminals and the Docker manager are.
		ContainerShell: cfg.AllowTerminal && cfg.Docker,
	}, log)
	mq := metrics.NewQueue(180) // 3h of minute points survive a gateway outage
	a := &Agent{cfg: cfg, id: id, disp: d, term: t, log: log, mq: mq,
		metrics: metrics.NewRunner(metrics.New(), mq),
		watcher: watch.New(cfg.StateDir, log)}
	a.metrics.OnPoint = a.watcher.CheckDisks
	a.Upgrader = &upgrade.Upgrader{PubKey: buildinfo.LicensePubKey, Version: buildinfo.Version, StateDir: cfg.StateDir, CAFile: cfg.CAFile}
	upgrade.RegisterCommands(d, a.Upgrader, restartSelf, cfg.SelfUpgrade)
	a.registerModules(cfg, d)
	return a
}

// Dispatcher exposes the registry so callers can add handlers before Run.
func (a *Agent) Dispatcher() *dispatch.Dispatcher { return a.disp }

// Run blocks until ctx is cancelled. Permanent auth failures (the gateway
// no longer knows this agent) are returned so systemd can surface them.
// Watcher exposes the event watcher (tests swap its paths).
func (a *Agent) Watcher() *watch.Watcher { return a.watcher }

func (a *Agent) Run(ctx context.Context) error {
	if a.Upgrader != nil && a.Upgrader.Pending() {
		// Fresh from an upgrade: if this binary never reaches the gateway, put the old one back.
		go func() {
			select {
			case <-ctx.Done():
			case <-time.After(upgrade.ConfirmWithin):
				if a.Upgrader.Pending() {
					a.log.Error("upgraded agent did not connect in time; rolling back", "within", upgrade.ConfirmWithin)
					if err := a.Upgrader.Rollback("did not connect within %s", upgrade.ConfirmWithin); err != nil {
						a.log.Error("rollback failed", "err", err)
						return
					}
					restartSelf()
				}
			}
		}()
	}
	// Telemetry keeps collecting while disconnected; sessions drain it.
	go a.metrics.Run(ctx, secs(a.cfg.MetricsIntervalS, 60))
	go a.watcher.Run(ctx, secs(a.cfg.WatchIntervalS, 30))
	if a.sites != nil {
		go a.sites.Run(ctx)
	}
	if a.cfg.Stack && a.stack != nil {
		go a.stack.RetryCerts(ctx, 6*time.Hour)
	}

	// One lazy connection per console address (two nodes, or two gateways).
	// A connection is re-created after redialAfter failed sessions in a row,
	// so DNS changes (and a proxy edge holding the TCP connection open) are
	// picked up without restarting the agent.
	addrs := a.cfg.Addresses()
	conns := make([]*grpc.ClientConn, len(addrs))
	clients := make([]fleetv1.AgentGatewayClient, len(addrs))
	fails := make([]int, len(addrs))
	open := func(i int) error {
		conn, err := dialAddr(a.cfg, addrs[i])
		if err != nil {
			return err
		}
		if conns[i] != nil {
			_ = conns[i].Close()
		}
		conns[i], clients[i] = conn, fleetv1.NewAgentGatewayClient(conn)
		return nil
	}
	for i := range addrs {
		if err := open(i); err != nil {
			return err
		}
	}
	defer func() {
		for _, c := range conns {
			if c != nil {
				_ = c.Close()
			}
		}
	}()

	backoff := minBackoff
	cur, tried := 0, 0 // the address in use; how many failed in a row
	for {
		start := time.Now()
		err := a.session(ctx, clients[cur])
		if ctx.Err() != nil {
			return nil
		}
		if rejectedByGateway(err) {
			a.log.Error("gateway rejected this agent; re-enroll required", "err", err)
			return err
		}
		if time.Since(start) > healthySession {
			backoff, tried = minBackoff, 0
			fails[cur] = 0
		} else if fails[cur]++; fails[cur] >= redialAfter {
			a.log.Warn("re-dialing gateway address", "addr", addrs[cur], "failed_sessions", fails[cur])
			if derr := open(cur); derr != nil {
				a.log.Error("re-dial failed", "addr", addrs[cur], "err", derr)
			}
			fails[cur] = 0
		}
		if len(addrs) > 1 {
			// Try the console's other address straight away; back off only
			// once every address failed.
			tried++
			next := (cur + 1) % len(addrs)
			a.log.Warn("gateway unavailable; trying the next address", "from", addrs[cur], "to", addrs[next], "err", err)
			cur = next
			if tried < len(addrs) {
				continue
			}
			tried = 0
		}
		wait := jitter(backoff)
		a.log.Warn("disconnected from gateway", "err", err, "retry_in", wait.Round(time.Millisecond))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// session runs one Connect stream until it breaks.
func (a *Agent) session(parent context.Context, client fleetv1.AgentGatewayClient) error {
	// Commands belong to the stream they arrived on; a dropped stream cancels
	// them. Deferred first so it runs last: cancel() below unblocks emitters,
	// then we wait for handlers to drain.
	defer a.disp.CancelAll()
	defer a.term.CloseAll()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	md, err := wire.SignConnect(a.id.AgentID, a.id.PrivateKey, time.Now())
	if err != nil {
		return err
	}
	stream, err := client.Connect(metadata.NewOutgoingContext(ctx, metadata.New(md)))
	if err != nil {
		return err
	}
	// gRPC streams allow one concurrent Send — funnel everything through here.
	out := make(chan *fleetv1.AgentMessage, sendBuffer)
	emit := func(m *fleetv1.AgentMessage) {
		select {
		case out <- m:
		case <-ctx.Done():
		}
	}
	sendErr := make(chan error, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				sendErr <- ctx.Err()
				return
			case m := <-out:
				if err := stream.Send(m); err != nil {
					sendErr <- err
					return
				}
			}
		}
	}()

	// The gateway speaks first after accepting auth.
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	w := first.GetWelcome()
	if w == nil {
		return errors.New("protocol: expected welcome")
	}
	interval := time.Duration(a.cfg.HeartbeatIntervalS) * time.Second
	if w.GetHeartbeatIntervalS() > 0 {
		interval = time.Duration(w.GetHeartbeatIntervalS()) * time.Second
	}
	if skew := time.Since(time.Unix(w.GetServerTimeUnix(), 0)); skew > time.Minute || skew < -time.Minute {
		a.log.Warn("clock skew vs gateway", "skew", skew.Round(time.Second))
	}
	a.log.Info("connected to gateway", "agent_id", a.id.AgentID, "heartbeat", interval)
	if a.Upgrader != nil {
		a.Upgrader.Confirmed()
	}
	if a.OnWelcome != nil {
		a.OnWelcome(w)
	}

	if m := w.GetMetricsIntervalS(); m > 0 {
		a.metrics.SetInterval(time.Duration(m) * time.Second)
	}

	go a.heartbeats(ctx, interval, emit)
	go a.telemetry(ctx, emit)
	if a.sites != nil {
		go a.siteReports(ctx, emit)
	}
	if a.logs != nil && w.GetLogsEnabled() {
		go a.logs.Run(ctx, func(b *fleetv1.LogsBatch) bool {
			select {
			case out <- &fleetv1.AgentMessage{Body: &fleetv1.AgentMessage_Logs{Logs: b}}:
				return true
			case <-ctx.Done():
				return false
			}
		})
	}

	recvErr := make(chan error, 1)
	go func() {
		for {
			m, err := stream.Recv()
			if err != nil {
				recvErr <- err
				return
			}
			switch b := m.Body.(type) {
			case *fleetv1.PanelMessage_Command:
				a.log.Debug("command", "id", b.Command.GetId(), "kind", b.Command.GetKind())
				a.disp.Dispatch(ctx, b.Command, emit)
			case *fleetv1.PanelMessage_Cancel:
				a.disp.Cancel(b.Cancel.GetId())
			case *fleetv1.PanelMessage_TerminalOpen:
				// Synchronous on purpose: input right behind the open message (a
				// paste, a script) must find the session.
				a.term.Open(b.TerminalOpen, terminal.Emit(emit))
			case *fleetv1.PanelMessage_TerminalInput:
				a.term.Input(b.TerminalInput)
			case *fleetv1.PanelMessage_TerminalResize:
				a.term.Resize(b.TerminalResize)
			case *fleetv1.PanelMessage_TerminalClose:
				go a.term.Close(b.TerminalClose.GetSessionId())
			case *fleetv1.PanelMessage_Welcome:
				// duplicate welcome: ignore
			}
		}
	}()

	select {
	case err := <-recvErr:
		if errors.Is(err, io.EOF) {
			return errors.New("gateway closed the stream")
		}
		return err
	case err := <-sendErr:
		return err
	}
}

func (a *Agent) heartbeats(ctx context.Context, every time.Duration, emit dispatch.Emitter) {
	var seq uint64
	send := func() {
		seq++
		s := sysinfo.ReadSnapshot()
		emit(&fleetv1.AgentMessage{Body: &fleetv1.AgentMessage_Heartbeat{Heartbeat: &fleetv1.Heartbeat{
			Seq:               seq,
			SentAtUnixMs:      time.Now().UnixMilli(),
			AgentVersion:      buildinfo.Version,
			UptimeS:           s.UptimeS,
			Load1:             s.Load1,
			Load5:             s.Load5,
			Load15:            s.Load15,
			MemTotalBytes:     s.MemTotalBytes,
			MemAvailableBytes: s.MemAvailableBytes,
			RunningCommands:   uint32(a.disp.Running()),
			Addresses:         sysinfo.Addresses(),
		}}})
	}
	send() // immediately, so the panel marks us online without waiting
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			send()
		}
	}
}

// telemetry ships queued metric points and pending events for as long as the
// session lives. Points/events are removed only once handed to the sender;
// the gateway de-duplicates (metrics by minute, events by uid).
func (a *Agent) telemetry(ctx context.Context, emit dispatch.Emitter) {
	flush := func() {
		for {
			pts := a.mq.Drain(60)
			if len(pts) == 0 {
				break
			}
			if ctx.Err() != nil {
				a.mq.Requeue(pts)
				return
			}
			emit(&fleetv1.AgentMessage{Body: &fleetv1.AgentMessage_Metrics{Metrics: &fleetv1.MetricsBatch{Points: pts}}})
		}
		for {
			ev := a.watcher.Pending(100)
			if len(ev) == 0 || ctx.Err() != nil {
				return
			}
			emit(&fleetv1.AgentMessage{Body: &fleetv1.AgentMessage_Events{Events: &fleetv1.EventsBatch{Events: ev}}})
			if ctx.Err() != nil {
				return // not handed over; stays pending
			}
			uids := make([]string, len(ev))
			for i, e := range ev {
				uids[i] = e.GetUid()
			}
			a.watcher.Ack(uids)
		}
	}
	flush()
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.mq.Notify():
			flush()
		case <-a.watcher.Notify():
			flush()
		}
	}
}

// siteReports sends the latest web server report after connecting and
// whenever a new one or new checks are waiting.
func (a *Agent) siteReports(ctx context.Context, emit dispatch.Emitter) {
	var last uint64
	flush := func() {
		for {
			rep, n, checks := a.sites.Take(last, 200)
			if rep != nil {
				emit(&fleetv1.AgentMessage{Body: &fleetv1.AgentMessage_Sites{Sites: rep}})
			}
			if len(checks) > 0 {
				emit(&fleetv1.AgentMessage{Body: &fleetv1.AgentMessage_SiteChecks{SiteChecks: &fleetv1.SiteChecks{Checks: checks}}})
			}
			if ctx.Err() != nil {
				a.sites.Requeue(checks)
				return
			}
			last = n
			if len(checks) < 200 {
				return
			}
		}
	}
	flush()
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.sites.Notify():
			flush()
		}
	}
}

func secs(v uint32, def uint32) time.Duration {
	if v == 0 {
		v = def
	}
	return time.Duration(v) * time.Second
}

// jitter spreads reconnects ±20% so a gateway restart isn't a thundering herd.
func jitter(d time.Duration) time.Duration {
	f := 0.8 + 0.4*rand.Float64()
	return time.Duration(float64(d) * f)
}

// rejectedByGateway reports a permanent auth failure from the gateway itself.
// grpc-go also maps a plain HTTP 403 (for example a proxy such as Cloudflare
// in front of the gateway) to PermissionDenied; that is a network problem,
// not a revoked agent, so it must not stop the agent.
func rejectedByGateway(err error) bool {
	s, ok := status.FromError(err)
	if !ok || s.Code() != codes.PermissionDenied {
		return false
	}
	return !strings.HasPrefix(s.Message(), "unexpected HTTP status code")
}
