// Package devgateway is a minimal, in-memory implementation of the
// AgentGateway service — enough to develop and test the agent end to end.
//
// The production gateway (next build block) is a separate Go service next to
// the Laravel panel: it terminates agent streams and bridges them to the panel
// over Postgres/Redis. It will reuse the same wire + license checks as here.
package devgateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/denny-bold/fleet-console/license"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
	"github.com/denny-bold/fleet-console/protocol/wire"
)

type Options struct {
	LicenseKey         string
	LicensePubKey      ed25519.PublicKey
	InstallSecret      []byte
	HeartbeatIntervalS uint32
	MetricsIntervalS   uint32
	MaxServers         int // 0 = take from license claims
	Log                *slog.Logger
}

type agentRec struct {
	pub    ed25519.PublicKey
	host   *fleetv1.HostInfo
	cmds   chan *fleetv1.PanelMessage
	online bool
	lastHB *fleetv1.Heartbeat
}

// Event is something tests and the CLI can observe.
type Event struct {
	AgentID   string
	Heartbeat *fleetv1.Heartbeat
	Output    *fleetv1.CommandOutput
	Result    *fleetv1.CommandResult
	Metrics   *fleetv1.MetricsBatch
	Events    *fleetv1.EventsBatch
}

type Gateway struct {
	fleetv1.UnimplementedAgentGatewayServer

	opts         Options
	enrollSecret []byte
	claims       license.Claims
	log          *slog.Logger

	mu         sync.Mutex
	agents     map[string]*agentRec
	usedTokens map[string]time.Time
	nonces     map[string]time.Time

	Events chan Event
}

// New verifies the panel license and derives the enrollment secret. A bad
// license means the gateway can't validate any token — by design.
func New(o Options) (*Gateway, error) {
	v, err := license.Verify(o.LicenseKey, o.LicensePubKey)
	if err != nil {
		return nil, err
	}
	if o.HeartbeatIntervalS == 0 {
		o.HeartbeatIntervalS = 15
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &Gateway{
		opts:         o,
		enrollSecret: license.DeriveSecret(o.InstallSecret, v.Signature, wire.EnrollInfo),
		claims:       v.Claims,
		log:          o.Log,
		agents:       map[string]*agentRec{},
		usedTokens:   map[string]time.Time{},
		nonces:       map[string]time.Time{},
		Events:       make(chan Event, 1024),
	}, nil
}

// MintToken issues a one-time enrollment token valid for ttl.
func (g *Gateway) MintToken(ttl time.Duration) (string, error) {
	return wire.MintToken(g.enrollSecret, randHex(8), time.Now().Add(ttl))
}

// Server returns a grpc.Server with sane keepalive enforcement registered.
func (g *Gateway) Server(extra ...grpc.ServerOption) *grpc.Server {
	opts := append([]grpc.ServerOption{
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             20 * time.Second,
			PermitWithoutStream: true,
		}),
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: 60 * time.Second, Timeout: 10 * time.Second}),
	}, extra...)
	s := grpc.NewServer(opts...)
	fleetv1.RegisterAgentGatewayServer(s, g)
	return s
}

// Send queues a command for an online agent.
func (g *Gateway) Send(agentID string, m *fleetv1.PanelMessage) error {
	g.mu.Lock()
	a, ok := g.agents[agentID]
	g.mu.Unlock()
	if !ok || !a.online {
		return errors.New("agent offline")
	}
	select {
	case a.cmds <- m:
		return nil
	default:
		return errors.New("agent command queue full")
	}
}

// Online lists connected agent ids.
func (g *Gateway) Online() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var ids []string
	for id, a := range g.agents {
		if a.online {
			ids = append(ids, id)
		}
	}
	return ids
}

// Forget drops an agent, as if an admin removed the server in the panel.
func (g *Gateway) Forget(agentID string) {
	g.mu.Lock()
	delete(g.agents, agentID)
	g.mu.Unlock()
}

// ---------------------------------------------------------------- RPCs

func (g *Gateway) Enroll(ctx context.Context, req *fleetv1.EnrollRequest) (*fleetv1.EnrollResponse, error) {
	now := time.Now()
	tp, err := wire.VerifyToken(g.enrollSecret, req.GetToken(), now)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, err.Error())
	}
	if len(req.GetAgentPublicKey()) != ed25519.PublicKeySize {
		return nil, status.Error(codes.InvalidArgument, "bad agent_public_key")
	}
	if license.Status(g.claims, 14, now) == "expired" {
		// Expired licenses block NEW enrollments only; existing agents keep working.
		return nil, status.Error(codes.FailedPrecondition, "license_expired")
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if _, used := g.usedTokens[tp.TID]; used {
		return nil, status.Error(codes.PermissionDenied, "enroll_token_used")
	}
	maxServers := g.opts.MaxServers
	if maxServers == 0 {
		maxServers = g.claims.MaxServers
	}
	if maxServers > 0 && len(g.agents) >= maxServers {
		return nil, status.Error(codes.ResourceExhausted, "license_server_limit")
	}
	g.usedTokens[tp.TID] = now

	id := "agt_" + randHex(10)
	g.agents[id] = &agentRec{
		pub:  ed25519.PublicKey(append([]byte(nil), req.GetAgentPublicKey()...)),
		host: req.GetHost(),
		cmds: make(chan *fleetv1.PanelMessage, 64),
	}
	g.log.Info("agent enrolled", "agent_id", id, "host", req.GetHost().GetHostname(), "version", req.GetAgentVersion())
	return &fleetv1.EnrollResponse{
		AgentId:            id,
		LicenseKey:         g.opts.LicenseKey,
		HeartbeatIntervalS: g.opts.HeartbeatIntervalS,
	}, nil
}

func (g *Gateway) Connect(stream fleetv1.AgentGateway_ConnectServer) error {
	id, rec, err := g.authenticate(stream.Context())
	if err != nil {
		return err
	}

	g.mu.Lock()
	if rec.online {
		g.mu.Unlock()
		return status.Error(codes.AlreadyExists, "agent already connected")
	}
	rec.online = true
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		rec.online = false
		g.mu.Unlock()
		g.log.Info("agent disconnected", "agent_id", id)
	}()

	if err := stream.Send(&fleetv1.PanelMessage{Body: &fleetv1.PanelMessage_Welcome{Welcome: &fleetv1.Welcome{
		ServerTimeUnix:     time.Now().Unix(),
		HeartbeatIntervalS: g.opts.HeartbeatIntervalS,
		MetricsIntervalS:   g.opts.MetricsIntervalS,
	}}}); err != nil {
		return err
	}
	g.log.Info("agent connected", "agent_id", id)

	ctx := stream.Context()
	sendErr := make(chan error, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case m := <-rec.cmds:
				if err := stream.Send(m); err != nil {
					sendErr <- err
					return
				}
			}
		}
	}()

	for {
		select {
		case err := <-sendErr:
			return err
		default:
		}
		m, err := stream.Recv()
		if err != nil {
			return err
		}
		ev := Event{AgentID: id}
		switch b := m.Body.(type) {
		case *fleetv1.AgentMessage_Heartbeat:
			g.mu.Lock()
			rec.lastHB = b.Heartbeat
			g.mu.Unlock()
			ev.Heartbeat = b.Heartbeat
			g.log.Debug("heartbeat", "agent_id", id, "seq", b.Heartbeat.GetSeq(), "load1", b.Heartbeat.GetLoad1())
		case *fleetv1.AgentMessage_Output:
			ev.Output = b.Output
		case *fleetv1.AgentMessage_Metrics:
			ev.Metrics = b.Metrics
		case *fleetv1.AgentMessage_Events:
			ev.Events = b.Events
		case *fleetv1.AgentMessage_Result:
			ev.Result = b.Result
			g.log.Info("result", "agent_id", id, "cmd", b.Result.GetId(), "ok", b.Result.GetOk(),
				"error", b.Result.GetError(), "data", b.Result.GetData())
		}
		select {
		case g.Events <- ev:
		default: // nobody listening; drop
		}
	}
}

func (g *Gateway) authenticate(ctx context.Context) (string, *agentRec, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	get := func(k string) string {
		if v := md.Get(k); len(v) == 1 {
			return v[0]
		}
		return ""
	}
	id, ts, nonce, sig := get(wire.MDAgentID), get(wire.MDTs), get(wire.MDNonce), get(wire.MDSig)

	g.mu.Lock()
	rec, ok := g.agents[id]
	g.mu.Unlock()
	if !ok {
		return "", nil, status.Error(codes.PermissionDenied, "unknown_agent")
	}
	now := time.Now()
	if err := wire.VerifyConnect(rec.pub, id, ts, nonce, sig, now); err != nil {
		return "", nil, status.Error(codes.Unauthenticated, err.Error())
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	for n, t := range g.nonces { // tiny GC; fine at dev scale
		if now.Sub(t) > 2*wire.MaxClockSkew {
			delete(g.nonces, n)
		}
	}
	key := id + "|" + nonce
	if _, seen := g.nonces[key]; seen {
		return "", nil, status.Error(codes.Unauthenticated, "replayed_nonce")
	}
	g.nonces[key] = now
	return id, rec, nil
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
