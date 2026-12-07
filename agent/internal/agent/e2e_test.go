package agent_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/denny-bold/fleet-console/agent/internal/agent"
	"github.com/denny-bold/fleet-console/agent/internal/buildinfo"
	"github.com/denny-bold/fleet-console/agent/internal/config"
	"github.com/denny-bold/fleet-console/agent/internal/devgateway"
	"github.com/denny-bold/fleet-console/license"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
	"github.com/denny-bold/fleet-console/protocol/wire"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// signLicense mirrors License::sign() from the PHP issuer.
func signLicense(t *testing.T, priv ed25519.PrivateKey, maxServers int) string {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"lid": "L-TEST", "customer": "Test Co", "tier": "pro", "max_servers": maxServers,
		"modules": []string{"core"}, "issued": "2026-11-26", "expires": nil, "updates_until": nil,
	})
	b64 := base64.RawURLEncoding
	return b64.EncodeToString(body) + "." + b64.EncodeToString(ed25519.Sign(priv, body))
}

type env struct {
	gw   *devgateway.Gateway
	addr string
	pub  ed25519.PublicKey
}

func startGateway(t *testing.T, maxServers int) env { return startGatewayOpts(t, maxServers, 0) }

func startGatewayOpts(t *testing.T, maxServers int, metricsS uint32) env {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	install := make([]byte, 32)
	_, _ = rand.Read(install)
	g, err := devgateway.New(devgateway.Options{
		LicenseKey: signLicense(t, priv, maxServers), LicensePubKey: pub,
		InstallSecret: install, HeartbeatIntervalS: 1, MetricsIntervalS: metricsS, Log: quiet,
	})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := g.Server()
	go srv.Serve(ln)
	t.Cleanup(srv.Stop)
	return env{gw: g, addr: ln.Addr().String(), pub: pub}
}

func agentCfg(t *testing.T, addr string) config.Config {
	c := config.Defaults()
	c.Gateway, c.DevMode, c.Insecure, c.StateDir = addr, true, true, t.TempDir()
	return c
}

func withPubKey(t *testing.T, pub ed25519.PublicKey) {
	old := buildinfo.LicensePubKey
	buildinfo.LicensePubKey = base64.RawURLEncoding.EncodeToString(pub)
	t.Cleanup(func() { buildinfo.LicensePubKey = old })
}

func waitEvent(t *testing.T, g *devgateway.Gateway, match func(devgateway.Event) bool) devgateway.Event {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case ev := <-g.Events:
			if match(ev) {
				return ev
			}
		case <-deadline:
			t.Fatal("timed out waiting for event")
		}
	}
}

func TestEnrollConnectHeartbeatCommands(t *testing.T) {
	e := startGateway(t, 0)
	withPubKey(t, e.pub) // agent verifies the panel license like a release build
	cfg := agentCfg(t, e.addr)

	tok, _ := e.gw.MintToken(time.Minute)
	id, err := agent.Enroll(context.Background(), cfg, tok, false, quiet)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- agent.New(cfg, id, quiet).Run(ctx) }()

	hb := waitEvent(t, e.gw, func(ev devgateway.Event) bool { return ev.Heartbeat != nil })
	if hb.AgentID != id.AgentID || hb.Heartbeat.GetSeq() != 1 {
		t.Fatalf("unexpected first heartbeat: %+v", hb)
	}

	cases := []struct{ kind, wantErr string }{
		{"ping", ""},
		{"sysinfo", ""},
		{"exec", "not_implemented"},
		{"nope", "unknown_kind"},
	}
	for i, c := range cases {
		cid := "cmd-" + c.kind
		if err := e.gw.Send(id.AgentID, &fleetv1.PanelMessage{Body: &fleetv1.PanelMessage_Command{
			Command: &fleetv1.Command{Id: cid, Kind: c.kind},
		}}); err != nil {
			t.Fatalf("case %d send: %v", i, err)
		}
		ev := waitEvent(t, e.gw, func(ev devgateway.Event) bool { return ev.Result != nil && ev.Result.GetId() == cid })
		if ev.Result.GetError() != c.wantErr || ev.Result.GetOk() != (c.wantErr == "") {
			t.Fatalf("%s: got ok=%v err=%q", c.kind, ev.Result.GetOk(), ev.Result.GetError())
		}
	}

	// Heartbeats keep flowing (interval 1s from Welcome).
	waitEvent(t, e.gw, func(ev devgateway.Event) bool { return ev.Heartbeat != nil && ev.Heartbeat.GetSeq() >= 2 })

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run returned %v", err)
	}
}

func TestTokenFromOtherInstallRejected(t *testing.T) {
	// Same vendor, different install/license => different enroll secret.
	a := startGateway(t, 0)
	b := startGateway(t, 0)
	tok, _ := b.gw.MintToken(time.Minute)
	_, err := agent.Enroll(context.Background(), agentCfg(t, a.addr), tok, false, quiet)
	if status.Code(errorsUnwrap(err)) != codes.PermissionDenied {
		t.Fatalf("want PermissionDenied, got %v", err)
	}
}

func TestTokenSingleUse(t *testing.T) {
	e := startGateway(t, 0)
	tok, _ := e.gw.MintToken(time.Minute)
	if _, err := agent.Enroll(context.Background(), agentCfg(t, e.addr), tok, false, quiet); err != nil {
		t.Fatal(err)
	}
	if _, err := agent.Enroll(context.Background(), agentCfg(t, e.addr), tok, false, quiet); status.Code(errorsUnwrap(err)) != codes.PermissionDenied {
		t.Fatalf("reuse: want PermissionDenied, got %v", err)
	}
}

func TestServerLimit(t *testing.T) {
	e := startGateway(t, 1)
	t1, _ := e.gw.MintToken(time.Minute)
	t2, _ := e.gw.MintToken(time.Minute)
	if _, err := agent.Enroll(context.Background(), agentCfg(t, e.addr), t1, false, quiet); err != nil {
		t.Fatal(err)
	}
	if _, err := agent.Enroll(context.Background(), agentCfg(t, e.addr), t2, false, quiet); status.Code(errorsUnwrap(err)) != codes.ResourceExhausted {
		t.Fatalf("want ResourceExhausted, got %v", err)
	}
}

func TestAgentRejectsForeignLicense(t *testing.T) {
	e := startGateway(t, 0) // licensed by a key the agent doesn't trust
	vendorPub, _, _ := ed25519.GenerateKey(rand.Reader)
	withPubKey(t, vendorPub)
	cfg := agentCfg(t, e.addr)
	tok, _ := e.gw.MintToken(time.Minute)
	if _, err := agent.Enroll(context.Background(), cfg, tok, false, quiet); err == nil {
		t.Fatal("agent accepted a panel license signed by another key")
	}
}

func TestReleaseBuildWithoutKeyRefuses(t *testing.T) {
	e := startGateway(t, 0)
	cfg := agentCfg(t, e.addr)
	cfg.DevMode = false // as in production; Insecure is irrelevant, we fail first
	tok, _ := e.gw.MintToken(time.Minute)
	if _, err := agent.Enroll(context.Background(), cfg, tok, false, quiet); err != agent.ErrNoLicenseKey {
		t.Fatalf("want ErrNoLicenseKey, got %v", err)
	}
}

func TestForgottenAgentStopsWithPermissionDenied(t *testing.T) {
	e := startGateway(t, 0)
	cfg := agentCfg(t, e.addr)
	tok, _ := e.gw.MintToken(time.Minute)
	id, err := agent.Enroll(context.Background(), cfg, tok, false, quiet)
	if err != nil {
		t.Fatal(err)
	}
	e.gw.Forget(id.AgentID)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := agent.New(cfg, id, quiet).Run(ctx); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("want PermissionDenied, got %v", err)
	}
}

func TestConnectReplayRejected(t *testing.T) {
	e := startGateway(t, 0)
	cfg := agentCfg(t, e.addr)
	tok, _ := e.gw.MintToken(time.Minute)
	id, err := agent.Enroll(context.Background(), cfg, tok, false, quiet)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := grpc.NewClient(e.addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := fleetv1.NewAgentGatewayClient(conn)
	md, _ := wire.SignConnect(id.AgentID, id.PrivateKey, time.Now())

	open := func() error {
		ctx, cancel := context.WithTimeout(metadata.NewOutgoingContext(context.Background(), metadata.New(md)), 3*time.Second)
		defer cancel()
		s, err := client.Connect(ctx)
		if err != nil {
			return err
		}
		_, err = s.Recv() // welcome, or the auth error
		return err
	}
	if err := open(); err != nil {
		t.Fatalf("first connect: %v", err)
	}
	if err := open(); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("replay: want Unauthenticated, got %v", err)
	}
}

func TestWireTokenTamperAndExpiry(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	tok, _ := wire.MintToken(secret, "t1", time.Now().Add(time.Minute))
	if _, err := wire.VerifyToken(secret, tok, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := wire.VerifyToken(secret, tok+"x", time.Now()); err != wire.ErrTokenInvalid {
		t.Fatalf("tamper: %v", err)
	}
	if _, err := wire.VerifyToken(secret, tok, time.Now().Add(2*time.Minute)); err != wire.ErrTokenExpired {
		t.Fatalf("expiry: %v", err)
	}
	// Derived secrets from two different license signatures never match.
	s1 := license.DeriveSecret(secret, []byte("sigA"), wire.EnrollInfo)
	s2 := license.DeriveSecret(secret, []byte("sigB"), wire.EnrollInfo)
	if string(s1) == string(s2) {
		t.Fatal("derived secrets collide")
	}
}

// errorsUnwrap digs the gRPC status out of a wrapped error.
func errorsUnwrap(err error) error {
	for err != nil {
		if _, ok := status.FromError(err); ok {
			if s, _ := status.FromError(err); s.Code() != codes.Unknown {
				return err
			}
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return err
		}
		err = u.Unwrap()
	}
	return err
}

func TestMetricsAndEventsFlow(t *testing.T) {
	e := startGatewayOpts(t, 0, 1) // gateway asks for 1s metric points
	cfg := agentCfg(t, e.addr)
	cfg.WatchIntervalS = 1
	tok, _ := e.gw.MintToken(time.Minute)
	id, err := agent.Enroll(context.Background(), cfg, tok, false, quiet)
	if err != nil {
		t.Fatal(err)
	}
	a := agent.New(cfg, id, quiet)
	dir := t.TempDir()
	w := a.Watcher()
	w.P.BootID = filepath.Join(dir, "boot_id")
	w.P.Wtmp = filepath.Join(dir, "wtmp") // doesn't exist yet: read from start when it appears
	w.P.Btmp = filepath.Join(dir, "btmp")
	w.P.PkgLogs = nil
	w.ListFailedUnits = func(context.Context) ([]string, bool) { return nil, false }
	_ = os.WriteFile(w.P.BootID, []byte("b1"), 0o644)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)

	m := waitEvent(t, e.gw, func(ev devgateway.Event) bool { return ev.Metrics != nil && len(ev.Metrics.Points) > 0 })
	p := m.Metrics.Points[0]
	if p.GetMemTotalBytes() == 0 || p.GetCpuCount() == 0 || p.GetIntervalS() == 0 {
		t.Fatalf("metric point looks empty: %+v", p)
	}

	rec := make([]byte, 384)
	rec[0] = 7 // USER_PROCESS
	copy(rec[44:], "denny")
	copy(rec[76:], "10.0.0.5")
	binary.LittleEndian.PutUint32(rec[340:], uint32(time.Now().Unix()))
	_ = os.WriteFile(w.P.Wtmp, rec, 0o644)

	// Other real events may show up too (e.g. disk_high on this host): find the login.
	var login *fleetv1.AgentEvent
	waitEvent(t, e.gw, func(ev devgateway.Event) bool {
		for _, x := range ev.Events.GetEvents() {
			if x.GetType() == "login" {
				login = x
			}
		}
		return login != nil
	})
	if login.GetSummary() != "denny logged in from 10.0.0.5" || login.GetData()["user"] != "denny" {
		t.Fatalf("login event: %+v", login)
	}
	for i := 0; i < 20 && len(w.Pending(10)) > 0; i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if n := len(w.Pending(10)); n != 0 {
		t.Fatalf("delivered events still pending: %d", n)
	}
}
