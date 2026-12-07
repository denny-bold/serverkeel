package games

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRunner struct {
	mu    sync.Mutex
	calls []string
	ps    string
	stats string
	run   string // docker inspect .State.Running
}

func (f *fakeRunner) Run(_ context.Context, _ string, out io.Writer, name string, args ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, line)
	switch {
	case strings.HasPrefix(line, "docker ps"):
		io.WriteString(out, f.ps)
	case strings.HasPrefix(line, "docker stats"):
		io.WriteString(out, f.stats)
	case strings.Contains(line, "{{.State.Running}}"):
		io.WriteString(out, f.run)
	}
	return nil
}

func (f *fakeRunner) has(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

func newManager(t *testing.T) (*Manager, *fakeRunner) {
	r := &fakeRunner{}
	m := &Manager{Dir: t.TempDir(), Runner: r, PortFree: func(int, string) bool { return true },
		Now: func() time.Time { return time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC) }}
	return m, r
}

func TestTemplatesAreConsistent(t *testing.T) {
	for id, tp := range Templates {
		if tp.ID != id || tp.Name == "" || tp.Image == "" || len(tp.Ports) == 0 || len(tp.Volumes) == 0 {
			t.Errorf("%s: incomplete template", id)
		}
		if tp.MemoryMB < tp.MinMemoryMB {
			t.Errorf("%s: suggested memory below the minimum", id)
		}
		if _, err := tp.Settings(nil); err != nil && !strings.Contains(err.Error(), "required") {
			t.Errorf("%s: defaults don't validate: %v", id, err)
		}
		if tp.Console == "rcon" && !strings.Contains(strings.Join(values(tp.Env), " "), "{{RCON}}") && tp.RCONFile == "" {
			t.Errorf("%s: rcon console without a password", id)
		}
	}
}

func TestSettingsValidation(t *testing.T) {
	mc := Templates["minecraft"]
	s, err := mc.Settings(map[string]string{"MAX_PLAYERS": "50", "PVP": "no"})
	if err != nil || s["MAX_PLAYERS"] != "50" || s["PVP"] != "false" || s["TYPE"] != "PAPER" {
		t.Fatalf("settings = %v, %v", s, err)
	}
	for _, bad := range []map[string]string{
		{"MAX_PLAYERS": "9999"}, {"TYPE": "BUKKIT"}, {"MOTD": "hi $(rm -rf /)"}, {"MOTD": "a\nb"}, {"EULA": "FALSE"}, {"VERSION": "1.21; ls"},
	} {
		if _, err := mc.Settings(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	if _, err := Templates["valheim"].Settings(map[string]string{"SERVER_PASS": "abc"}); err == nil {
		t.Error("short Valheim password accepted")
	}
}

func TestCreateWritesProjectAndStarts(t *testing.T) {
	m, r := newManager(t)
	var out bytes.Buffer
	g, err := m.Create(context.Background(), Spec{Name: "mc1", Template: "minecraft", Port: 25570, MemoryMB: 4096, CPUs: 2, Settings: map[string]string{"MOTD": "Hello"}}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if g.RCON == "" || len(g.RCON) != 32 {
		t.Fatalf("rcon password = %q", g.RCON)
	}
	compose, _ := os.ReadFile(filepath.Join(m.Dir, "mc1", "compose.yml"))
	for _, want := range []string{"image: itzg/minecraft-server:latest", "container_name: fleet-game-mc1", "mem_limit: 4096m", "cpus: 2", `"25570:25565/tcp"`, "./data:/data", "env_file: [game.env]"} {
		if !strings.Contains(string(compose), want) {
			t.Errorf("compose.yml has no %q:\n%s", want, compose)
		}
	}
	env, _ := os.ReadFile(filepath.Join(m.Dir, "mc1", "game.env"))
	for _, want := range []string{"EULA=TRUE", "MEMORY=3276M", "MOTD=Hello", "RCON_PASSWORD=" + g.RCON} {
		if !strings.Contains(string(env), want) {
			t.Errorf("game.env has no %q", want)
		}
	}
	if fi, _ := os.Stat(filepath.Join(m.Dir, "mc1", "game.json")); fi.Mode().Perm() != 0o600 {
		t.Errorf("game.json mode %v", fi.Mode().Perm())
	}
	if !r.has("compose -p fleet-game-mc1") || !r.has("up -d") {
		t.Errorf("calls = %v", r.calls)
	}
	if _, err := m.Create(context.Background(), Spec{Name: "mc1", Template: "minecraft", Port: 25580}, &out); err == nil {
		t.Error("duplicate name accepted")
	}
	// Another game on the same port is refused even though nothing listens (stopped game).
	if _, err := m.Create(context.Background(), Spec{Name: "mc2", Template: "minecraft", Port: 25570}, &out); err == nil || !strings.Contains(err.Error(), "mc1") {
		t.Errorf("port clash: %v", err)
	}
}

func TestSamePortsAndFactorioRCONFile(t *testing.T) {
	m, _ := newManager(t)
	g, err := m.Create(context.Background(), Spec{Name: "pal", Template: "palworld", Port: 8300, MemoryMB: 8192}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	compose, _ := os.ReadFile(filepath.Join(m.Dir, "pal", "compose.yml"))
	env, _ := os.ReadFile(filepath.Join(m.Dir, "pal", "game.env"))
	if !strings.Contains(string(compose), `"8300:8300/udp"`) || !strings.Contains(string(compose), `"8301:8301/udp"`) || !strings.Contains(string(env), "QUERY_PORT=8301") || !strings.Contains(string(env), "ADMIN_PASSWORD="+g.RCON) {
		t.Errorf("palworld:\n%s\n%s", compose, env)
	}
	f, err := m.Create(context.Background(), Spec{Name: "fac", Template: "factorio", Port: 34200}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := os.ReadFile(filepath.Join(m.Dir, "fac", "data", "config", "rconpw"))
	if strings.TrimSpace(string(pw)) != f.RCON {
		t.Errorf("rconpw = %q", pw)
	}
	if _, err := m.Create(context.Background(), Spec{Name: "low", Template: "palworld", Port: 8400, MemoryMB: 1024}, io.Discard); err == nil {
		t.Error("too little memory accepted")
	}
	m.PortFree = func(p int, proto string) bool { return !(p == 8501 && proto == "udp") }
	if _, err := m.Create(context.Background(), Spec{Name: "busy", Template: "palworld", Port: 8500, MemoryMB: 8192}, io.Discard); err == nil || !strings.Contains(err.Error(), "8501/udp") {
		t.Errorf("busy port: %v", err)
	}
}

func TestSetKeepsSettingsAndChangesPort(t *testing.T) {
	m, r := newManager(t)
	if _, err := m.Create(context.Background(), Spec{Name: "mc", Template: "minecraft", Port: 25565, Settings: map[string]string{"MOTD": "Old"}}, io.Discard); err != nil {
		t.Fatal(err)
	}
	// The game's own ports are in use by itself.
	m.PortFree = func(p int, _ string) bool { return p != 25565 }
	g, err := m.Set(context.Background(), Spec{Name: "mc", Port: 25566, MemoryMB: 6144, Settings: map[string]string{"MAX_PLAYERS": "40"}}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if g.Port != 25566 || g.MemoryMB != 6144 || g.Settings["MOTD"] != "Old" || g.Settings["MAX_PLAYERS"] != "40" {
		t.Errorf("game = %+v", g)
	}
	if !r.has("--force-recreate") {
		t.Error("not recreated")
	}
	if _, err := m.Set(context.Background(), Spec{Name: "mc", Settings: map[string]string{"NOPE": "1"}}, io.Discard); err == nil {
		t.Error("unknown setting accepted")
	}
}

func TestListParsesDocker(t *testing.T) {
	m, r := newManager(t)
	if _, err := m.Create(context.Background(), Spec{Name: "mc", Template: "minecraft", Port: 25565}, io.Discard); err != nil {
		t.Fatal(err)
	}
	r.ps = `{"Names":"fleet-game-mc","State":"running","Status":"Up 2 hours"}` + "\n"
	r.stats = `{"Name":"fleet-game-mc","CPUPerc":"12.50%","MemUsage":"1.5GiB / 4GiB"}` + "\n"
	list, err := m.List(context.Background())
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	s := list[0]
	if s.State != "running" || s.CPUPercent != 12.5 || s.MemUsedMB != 1536 || s.Ports[0] != "25565/tcp" {
		t.Errorf("status = %+v", s)
	}
}

func TestBackupRestoreRoundTrip(t *testing.T) {
	m, r := newManager(t)
	if _, err := m.Create(context.Background(), Spec{Name: "val", Template: "valheim", Port: 2456, Settings: map[string]string{"SERVER_PASS": "secret1"}}, io.Discard); err != nil {
		t.Fatal(err)
	}
	world := filepath.Join(m.Dir, "val", "data", "worlds", "Dedicated.db")
	os.MkdirAll(filepath.Dir(world), 0o755)
	os.WriteFile(world, []byte("v1"), 0o644)
	os.WriteFile(filepath.Join(m.Dir, "val", "server", "big.bin"), []byte("server files"), 0o644)
	r.run = "true"
	b, err := m.MakeBackup(context.Background(), "val", 2, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !r.has(" stop") || !r.has(" start") {
		t.Errorf("valheim backup should stop and start: %v", r.calls)
	}
	os.WriteFile(world, []byte("v2"), 0o644)
	if err := m.Restore(context.Background(), "val", b.File, io.Discard); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(world); string(got) != "v1" {
		t.Errorf("restored world = %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(m.Dir, "val", "data.before-restore", "worlds", "Dedicated.db")); string(got) != "v2" {
		t.Errorf("previous copy = %q", got)
	}
	if _, err := os.Stat(filepath.Join(m.Dir, "val", "server", "big.bin")); err != nil {
		t.Error("server files touched")
	}
	// Retention keeps the newest two.
	for i := 1; i <= 3; i++ {
		tm := time.Date(2026, 12, 2, 10, i, 0, 0, time.UTC)
		m.Now = func() time.Time { return tm }
		if _, err := m.MakeBackup(context.Background(), "val", 2, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	list, _ := m.Backups("val")
	if len(list) != 2 || list[0].File != "20261202-100300.tar.gz" {
		t.Errorf("backups = %+v", list)
	}
	if err := m.Restore(context.Background(), "val", "../../etc/passwd", io.Discard); err == nil {
		t.Error("bad file name accepted")
	}
	if _, err := m.MakeBackup(context.Background(), "nope", 1, io.Discard); err == nil {
		t.Error("unknown game")
	}
}

// ---------------------------------------------------------------- RCON

func fakeRCON(t *testing.T, password string, reply func(cmd string) []string, sentinel bool) net.Conn {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cli, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := l.Accept()
	l.Close()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		defer srv.Close()
		for {
			id, typ, body, err := rconRead(srv)
			if err != nil {
				return
			}
			switch typ {
			case rconAuth:
				if body == password {
					rconWrite(srv, id, rconAuthResp, "")
				} else {
					rconWrite(srv, -1, rconAuthResp, "")
				}
			case rconExec:
				if id == 3 {
					if sentinel {
						rconWrite(srv, 3, rconValue, "")
					}
					continue
				}
				for _, part := range reply(body) {
					rconWrite(srv, id, rconValue, part)
				}
			}
		}
	}()
	return cli
}

func TestRCON(t *testing.T) {
	c := fakeRCON(t, "pw", func(cmd string) []string {
		return []string{"§aThere are 2 of a max of 20 players online: ", "alice, bob"}
	}, true)
	got, err := RCON(c, "pw", "list")
	if err != nil || got != "There are 2 of a max of 20 players online: alice, bob" {
		t.Fatalf("%q %v", got, err)
	}
	// No sentinel echo: ends on the pause.
	c = fakeRCON(t, "pw", func(cmd string) []string { return []string{"ok"} }, false)
	if got, err := RCON(c, "pw", "Save"); err != nil || got != "ok" {
		t.Fatalf("%q %v", got, err)
	}
	c = fakeRCON(t, "pw", func(string) []string { return nil }, true)
	if _, err := RCON(c, "wrong", "list"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("bad password: %v", err)
	}
}

func TestConsoleUsesContainerIP(t *testing.T) {
	m, _ := newManager(t)
	g, err := m.Create(context.Background(), Spec{Name: "mc", Template: "minecraft", Port: 25565}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	m.Inspect = func(_ context.Context, name string) ([]string, error) { return []string{"172.18.0.5"}, nil }
	var dialed string
	m.Dial = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = addr
		return fakeRCON(t, g.RCON, func(cmd string) []string { return []string{"ran " + cmd} }, true), nil
	}
	got, err := m.Console(context.Background(), "mc", "say hi")
	if err != nil || got != "ran say hi" || dialed != "172.18.0.5:25575" {
		t.Fatalf("%q %v %s", got, err, dialed)
	}
	if _, err := m.Console(context.Background(), "mc", "a\nb"); err == nil {
		t.Error("multi-line command accepted")
	}
	if _, err := m.Create(context.Background(), Spec{Name: "sat", Template: "satisfactory", Port: 7777, MemoryMB: 8192}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Console(context.Background(), "sat", "list"); err == nil {
		t.Error("console on a game without one")
	}
}

// ---------------------------------------------------------------- queries

func TestQuerySLP(t *testing.T) {
	m, _ := newManager(t)
	if _, err := m.Create(context.Background(), Spec{Name: "mc", Template: "minecraft", Port: 25565}, io.Discard); err != nil {
		t.Fatal(err)
	}
	m.Dial = func(context.Context, string, string) (net.Conn, error) {
		srv, cli := net.Pipe()
		go func() {
			defer srv.Close()
			r := bufio.NewReader(srv)
			for i := 0; i < 2; i++ { // handshake, status request
				n, _ := readVarint(r)
				io.ReadFull(r, make([]byte, n))
			}
			js, _ := json.Marshal(map[string]any{"version": map[string]any{"name": "Paper 1.21.10"}, "players": map[string]any{"max": 20, "online": 1, "sample": []any{map[string]any{"name": "alice", "id": "x"}}},
				"description": map[string]any{"text": "§6Hello ", "extra": []any{map[string]any{"text": "world"}}}})
			var body bytes.Buffer
			putVarint(&body, int32(len(js)))
			body.Write(js)
			srv.Write(packet(0, body.Bytes()))
		}()
		return cli, nil
	}
	p, err := m.Query(context.Background(), "mc")
	if err != nil {
		t.Fatal(err)
	}
	if p.Online != 1 || p.Max != 20 || p.Names[0] != "alice" || p.MOTD != "Hello world" || p.Version != "Paper 1.21.10" {
		t.Errorf("players = %+v", p)
	}
}

func TestQueryA2SWithChallenge(t *testing.T) {
	m, _ := newManager(t)
	if _, err := m.Create(context.Background(), Spec{Name: "val", Template: "valheim", Port: 2456, Settings: map[string]string{"SERVER_PASS": "secret1"}}, io.Discard); err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := buf[:n]
			switch {
			case req[4] == 0x54 && n == 25: // no challenge yet
				pc.WriteTo([]byte{0xff, 0xff, 0xff, 0xff, 0x41, 1, 2, 3, 4}, addr)
			case req[4] == 0x54:
				var b bytes.Buffer
				b.Write([]byte{0xff, 0xff, 0xff, 0xff, 0x49, 17})
				b.WriteString("My Valheim\x00Dedicated\x00valheim\x00Valheim\x00")
				b.Write([]byte{0, 0, 3, 10, 0, 'd', 'l', 0, 1})
				b.WriteString("0.220.5\x00")
				pc.WriteTo(b.Bytes(), addr)
			case req[4] == 0x55 && binary.LittleEndian.Uint32(req[5:9]) == 0xffffffff:
				pc.WriteTo([]byte{0xff, 0xff, 0xff, 0xff, 0x41, 9, 9, 9, 9}, addr)
			case req[4] == 0x55:
				var b bytes.Buffer
				b.Write([]byte{0xff, 0xff, 0xff, 0xff, 0x44, 1, 0})
				b.WriteString("Ragnar\x00")
				b.Write(make([]byte, 8))
				pc.WriteTo(b.Bytes(), addr)
			}
		}
	}()
	m.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, pc.LocalAddr().String())
	}
	p, err := m.Query(context.Background(), "val")
	if err != nil {
		t.Fatal(err)
	}
	if p.Online != 3 || p.Max != 10 || p.MOTD != "My Valheim" || p.Version != "0.220.5" || len(p.Names) != 1 || p.Names[0] != "Ragnar" {
		t.Errorf("players = %+v", p)
	}
}

func TestQueryRakNet(t *testing.T) {
	m, _ := newManager(t)
	if _, err := m.Create(context.Background(), Spec{Name: "br", Template: "minecraft-bedrock", Port: 19132}, io.Discard); err != nil {
		t.Fatal(err)
	}
	m.Dial = func(context.Context, string, string) (net.Conn, error) {
		srv, cli := net.Pipe()
		go func() {
			defer srv.Close()
			buf := make([]byte, 64)
			srv.Read(buf)
			s := "MCPE;Bedrock server;800;1.21.120;2;10;123;world;Survival;1;19132;19133;"
			var b bytes.Buffer
			b.WriteByte(0x1c)
			b.Write(make([]byte, 16))
			b.Write(raknetMagic)
			binary.Write(&b, binary.BigEndian, uint16(len(s)))
			b.WriteString(s)
			srv.Write(b.Bytes())
		}()
		return cli, nil
	}
	p, err := m.Query(context.Background(), "br")
	if err != nil || p.Online != 2 || p.Max != 10 || p.MOTD != "Bedrock server" || p.Version != "1.21.120" || p.Map != "world" {
		t.Fatalf("%+v %v", p, err)
	}
}
