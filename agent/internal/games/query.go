package games

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Players is what a query returns.
type Players struct {
	Online    int      `json:"online"`
	Max       int      `json:"max"`
	Names     []string `json:"names"`
	Version   string   `json:"version,omitempty"`
	MOTD      string   `json:"motd,omitempty"`
	Map       string   `json:"map,omitempty"`
	LatencyMS int      `json:"latency_ms"`
}

// Query asks a game server who is playing.
func (m *Manager) Query(ctx context.Context, name string) (*Players, error) {
	g, t, err := m.Load(name)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(g.Port+t.QueryOffset))
	start := time.Now()
	var p *Players
	switch t.Query {
	case "slp":
		p, err = m.querySLP(ctx, addr, g.Port)
	case "a2s":
		p, err = m.queryA2S(ctx, addr)
	case "raknet":
		p, err = m.queryRakNet(ctx, addr)
	case "palworld":
		p, err = m.queryPalworld(ctx, g)
	default:
		return nil, fmt.Errorf("%w: %s doesn't answer player queries", ErrInvalid, t.Name)
	}
	if err != nil {
		return nil, fmt.Errorf("%s isn't answering (%v); it may still be starting", name, err)
	}
	p.LatencyMS = int(time.Since(start).Milliseconds())
	if p.Names == nil {
		p.Names = []string{}
	}
	return p, nil
}

func (m *Manager) conn(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := m.dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}
	return c, nil
}

// ---------------------------------------------------------------- Minecraft Java (server list ping)

func putVarint(b *bytes.Buffer, v int32) {
	u := uint32(v)
	for {
		if u&^0x7f == 0 {
			b.WriteByte(byte(u))
			return
		}
		b.WriteByte(byte(u&0x7f | 0x80))
		u >>= 7
	}
}

func readVarint(r io.ByteReader) (int32, error) {
	var v uint32
	for i := 0; i < 5; i++ {
		c, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		v |= uint32(c&0x7f) << (7 * i)
		if c&0x80 == 0 {
			return int32(v), nil
		}
	}
	return 0, errors.New("varint too long")
}

func packet(id int32, body []byte) []byte {
	var p bytes.Buffer
	putVarint(&p, id)
	p.Write(body)
	var out bytes.Buffer
	putVarint(&out, int32(p.Len()))
	out.Write(p.Bytes())
	return out.Bytes()
}

func (m *Manager) querySLP(ctx context.Context, addr string, port int) (*Players, error) {
	c, err := m.conn(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	var hs bytes.Buffer
	putVarint(&hs, -1) // protocol: any
	putVarint(&hs, 9)
	hs.WriteString("localhost")
	_ = binary.Write(&hs, binary.BigEndian, uint16(port))
	putVarint(&hs, 1) // next state: status
	if _, err := c.Write(append(packet(0, hs.Bytes()), packet(0, nil)...)); err != nil {
		return nil, err
	}
	r := bufio.NewReader(c)
	n, err := readVarint(r)
	if err != nil {
		return nil, err
	}
	if n < 1 || n > 1<<20 {
		return nil, errors.New("bad status packet")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	br := bytes.NewReader(body)
	if id, err := readVarint(br); err != nil || id != 0 {
		return nil, errors.New("bad status packet")
	}
	l, err := readVarint(br)
	if err != nil || int(l) > br.Len() {
		return nil, errors.New("bad status packet")
	}
	js := make([]byte, l)
	_, _ = io.ReadFull(br, js)
	var st struct {
		Version struct {
			Name string `json:"name"`
		} `json:"version"`
		Players struct {
			Max    int `json:"max"`
			Online int `json:"online"`
			Sample []struct {
				Name string `json:"name"`
			} `json:"sample"`
		} `json:"players"`
		Description json.RawMessage `json:"description"`
	}
	if err := json.Unmarshal(js, &st); err != nil {
		return nil, err
	}
	p := &Players{Online: st.Players.Online, Max: st.Players.Max, Version: st.Version.Name, MOTD: stripColors(motd(st.Description))}
	for _, s := range st.Players.Sample {
		p.Names = append(p.Names, s.Name)
	}
	return p, nil
}

// motd flattens a chat component (a string, or {"text","extra":[...]}).
func motd(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var c struct {
		Text  string            `json:"text"`
		Extra []json.RawMessage `json:"extra"`
	}
	if json.Unmarshal(raw, &c) != nil {
		return ""
	}
	out := c.Text
	for _, e := range c.Extra {
		out += motd(e)
	}
	return out
}

// ---------------------------------------------------------------- Steam A2S (Valheim, Counter-Strike 2)

var a2sHeader = []byte{0xff, 0xff, 0xff, 0xff}

func (m *Manager) a2s(c net.Conn, req []byte) ([]byte, error) {
	buf := make([]byte, 1400)
	for try := 0; try < 3; try++ {
		if _, err := c.Write(req); err != nil {
			return nil, err
		}
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		b := buf[:n]
		if len(b) < 5 || !bytes.Equal(b[:4], a2sHeader) {
			return nil, errors.New("bad A2S answer (split answers aren't supported)")
		}
		if b[4] == 0x41 && len(b) >= 9 { // challenge: send again with it
			base := req[:5]
			if req[4] == 0x54 {
				base = req[:len("\xff\xff\xff\xffTSource Engine Query\x00")]
			}
			req = append(append([]byte{}, base...), b[5:9]...)
			continue
		}
		return append([]byte{}, b...), nil
	}
	return nil, errors.New("A2S challenge loop")
}

type a2sReader struct {
	b   []byte
	err bool
}

func (r *a2sReader) byte() byte {
	if len(r.b) < 1 {
		r.err = true
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}

func (r *a2sReader) str() string {
	i := bytes.IndexByte(r.b, 0)
	if i < 0 {
		r.err = true
		return ""
	}
	s := string(r.b[:i])
	r.b = r.b[i+1:]
	return s
}

func (r *a2sReader) skip(n int) {
	if len(r.b) < n {
		r.err = true
		r.b = nil
		return
	}
	r.b = r.b[n:]
}

func (m *Manager) queryA2S(ctx context.Context, addr string) (*Players, error) {
	c, err := m.conn(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	info, err := m.a2s(c, append(append([]byte{}, a2sHeader...), []byte("TSource Engine Query\x00")...))
	if err != nil {
		return nil, err
	}
	if info[4] != 0x49 {
		return nil, fmt.Errorf("unexpected A2S answer 0x%02x", info[4])
	}
	r := &a2sReader{b: info[5:]}
	r.byte() // protocol
	name := r.str()
	mp := r.str()
	r.str() // folder
	r.str() // game
	r.skip(2)
	online, max := int(r.byte()), int(r.byte())
	bots := int(r.byte())
	r.skip(3) // type, os, password
	r.byte()  // vac
	version := r.str()
	if r.err {
		return nil, errors.New("short A2S_INFO answer")
	}
	p := &Players{Online: online - bots, Max: max, MOTD: name, Map: mp, Version: version}
	if p.Online < 0 {
		p.Online = online
	}
	// Names are a second query; not every server answers it.
	if pl, err := m.a2s(c, append(append([]byte{}, a2sHeader...), 0x55, 0xff, 0xff, 0xff, 0xff)); err == nil && pl[4] == 0x44 {
		r := &a2sReader{b: pl[5:]}
		n := int(r.byte())
		for i := 0; i < n && !r.err; i++ {
			r.byte()
			nm := r.str()
			r.skip(8)
			if nm != "" && !r.err {
				p.Names = append(p.Names, nm)
			}
		}
	}
	return p, nil
}

// ---------------------------------------------------------------- Bedrock (RakNet unconnected ping)

var raknetMagic = []byte{0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78}

func (m *Manager) queryRakNet(ctx context.Context, addr string) (*Players, error) {
	c, err := m.conn(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	var req bytes.Buffer
	req.WriteByte(0x01)
	_ = binary.Write(&req, binary.BigEndian, time.Now().UnixMilli())
	req.Write(raknetMagic)
	_ = binary.Write(&req, binary.BigEndian, rand.Uint64())
	if _, err := c.Write(req.Bytes()); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	b := buf[:n]
	if len(b) < 35 || b[0] != 0x1c {
		return nil, errors.New("bad RakNet pong")
	}
	l := int(binary.BigEndian.Uint16(b[33:35]))
	if 35+l > len(b) {
		return nil, errors.New("short RakNet pong")
	}
	f := strings.Split(string(b[35:35+l]), ";")
	if len(f) < 6 {
		return nil, errors.New("bad RakNet pong")
	}
	online, _ := strconv.Atoi(f[4])
	max, _ := strconv.Atoi(f[5])
	p := &Players{Online: online, Max: max, MOTD: f[1], Version: f[3]}
	if len(f) > 7 {
		p.Map = f[7]
	}
	return p, nil
}

// ---------------------------------------------------------------- Palworld (REST API)

func (m *Manager) queryPalworld(ctx context.Context, g *Game) (*Players, error) {
	ip, err := m.inspect(ctx, Container(g.Name))
	if err != nil {
		return nil, err
	}
	hc := &http.Client{Transport: &http.Transport{DialContext: m.dial}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string, v any) error {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(ip, "8212")+path, nil)
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("admin:"+g.RCON)))
		res, err := hc.Do(req)
		if err != nil {
			return err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return fmt.Errorf("REST API answered %d", res.StatusCode)
		}
		return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(v)
	}
	var info struct {
		Version    string `json:"version"`
		ServerName string `json:"servername"`
	}
	var pl struct {
		Players []struct {
			Name string `json:"name"`
		} `json:"players"`
	}
	if err := get("/v1/api/players", &pl); err != nil {
		return nil, err
	}
	_ = get("/v1/api/info", &info)
	p := &Players{Online: len(pl.Players), Version: info.Version, MOTD: info.ServerName}
	if n, err := strconv.Atoi(g.Settings["PLAYERS"]); err == nil {
		p.Max = n
	}
	for _, x := range pl.Players {
		p.Names = append(p.Names, x.Name)
	}
	return p, nil
}
