package metrics

import (
	"fmt"
	"testing"
)

func TestPeersGroupInboundOutbound(t *testing.T) {
	c, proc := fixture(t)
	hdr := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	// local 10.0.0.5 = 0500000A; listening on :443 (01BB) and :5432 (1538)
	tcp := hdr +
		"   0: 00000000:01BB 00000000:0000 0A 0 0 0 0 0 0 0 0\n" +
		"   1: 00000000:1538 00000000:0000 0A 0 0 0 0 0 0 0 0\n" +
		"   2: 0500000A:01BB 6400A8C0:D431 01 0 0 0 0 0 0 0 0\n" + // 192.168.0.100 -> :443 inbound
		"   3: 0500000A:01BB 6400A8C0:D432 01 0 0 0 0 0 0 0 0\n" +
		"   4: 0500000A:1538 0600000A:9C40 01 0 0 0 0 0 0 0 0\n" + // 10.0.0.6 -> :5432 inbound
		"   5: 0500000A:A001 0700000A:1538 01 0 0 0 0 0 0 0 0\n" + // outbound to 10.0.0.7:5432
		"   6: 0100007F:A002 0100007F:1F90 01 0 0 0 0 0 0 0 0\n" + // loopback: ignored
		"   7: 0500000A:A003 0700000A:1538 06 0 0 0 0 0 0 0 0\n" // TIME_WAIT: ignored
	write(t, proc, "net/tcp", tcp)
	// IPv6: ::ffff:203.0.113.9 (mapped) to :443, and 2001:db8::1 outbound :443
	tcp6 := hdr +
		"   0: 0000000000000000FFFF00000500000A:01BB 0000000000000000FFFF0000097100CB:C000 01 0 0 0 0 0 0 0 0\n" +
		"   1: 000080FE00000000FF00000000000000:B000 B80D0120000000000000000001000000:01BB 01 0 0 0 0 0 0 0 0\n"
	write(t, proc, "net/tcp6", tcp6)

	got := map[string]uint32{}
	for _, p := range c.peers() {
		got[fmt.Sprintf("%v %s:%d", p.Inbound, p.Ip, p.Port)] = p.Conns
	}
	want := map[string]uint32{
		"true 192.168.0.100:443": 2, "true 10.0.0.6:5432": 1, "true 203.0.113.9:443": 1,
		"false 10.0.0.7:5432": 1, "false 2001:db8::1:443": 1,
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %d (all: %v)", k, got[k], got)
		}
	}
}

func TestPeersFoldTheTail(t *testing.T) {
	c, proc := fixture(t)
	tcp := "hdr\n   0: 00000000:0050 00000000:0000 0A 0 0 0 0 0 0 0 0\n"
	for i := 0; i < PeerLimit+10; i++ {
		tcp += fmt.Sprintf("   %d: 0500000A:0050 %02X0000CB:%04X 01 0 0 0 0 0 0 0 0\n", i+1, i+1, 40000+i)
	}
	write(t, proc, "net/tcp", tcp)
	ps := c.peers()
	if len(ps) != PeerLimit+1 || ps[PeerLimit].Ip != "*" || ps[PeerLimit].Conns != 10 || ps[PeerLimit].Port != 80 {
		t.Fatalf("%d peers, last %+v", len(ps), ps[len(ps)-1])
	}
}
