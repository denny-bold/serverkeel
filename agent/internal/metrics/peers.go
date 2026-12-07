package metrics

import (
	"encoding/hex"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// PeerLimit is how many remote addresses each direction lists one by one;
// the rest are folded into ip "*" per port.
const PeerLimit = 32

type peerKey struct {
	ip      string
	port    uint32
	inbound bool
}

// peers reads /proc/net/tcp and tcp6: established connections grouped by
// remote address, to a local listening port (inbound) or a remote port
// (outbound). This is what the Map draws between machines.
func (c *Collector) peers() []*fleetv1.Peer {
	type conn struct {
		local, remote netip.AddrPort
	}
	listen := map[uint16]bool{}
	var est []conn
	for _, f := range []string{"net/tcp", "net/tcp6"} {
		for i, line := range strings.Split(c.read(f), "\n") {
			fs := strings.Fields(line)
			if i == 0 || len(fs) < 4 {
				continue
			}
			l, ok1 := procAddr(fs[1])
			r, ok2 := procAddr(fs[2])
			if !ok1 || !ok2 {
				continue
			}
			switch fs[3] {
			case "0A": // LISTEN
				listen[l.Port()] = true
			case "01": // ESTABLISHED
				est = append(est, conn{l, r})
			}
		}
	}
	counts := map[peerKey]uint32{}
	for _, e := range est {
		ra := e.remote.Addr()
		if ra.IsLoopback() || ra.IsUnspecified() || e.local.Addr().IsLoopback() {
			continue
		}
		if listen[e.local.Port()] {
			counts[peerKey{ra.String(), uint32(e.local.Port()), true}]++
		} else {
			counts[peerKey{ra.String(), uint32(e.remote.Port()), false}]++
		}
	}
	var out []*fleetv1.Peer
	for _, inbound := range []bool{true, false} {
		var ks []peerKey
		for k := range counts {
			if k.inbound == inbound {
				ks = append(ks, k)
			}
		}
		sort.Slice(ks, func(i, j int) bool {
			if counts[ks[i]] != counts[ks[j]] {
				return counts[ks[i]] > counts[ks[j]]
			}
			if ks[i].ip != ks[j].ip {
				return ks[i].ip < ks[j].ip
			}
			return ks[i].port < ks[j].port
		})
		rest := map[uint32]uint32{}
		for i, k := range ks {
			if i < PeerLimit {
				out = append(out, &fleetv1.Peer{Ip: k.ip, Port: k.port, Conns: counts[k], Inbound: inbound})
			} else {
				rest[k.port] += counts[k]
			}
		}
		ports := make([]uint32, 0, len(rest))
		for p := range rest {
			ports = append(ports, p)
		}
		sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
		for i, p := range ports {
			if i >= PeerLimit {
				break
			}
			out = append(out, &fleetv1.Peer{Ip: "*", Port: p, Conns: rest[p], Inbound: inbound})
		}
	}
	return out
}

// procAddr decodes "0100007F:0035" (IPv4) or the 32-hex-digit IPv6 form.
// The kernel prints each 32-bit word in host (little-endian) byte order.
func procAddr(s string) (netip.AddrPort, bool) {
	h, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	b, err := hex.DecodeString(h)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	a, _ := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(a.Unmap(), uint16(port)), true
}
