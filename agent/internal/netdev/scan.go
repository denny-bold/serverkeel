package netdev

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// Found is a device that answered the sweep.
type Found struct {
	IP          string `json:"ip"`
	Community   int    `json:"community"` // which of the given communities worked (0-based); the value itself is never echoed
	Name        string `json:"name,omitempty"`
	Description string `json:"description,omitempty"`
	ObjectID    string `json:"object_id,omitempty"`
	Suggest     string `json:"suggest,omitempty"` // a better kind to add it as, when it looks like one
}

// MinPrefix is the largest subnet a sweep may cover (/22 = 1022 addresses).
const MinPrefix = 22

// Scan asks every address in cidr for its SNMP system name with each community (v2c).
func Scan(ctx context.Context, cidr string, communities []string, port int) ([]Found, int, error) {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		if a, err2 := netip.ParseAddr(strings.TrimSpace(cidr)); err2 == nil {
			pfx = netip.PrefixFrom(a, a.BitLen())
		} else {
			return nil, 0, errors.New("write the subnet like 192.168.1.0/24")
		}
	}
	if !pfx.Addr().Is4() {
		return nil, 0, errors.New("only IPv4 subnets can be swept")
	}
	if pfx.Bits() < MinPrefix {
		return nil, 0, fmt.Errorf("sweep at most a /%d (1022 addresses) at a time", MinPrefix)
	}
	if len(communities) == 0 || len(communities) > 3 {
		return nil, 0, errors.New("give one to three SNMP communities")
	}
	pfx = pfx.Masked()
	var hosts []netip.Addr
	for a := pfx.Addr(); pfx.Contains(a); a = a.Next() {
		hosts = append(hosts, a)
	}
	if pfx.Bits() <= 30 && len(hosts) > 2 { // skip network and broadcast addresses
		hosts = hosts[1 : len(hosts)-1]
	}

	var (
		mu    sync.Mutex
		found []Found
		wg    sync.WaitGroup
		sem   = make(chan struct{}, 64)
	)
	for _, h := range hosts {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(ip string) {
			defer wg.Done()
			defer func() { <-sem }()
			for i, c := range communities {
				if f, ok := probe(ctx, ip, port, c); ok {
					f.Community = i
					mu.Lock()
					found = append(found, f)
					mu.Unlock()
					return
				}
			}
		}(h.String())
	}
	wg.Wait()
	sort.Slice(found, func(i, j int) bool {
		a, _ := netip.ParseAddr(found[i].IP)
		b, _ := netip.ParseAddr(found[j].IP)
		return a.Less(b)
	})
	return found, len(hosts), nil
}

func probe(ctx context.Context, ip string, port int, community string) (Found, bool) {
	g, err := snmpClient(ctx, Target{Host: ip, Port: port, Version: "2c", Community: community}, 700*time.Millisecond, 0)
	if err != nil {
		return Found{}, false
	}
	defer g.Conn.Close()
	pkt, err := g.Get([]string{oidSysName, oidSysDescr, oidSysObjectID})
	if err != nil || pkt == nil {
		return Found{}, false
	}
	f := Found{IP: ip}
	for _, v := range pkt.Variables {
		switch v.Name {
		case oidSysName:
			f.Name = trim(text(v), 120)
		case oidSysDescr:
			f.Description = trim(text(v), 200)
		case oidSysObjectID:
			f.ObjectID = strings.TrimPrefix(text(v), ".")
		}
	}
	if f.Name == "" && f.Description == "" && f.ObjectID == "" {
		return Found{}, false
	}
	f.Suggest = suggest(f.Description, f.ObjectID)
	return f, true
}

func suggest(descr, oid string) string {
	d := strings.ToLower(descr)
	switch {
	case strings.Contains(d, "routeros") || strings.HasPrefix(oid, "1.3.6.1.4.1.14988."):
		return "mikrotik"
	case strings.Contains(d, "opnsense"):
		return "opnsense"
	case strings.Contains(d, "pfsense"):
		return "pfsense"
	case strings.Contains(d, "unifi") || strings.HasPrefix(oid, "1.3.6.1.4.1.41112."):
		return "unifi"
	}
	return ""
}
