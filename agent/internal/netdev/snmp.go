package netdev

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
)

const (
	oidSysDescr    = ".1.3.6.1.2.1.1.1.0"
	oidSysObjectID = ".1.3.6.1.2.1.1.2.0"
	oidSysUpTime   = ".1.3.6.1.2.1.1.3.0"
	oidSysContact  = ".1.3.6.1.2.1.1.4.0"
	oidSysName     = ".1.3.6.1.2.1.1.5.0"
	oidSysLocation = ".1.3.6.1.2.1.1.6.0"
	oidHrUptime    = ".1.3.6.1.2.1.25.1.1.0"

	oidIfTable  = ".1.3.6.1.2.1.2.2.1"
	oidIfXTable = ".1.3.6.1.2.1.31.1.1.1"

	oidHrProcLoad = ".1.3.6.1.2.1.25.3.3.1.2"
	oidHrStorage  = ".1.3.6.1.2.1.25.2.3.1"
	oidHrRAM      = ".1.3.6.1.2.1.25.2.1.2"
	oidUCDMem     = ".1.3.6.1.4.1.2021.4"
	oidCiscoCPU   = ".1.3.6.1.4.1.9.9.109.1.1.1.1.8"
	oidEntPhys    = ".1.3.6.1.2.1.47.1.1.1.1"
	oidLLDPRem    = ".1.0.8802.1.1.2.1.4.1.1"
	oidLLDPLoc    = ".1.0.8802.1.1.2.1.3.7.1"

	maxInterfaces = 1000
	maxNeighbors  = 500
)

func snmpClient(ctx context.Context, t Target, timeout time.Duration, retries int) (*gosnmp.GoSNMP, error) {
	g := &gosnmp.GoSNMP{
		Target:             t.Host,
		Port:               uint16(t.port(161)),
		Transport:          "udp",
		Timeout:            timeout,
		Retries:            retries,
		MaxOids:            gosnmp.MaxOids,
		MaxRepetitions:     25,
		Context:            ctx,
		ExponentialTimeout: false,
	}
	switch t.Version {
	case "1":
		g.Version = gosnmp.Version1
		g.Community = t.Community
	case "", "2c":
		g.Version = gosnmp.Version2c
		g.Community = t.Community
	case "3":
		g.Version = gosnmp.Version3
		g.SecurityModel = gosnmp.UserSecurityModel
		usm := &gosnmp.UsmSecurityParameters{UserName: t.User}
		g.MsgFlags = gosnmp.NoAuthNoPriv
		if t.Auth != "" && t.AuthPass != "" {
			p, ok := map[string]gosnmp.SnmpV3AuthProtocol{"MD5": gosnmp.MD5, "SHA": gosnmp.SHA, "SHA224": gosnmp.SHA224,
				"SHA256": gosnmp.SHA256, "SHA384": gosnmp.SHA384, "SHA512": gosnmp.SHA512}[strings.ToUpper(t.Auth)]
			if !ok {
				return nil, fmt.Errorf("unknown SNMPv3 auth protocol %q", t.Auth)
			}
			usm.AuthenticationProtocol, usm.AuthenticationPassphrase = p, t.AuthPass
			g.MsgFlags = gosnmp.AuthNoPriv
			if t.Priv != "" && t.PrivPass != "" {
				q, ok := map[string]gosnmp.SnmpV3PrivProtocol{"DES": gosnmp.DES, "AES": gosnmp.AES, "AES192": gosnmp.AES192,
					"AES256": gosnmp.AES256, "AES192C": gosnmp.AES192C, "AES256C": gosnmp.AES256C}[strings.ToUpper(t.Priv)]
				if !ok {
					return nil, fmt.Errorf("unknown SNMPv3 privacy protocol %q", t.Priv)
				}
				usm.PrivacyProtocol, usm.PrivacyPassphrase = q, t.PrivPass
				g.MsgFlags = gosnmp.AuthPriv
			}
		}
		g.SecurityParameters = usm
	default:
		return nil, fmt.Errorf("unknown SNMP version %q", t.Version)
	}
	if err := g.Connect(); err != nil {
		return nil, explain(err)
	}
	return g, nil
}

func snmpErr(err error) error {
	s := err.Error()
	switch {
	case strings.Contains(s, "timeout") || strings.Contains(s, "request timeout"):
		return errors.New("no SNMP answer: check the address, that SNMP is on, the community or user, and that this server is allowed to ask")
	case strings.Contains(s, "wrong digest") || strings.Contains(s, "authentication"):
		return errors.New("the device refused the SNMPv3 credentials")
	case strings.Contains(s, "unknown user"):
		return errors.New("the device doesn't know that SNMPv3 user")
	case strings.Contains(s, "decryption"):
		return errors.New("the SNMPv3 privacy password or protocol is wrong")
	}
	return explain(err)
}

func pollSNMP(ctx context.Context, t Target, r *Result) error {
	g, err := snmpClient(ctx, t, 3*time.Second, 1)
	if err != nil {
		return err
	}
	defer g.Conn.Close()

	pkt, err := g.Get([]string{oidSysDescr, oidSysObjectID, oidSysUpTime, oidSysContact, oidSysName, oidSysLocation})
	if err != nil {
		return snmpErr(err)
	}
	for _, v := range pkt.Variables {
		switch v.Name {
		case oidSysDescr:
			r.Description = trim(text(v), 400)
		case oidSysObjectID:
			r.ObjectID = strings.TrimPrefix(text(v), ".")
		case oidSysUpTime:
			if n, ok := integer(v); ok {
				r.UptimeS = i64(n / 100)
			}
		case oidSysContact:
			r.Contact = trim(text(v), 200)
		case oidSysName:
			r.Name = trim(text(v), 200)
		case oidSysLocation:
			r.Location = trim(text(v), 200)
		}
	}
	if r.Name == "" && r.Description == "" && r.ObjectID == "" {
		return errors.New("the device answered but sent no system information")
	}
	if pkt, err := g.Get([]string{oidHrUptime}); err == nil && len(pkt.Variables) == 1 {
		if n, ok := integer(pkt.Variables[0]); ok && n > 0 {
			r.UptimeS = i64(n / 100)
		}
	}

	walk := func(oid string) []gosnmp.SnmpPDU {
		var res []gosnmp.SnmpPDU
		var err error
		if g.Version == gosnmp.Version1 {
			res, err = g.WalkAll(oid)
		} else {
			res, err = g.BulkWalkAll(oid)
		}
		if err != nil && len(res) == 0 && ctx.Err() == nil && !strings.Contains(err.Error(), "NoSuch") {
			r.Notes = append(r.Notes, "couldn't walk "+oid+": "+trim(snmpErr(err).Error(), 120))
		}
		return res
	}
	cols := func(base string, cols ...int) map[int][]gosnmp.SnmpPDU {
		out := map[int][]gosnmp.SnmpPDU{}
		for _, c := range cols {
			out[c] = walk(base + "." + strconv.Itoa(c))
		}
		return out
	}

	ifc := cols(oidIfTable, 2, 3, 5, 6, 7, 8, 10, 14, 16, 20)
	var ifx map[int][]gosnmp.SnmpPDU
	if g.Version != gosnmp.Version1 {
		ifx = cols(oidIfXTable, 1, 6, 10, 15, 18)
	}
	r.Interfaces = buildInterfaces(ifc, ifx)

	r.CPUPct = cpuFrom(walk(oidHrProcLoad), walk)
	r.MemPct = memFrom(walk(oidUCDMem), walk(oidHrStorage))
	model, serial, sw := entityFrom(cols(oidEntPhys, 10, 11, 13))
	r.Model, r.Serial, r.Version = model, serial, sw
	r.Neighbors = lldpFrom(cols(oidLLDPRem, 5, 7, 8, 9), cols(oidLLDPLoc, 3, 4))
	return nil
}

// --- value helpers

func text(v gosnmp.SnmpPDU) string {
	switch x := v.Value.(type) {
	case []byte:
		return strings.TrimRight(string(x), "\x00")
	case string:
		return x
	case nil:
		return ""
	}
	return fmt.Sprint(v.Value)
}

func integer(v gosnmp.SnmpPDU) (int64, bool) {
	switch v.Type {
	case gosnmp.Integer, gosnmp.Counter32, gosnmp.Counter64, gosnmp.Gauge32, gosnmp.TimeTicks, gosnmp.Uinteger32:
		b := gosnmp.ToBigInt(v.Value)
		if b == nil || !b.IsInt64() {
			if b != nil && b.Sign() > 0 {
				return int64(^uint64(0) >> 1), true
			}
			return 0, false
		}
		return b.Int64(), true
	}
	return 0, false
}

func unsigned(v gosnmp.SnmpPDU) (uint64, bool) {
	switch v.Type {
	case gosnmp.Integer, gosnmp.Counter32, gosnmp.Counter64, gosnmp.Gauge32, gosnmp.TimeTicks, gosnmp.Uinteger32:
		b := gosnmp.ToBigInt(v.Value)
		if b == nil || b.Sign() < 0 || b.Cmp(new(big.Int).SetUint64(^uint64(0))) > 0 {
			return 0, false
		}
		return b.Uint64(), true
	}
	return 0, false
}

// index returns the part of the OID after base ("…​.2.17" under ".2" → "17").
func index(name, base string) string {
	name = "." + strings.TrimPrefix(name, ".")
	base = "." + strings.TrimPrefix(base, ".")
	if !strings.HasPrefix(name, base+".") {
		return ""
	}
	return name[len(base)+1:]
}

func byIndex(pdus []gosnmp.SnmpPDU, base string) map[string]gosnmp.SnmpPDU {
	out := make(map[string]gosnmp.SnmpPDU, len(pdus))
	for _, p := range pdus {
		if i := index(p.Name, base); i != "" {
			out[i] = p
		}
	}
	return out
}

func mac(v gosnmp.SnmpPDU) string {
	b, ok := v.Value.([]byte)
	if !ok || len(b) != 6 {
		return ""
	}
	return net.HardwareAddr(b).String()
}

var ifTypes = map[int64]string{6: "ether", 62: "ether", 69: "ether", 117: "ether", 71: "wifi", 135: "vlan", 136: "vlan",
	209: "bridge", 161: "lag", 24: "loopback", 131: "tunnel", 150: "tunnel", 166: "tunnel", 23: "tunnel", 53: "other", 1: "other"}

func buildInterfaces(ifc, ifx map[int][]gosnmp.SnmpPDU) []Interface {
	col := func(m map[int][]gosnmp.SnmpPDU, base string, c int) map[string]gosnmp.SnmpPDU {
		if m == nil {
			return nil
		}
		return byIndex(m[c], base+"."+strconv.Itoa(c))
	}
	descr := col(ifc, oidIfTable, 2)
	typ := col(ifc, oidIfTable, 3)
	speed := col(ifc, oidIfTable, 5)
	phys := col(ifc, oidIfTable, 6)
	admin := col(ifc, oidIfTable, 7)
	oper := col(ifc, oidIfTable, 8)
	inOct := col(ifc, oidIfTable, 10)
	inErr := col(ifc, oidIfTable, 14)
	outOct := col(ifc, oidIfTable, 16)
	outErr := col(ifc, oidIfTable, 20)
	name := col(ifx, oidIfXTable, 1)
	hcIn := col(ifx, oidIfXTable, 6)
	hcOut := col(ifx, oidIfXTable, 10)
	high := col(ifx, oidIfXTable, 15)
	alias := col(ifx, oidIfXTable, 18)

	idx := make([]int, 0, len(descr))
	for k := range descr {
		if n, err := strconv.Atoi(k); err == nil {
			idx = append(idx, n)
		}
	}
	sort.Ints(idx)
	if len(idx) > maxInterfaces {
		idx = idx[:maxInterfaces]
	}
	out := make([]Interface, 0, len(idx))
	for _, n := range idx {
		k := strconv.Itoa(n)
		in := Interface{Name: text(descr[k])}
		if v, ok := name[k]; ok && text(v) != "" {
			in.Name = text(v)
			if d := text(descr[k]); d != "" && d != in.Name {
				in.Alias = d
			}
		}
		if v, ok := alias[k]; ok && text(v) != "" {
			in.Alias = text(v)
		}
		if v, ok := typ[k]; ok {
			t, _ := integer(v)
			in.Type = ifTypes[t]
			if in.Type == "" {
				in.Type = "other"
			}
		}
		if v, ok := high[k]; ok {
			if s, ok := integer(v); ok && s > 0 {
				in.SpeedMbps = s
			}
		}
		if v, ok := speed[k]; ok && in.SpeedMbps == 0 {
			if s, ok := integer(v); ok && s > 0 && s < 4294967295 {
				in.SpeedMbps = s / 1_000_000
			}
		}
		in.MAC = mac(phys[k])
		if v, ok := admin[k]; ok {
			s, _ := integer(v)
			in.AdminUp = s == 1
		}
		if v, ok := oper[k]; ok {
			s, _ := integer(v)
			in.Up = s == 1
		}
		counter := func(hc, c map[string]gosnmp.SnmpPDU) *uint64 {
			if v, ok := hc[k]; ok {
				if u, ok := unsigned(v); ok {
					return &u
				}
			}
			if v, ok := c[k]; ok {
				if u, ok := unsigned(v); ok {
					return &u
				}
			}
			return nil
		}
		in.InBytes = counter(hcIn, inOct)
		in.OutBytes = counter(hcOut, outOct)
		in.InErrors = counter(nil, inErr)
		in.OutErrors = counter(nil, outErr)
		out = append(out, in)
	}
	return out
}

func cpuFrom(hr []gosnmp.SnmpPDU, walk func(string) []gosnmp.SnmpPDU) *float64 {
	avg := func(p []gosnmp.SnmpPDU) *float64 {
		var sum float64
		n := 0
		for _, v := range p {
			if x, ok := integer(v); ok && x >= 0 && x <= 100 {
				sum += float64(x)
				n++
			}
		}
		if n == 0 {
			return nil
		}
		return f64(sum / float64(n))
	}
	if c := avg(hr); c != nil {
		return c
	}
	return avg(walk(oidCiscoCPU))
}

func memFrom(ucd, hr []gosnmp.SnmpPDU) *float64 {
	u := byIndex(ucd, oidUCDMem)
	get := func(k string) (float64, bool) {
		if v, ok := u[k]; ok {
			if n, ok := integer(v); ok {
				return float64(n), true
			}
		}
		return 0, false
	}
	if total, ok := get("5.0"); ok && total > 0 {
		avail, _ := get("6.0")
		buf, _ := get("14.0")
		cached, _ := get("15.0")
		used := total - avail - buf - cached
		if used < 0 {
			used = total - avail
		}
		return f64(100 * used / total)
	}
	h := byIndex(hr, oidHrStorage)
	for k, v := range h {
		if !strings.HasPrefix(k, "2.") || strings.TrimPrefix(text(v), ".") != strings.TrimPrefix(oidHrRAM, ".") {
			continue
		}
		i := strings.TrimPrefix(k, "2.")
		size, ok1 := integer(h["5."+i])
		used, ok2 := integer(h["6."+i])
		if ok1 && ok2 && size > 0 {
			return f64(100 * float64(used) / float64(size))
		}
	}
	return nil
}

func entityFrom(c map[int][]gosnmp.SnmpPDU) (model, serial, sw string) {
	first := func(pdus []gosnmp.SnmpPDU, base string) string {
		m := byIndex(pdus, base)
		keys := make([]int, 0, len(m))
		for k := range m {
			if n, err := strconv.Atoi(k); err == nil {
				keys = append(keys, n)
			}
		}
		sort.Ints(keys)
		for _, k := range keys {
			if s := strings.TrimSpace(text(m[strconv.Itoa(k)])); s != "" {
				return trim(s, 120)
			}
		}
		return ""
	}
	return first(c[13], oidEntPhys+".13"), first(c[11], oidEntPhys+".11"), first(c[10], oidEntPhys+".10")
}

func lldpFrom(rem, loc map[int][]gosnmp.SnmpPDU) []Neighbor {
	chassis := byIndex(rem[5], oidLLDPRem+".5")
	portID := byIndex(rem[7], oidLLDPRem+".7")
	portDesc := byIndex(rem[8], oidLLDPRem+".8")
	sysName := byIndex(rem[9], oidLLDPRem+".9")
	locID := byIndex(loc[3], oidLLDPLoc+".3")
	locDesc := byIndex(loc[4], oidLLDPLoc+".4")
	keys := make([]string, 0, len(sysName)+len(portID))
	seen := map[string]bool{}
	for _, m := range []map[string]gosnmp.SnmpPDU{sysName, portID} {
		for k := range m {
			if !seen[k] {
				seen[k] = true
				keys = append(keys, k)
			}
		}
	}
	sort.Strings(keys)
	var out []Neighbor
	for _, k := range keys {
		p := strings.Split(k, ".") // timeMark.localPortNum.remIndex
		if len(p) < 3 {
			continue
		}
		local := text(locDesc[p[1]])
		if local == "" {
			local = text(locID[p[1]])
		}
		if local == "" {
			local = "port " + p[1]
		}
		n := Neighbor{Local: trim(local, 80), RemoteName: trim(text(sysName[k]), 120), RemotePort: trim(text(portDesc[k]), 80)}
		if n.RemotePort == "" {
			n.RemotePort = printable(portID[k])
		}
		n.RemoteMAC = mac(chassis[k])
		out = append(out, n)
		if len(out) >= maxNeighbors {
			break
		}
	}
	return out
}

// printable shows an LLDP ID as text, or as a MAC when it's 6 raw bytes.
func printable(v gosnmp.SnmpPDU) string {
	if m := mac(v); m != "" {
		return m
	}
	s := text(v)
	for _, r := range s {
		if r < 32 || r > 126 {
			return ""
		}
	}
	return trim(s, 80)
}
