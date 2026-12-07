//go:build windows

package metrics

import (
	"runtime"
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/denny-bold/fleet-console/agent/internal/sysinfo"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

var procGetSystemTimes = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemTimes")

func ft(f windows.Filetime) uint64 { return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime) }

// cpuTimes: kernel time includes idle time.
func cpuTimes() (total, idle uint64) {
	var i, k, u windows.Filetime
	r, _, _ := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&i)), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&u)))
	if r == 0 {
		return 0, 0
	}
	return ft(k) + ft(u), ft(i)
}

const (
	ifTypeSoftwareLoopback = 24
	ifOperUp               = 1
	ifConnectorPresent     = 0x04 // InterfaceAndOperStatusFlags: a physical connector (real NICs, not virtual adapters)
)

// netBytes sums received/sent bytes of the interfaces that are up, not the
// loopback and not filter or virtual layers stacked on a real adapter.
func netBytes() (rx, tx uint64) {
	var table *windows.MibIfTable2
	if windows.GetIfTable2Ex(windows.MibIfEntryNormal, &table) != nil || table == nil {
		return 0, 0
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	rows := unsafe.Slice(&table.Table[0], table.NumEntries)
	for i := range rows {
		r := &rows[i]
		if r.Type == ifTypeSoftwareLoopback || r.OperStatus != ifOperUp || r.InterfaceAndOperStatusFlags&ifConnectorPresent == 0 {
			continue
		}
		rx += r.InOctets
		tx += r.OutOctets
	}
	return rx, tx
}

func (c *Collector) Sample(now time.Time) Sample {
	s := Sample{At: now}
	s.cpuTotal, s.cpuIdle = cpuTimes()
	s.cpuCount = runtime.NumCPU()
	s.netRx, s.netTx = netBytes()
	return s
}

// Point builds the metric point for the interval prev -> cur.
func (c *Collector) Point(prev, cur Sample) *fleetv1.MetricPoint {
	dt := cur.At.Sub(prev.At).Seconds()
	p := &fleetv1.MetricPoint{TsUnix: cur.At.Unix(), IntervalS: uint32(dt + 0.5), CpuCount: uint32(cur.cpuCount)}
	if dTotal := delta(prev.cpuTotal, cur.cpuTotal); dTotal > 0 {
		dIdle := delta(prev.cpuIdle, cur.cpuIdle)
		p.CpuPct = clampPct(100 * float64(dTotal-min(dIdle, dTotal)) / float64(dTotal))
	}
	if dt > 0 {
		p.NetRxBps = float64(delta(prev.netRx, cur.netRx)) / dt
		p.NetTxBps = float64(delta(prev.netTx, cur.netTx)) / dt
	}
	if m, ok := sysinfo.Memory(); ok {
		p.MemTotalBytes = m.TotalPhys
		p.MemUsedBytes = m.TotalPhys - min(m.AvailPhys, m.TotalPhys)
		// The commit limit minus physical memory is the page file.
		if m.TotalPageFile > m.TotalPhys {
			p.SwapTotalBytes = m.TotalPageFile - m.TotalPhys
			used := (m.TotalPageFile - m.AvailPageFile)
			if used > p.MemUsedBytes {
				p.SwapUsedBytes = min(used-p.MemUsedBytes, p.SwapTotalBytes)
			}
		}
	}
	p.UptimeS = sysinfo.UptimeS()
	p.Disks = c.drives()
	return p
}

// drives lists fixed drives (C:\, D:\ ...) with their size and use.
func (c *Collector) drives() []*fleetv1.DiskUsage {
	buf := make([]uint16, 254)
	n, err := windows.GetLogicalDriveStrings(uint32(len(buf)), &buf[0])
	if err != nil || n == 0 {
		return nil
	}
	var out []*fleetv1.DiskUsage
	// The buffer is NUL-separated: split by hand (UTF16ToString stops at the first NUL).
	start := 0
	for i := 0; i < int(n); i++ {
		if buf[i] != 0 {
			continue
		}
		if i > start {
			root := windows.UTF16ToString(buf[start:i])
			if d := c.drive(root); d != nil {
				out = append(out, d)
			}
		}
		start = i + 1
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Mount < out[j].Mount })
	if c.MaxDisks > 0 && len(out) > c.MaxDisks {
		out = out[:c.MaxDisks]
	}
	return out
}

func (c *Collector) drive(root string) *fleetv1.DiskUsage {
	p, err := windows.UTF16PtrFromString(root)
	if err != nil || windows.GetDriveType(p) != windows.DRIVE_FIXED {
		return nil
	}
	var avail, total, free uint64
	if windows.GetDiskFreeSpaceEx(p, &avail, &total, &free) != nil || total == 0 {
		return nil
	}
	fs := make([]uint16, 64)
	_ = windows.GetVolumeInformation(p, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs)))
	return &fleetv1.DiskUsage{Mount: strings.TrimSuffix(root, `\`), Fstype: strings.ToLower(windows.UTF16ToString(fs)), TotalBytes: total, UsedBytes: total - free}
}
