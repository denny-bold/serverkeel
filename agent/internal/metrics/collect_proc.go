//go:build !windows

package metrics

import (
	"strconv"
	"strings"
	"time"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

func (c *Collector) Sample(now time.Time) Sample {
	s := Sample{At: now}
	s.cpuTotal, s.cpuIdle, s.cpuIowait, s.cpuCount = c.cpu()
	s.netRx, s.netTx = c.net()
	s.diskRead, s.diskWritten = c.diskIO()
	return s
}

// Point builds the metric point for the interval prev -> cur.
func (c *Collector) Point(prev, cur Sample) *fleetv1.MetricPoint {
	dt := cur.At.Sub(prev.At).Seconds()
	p := &fleetv1.MetricPoint{
		TsUnix:    cur.At.Unix(),
		IntervalS: uint32(dt + 0.5),
		CpuCount:  uint32(cur.cpuCount),
	}
	if dTotal := delta(prev.cpuTotal, cur.cpuTotal); dTotal > 0 {
		dIdle := delta(prev.cpuIdle, cur.cpuIdle)
		p.CpuPct = clampPct(100 * float64(dTotal-min(dIdle, dTotal)) / float64(dTotal))
		p.IowaitPct = clampPct(100 * float64(delta(prev.cpuIowait, cur.cpuIowait)) / float64(dTotal))
	}
	if dt > 0 {
		p.NetRxBps = float64(delta(prev.netRx, cur.netRx)) / dt
		p.NetTxBps = float64(delta(prev.netTx, cur.netTx)) / dt
		p.DiskReadBps = float64(delta(prev.diskRead, cur.diskRead)) / dt
		p.DiskWriteBps = float64(delta(prev.diskWritten, cur.diskWritten)) / dt
	}
	p.Load1, p.Load5, p.Load15, p.Procs = c.loadavg()
	mem := c.meminfo()
	p.MemTotalBytes = mem["MemTotal"]
	if avail, ok := mem["MemAvailable"]; ok && avail <= p.MemTotalBytes {
		p.MemUsedBytes = p.MemTotalBytes - avail
	}
	p.SwapTotalBytes = mem["SwapTotal"]
	if free := mem["SwapFree"]; free <= p.SwapTotalBytes {
		p.SwapUsedBytes = p.SwapTotalBytes - free
	}
	if f := strings.Fields(c.read("uptime")); len(f) > 0 {
		v, _ := strconv.ParseFloat(f[0], 64)
		p.UptimeS = uint64(v)
	}
	p.Disks = c.disks()
	p.Peers = c.peers()
	return p
}
