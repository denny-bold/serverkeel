package metrics

import (
	"math"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) (*Collector, string) {
	t.Helper()
	proc, sys := t.TempDir(), t.TempDir()
	write(t, proc, "loadavg", "0.50 0.40 0.30 2/345 9999\n")
	write(t, proc, "uptime", "3600.55 7000.00\n")
	write(t, proc, "meminfo", "MemTotal:       8000000 kB\nMemFree:  1000000 kB\nMemAvailable:   6000000 kB\nSwapTotal:      2000000 kB\nSwapFree:       1500000 kB\n")
	write(t, proc, "self/mounts", ""+
		"/dev/sda1 / ext4 rw 0 0\n"+
		"/dev/sda1 /var/lib/docker/overlay ext4 rw 0 0\n"+ // skipped prefix
		"/dev/sda1 /srv/bind ext4 rw 0 0\n"+ // bind of same dev
		"/dev/sdb1 /mnt/my\\040data xfs rw 0 0\n"+
		"tmpfs /run tmpfs rw 0 0\n"+
		"overlay /merged overlay rw 0 0\n")
	// physical: sda, sdb; virtual: loop0, dm-0; partition: sda1
	for _, d := range []string{"sda", "sdb", "loop0", "dm-0"} {
		_ = os.MkdirAll(filepath.Join(sys, "block", d), 0o755)
	}
	// eth0 counts; veth/docker skipped; eno1 is enslaved to a bond -> skipped
	_ = os.MkdirAll(filepath.Join(sys, "class/net/eno1"), 0o755)
	_ = os.Symlink("../bond0", filepath.Join(sys, "class/net/eno1/master"))
	c := &Collector{ProcRoot: proc, SysRoot: sys, MaxDisks: 20,
		Statfs: func(path string) (uint64, uint64, uint64, uint64, uint64, error) {
			switch path {
			case "/":
				return 100 << 30, 40 << 30, 35 << 30, 1000, 250, nil // used 60G, avail 35G -> df total 95G
			case "/mnt/my data":
				return 500 << 30, 400 << 30, 400 << 30, 0, 0, nil
			}
			return 0, 0, 0, 0, 0, os.ErrNotExist
		}}
	return c, proc
}

func setCounters(t *testing.T, proc string, user, idle, iowait, rx, tx, rsec, wsec uint64) {
	write(t, proc, "stat", "cpu  "+u(user)+" 0 0 "+u(idle)+" "+u(iowait)+" 0 0 0 0 0\ncpu0 1 1 1 1 1 0 0 0\ncpu1 1 1 1 1 1 0 0 0\nbtime 1795700000\n")
	write(t, proc, "net/dev", "Inter-|   Receive\n face |bytes\n"+
		"    lo: 999999 0 0 0 0 0 0 0 999999 0 0 0 0 0 0 0\n"+
		"  eth0: "+u(rx)+" 0 0 0 0 0 0 0 "+u(tx)+" 0 0 0 0 0 0 0\n"+
		"vethab: 555 0 0 0 0 0 0 0 555 0 0 0 0 0 0 0\n"+
		"docker0: 777 0 0 0 0 0 0 0 777 0 0 0 0 0 0 0\n"+
		"  eno1: 888888 0 0 0 0 0 0 0 888888 0 0 0 0 0 0 0\n")
	write(t, proc, "diskstats", ""+
		"   8 0 sda 1 0 "+u(rsec)+" 0 1 0 "+u(wsec)+" 0 0 0 0\n"+
		"   8 1 sda1 1 0 99999 0 1 0 99999 0 0 0 0\n"+
		"   7 0 loop0 1 0 99999 0 1 0 99999 0 0 0 0\n"+
		" 253 0 dm-0 1 0 99999 0 1 0 99999 0 0 0 0\n")
}

func u(v uint64) string { return strconv.FormatUint(v, 10) }

func TestPointFromTwoSamples(t *testing.T) {
	c, proc := fixture(t)
	t0 := time.Unix(1795700000, 0)
	setCounters(t, proc, 1000, 9000, 100, 0, 0, 0, 0)
	a := c.Sample(t0)
	// +600 user, +300 idle, +100 iowait over 60s => busy 600/1000 = 60%, iowait 10%
	setCounters(t, proc, 1600, 9300, 200, 6_000_000, 1_200_000, 2048, 4096)
	b := c.Sample(t0.Add(60 * time.Second))
	p := c.Point(a, b)

	near := func(name string, got, want float64) {
		if math.Abs(got-want) > 0.01 {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	near("cpu", p.CpuPct, 60)
	near("iowait", p.IowaitPct, 10)
	near("rx", p.NetRxBps, 100_000) // eth0 only
	near("tx", p.NetTxBps, 20_000)
	near("disk read", p.DiskReadBps, 2048*512/60.0) // sda only
	near("disk write", p.DiskWriteBps, 4096*512/60.0)
	if p.IntervalS != 60 || p.CpuCount != 2 || p.Procs != 345 || p.UptimeS != 3600 {
		t.Fatalf("interval/cpus/procs/uptime: %d %d %d %d", p.IntervalS, p.CpuCount, p.Procs, p.UptimeS)
	}
	if p.MemTotalBytes != 8000000*1024 || p.MemUsedBytes != 2000000*1024 || p.SwapUsedBytes != 500000*1024 {
		t.Fatalf("mem: %+v", p)
	}
	if len(p.Disks) != 2 || p.Disks[0].Mount != "/" || p.Disks[1].Mount != "/mnt/my data" {
		t.Fatalf("disks: %+v", p.Disks)
	}
	if p.Disks[0].UsedBytes != 60<<30 || p.Disks[0].TotalBytes != 95<<30 || p.Disks[0].InodesUsedPct != 75 {
		t.Fatalf("df semantics: %+v", p.Disks[0])
	}
}

func TestCounterResetGivesZeroNotGarbage(t *testing.T) {
	c, proc := fixture(t)
	setCounters(t, proc, 5000, 5000, 0, 9_000_000, 9_000_000, 0, 0)
	a := c.Sample(time.Unix(0, 0))
	setCounters(t, proc, 10, 10, 0, 100, 100, 0, 0) // reboot
	p := c.Point(a, c.Sample(time.Unix(60, 0)))
	if p.NetRxBps != 0 || p.CpuPct < 0 || p.CpuPct > 100 {
		t.Fatalf("after reset: %+v", p)
	}
}

func TestQueueBoundedAndRequeue(t *testing.T) {
	q := NewQueue(3)
	for i := int64(1); i <= 5; i++ {
		q.Push(&fleetv1.MetricPoint{TsUnix: i})
	}
	got := q.Drain(10)
	if len(got) != 3 || got[0].TsUnix != 3 || got[2].TsUnix != 5 {
		t.Fatalf("bounded drop-oldest: %v", got)
	}
	q.Push(&fleetv1.MetricPoint{TsUnix: 6})
	q.Requeue(got[1:]) // 4,5 back in front of 6
	got = q.Drain(10)
	if len(got) != 3 || got[0].TsUnix != 4 || got[2].TsUnix != 6 {
		t.Fatalf("requeue order: %v", got)
	}
}
