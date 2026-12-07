// Package metrics samples host counters from /proc and /sys and turns two
// samples into one MetricPoint (averages over the interval). Roots are
// configurable so tests can run against fixture trees.
package metrics

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// Statfs returns total/free/avail blocks scaled to bytes and inode counts.
type StatfsFunc func(path string) (total, free, avail, files, ffree uint64, err error)

type Collector struct {
	ProcRoot string // "/proc"
	SysRoot  string // "/sys"
	Statfs   StatfsFunc
	MaxDisks int
}

func New() *Collector {
	return &Collector{ProcRoot: "/proc", SysRoot: "/sys", Statfs: statfs, MaxDisks: 20}
}

// Sample is a snapshot of monotonic counters.
type Sample struct {
	At          time.Time
	cpuTotal    uint64
	cpuIdle     uint64
	cpuIowait   uint64
	cpuCount    int
	netRx       uint64
	netTx       uint64
	diskRead    uint64 // bytes
	diskWritten uint64
}

// ---------------------------------------------------------------- readers

func (c *Collector) read(rel string) string {
	b, err := os.ReadFile(filepath.Join(c.ProcRoot, rel))
	if err != nil {
		return ""
	}
	return string(b)
}

// cpu parses the aggregate line: user nice system idle iowait irq softirq steal.
// guest/guest_nice are already included in user/nice, so they're skipped.
func (c *Collector) cpu() (total, idle, iowait uint64, count int) {
	for _, line := range strings.Split(c.read("stat"), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] == "cpu" {
			for i := 1; i < len(f) && i <= 8; i++ {
				v, _ := strconv.ParseUint(f[i], 10, 64)
				total += v
				if i == 4 || i == 5 { // idle, iowait
					idle += v
				}
				if i == 5 {
					iowait = v
				}
			}
		} else if strings.HasPrefix(f[0], "cpu") {
			count++
		}
	}
	return
}

func (c *Collector) loadavg() (l1, l5, l15 float64, procs uint32) {
	f := strings.Fields(c.read("loadavg"))
	if len(f) < 4 {
		return
	}
	l1, _ = strconv.ParseFloat(f[0], 64)
	l5, _ = strconv.ParseFloat(f[1], 64)
	l15, _ = strconv.ParseFloat(f[2], 64)
	if _, total, ok := strings.Cut(f[3], "/"); ok {
		n, _ := strconv.ParseUint(total, 10, 32)
		procs = uint32(n)
	}
	return
}

func (c *Collector) meminfo() map[string]uint64 {
	m := map[string]uint64{}
	sc := bufio.NewScanner(strings.NewReader(c.read("meminfo")))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		n, _ := strconv.ParseUint(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
		m[k] = n * 1024
	}
	return m
}

// Interfaces that would double count traffic (bridges, veths, overlays,
// tunnels) are skipped, as is anything enslaved to a bond/bridge.
var skipIfacePrefixes = []string{"lo", "veth", "docker", "br-", "virbr", "cni", "flannel", "cali",
	"tailscale", "wg", "tun", "tap", "fwbr", "fwpr", "fwln", "lxcbr", "kube", "vxlan", "genev"}

func (c *Collector) countIface(name string) bool {
	for _, p := range skipIfacePrefixes {
		if strings.HasPrefix(name, p) {
			return false
		}
	}
	if _, err := os.Lstat(filepath.Join(c.SysRoot, "class/net", name, "master")); err == nil {
		return false
	}
	return true
}

func (c *Collector) net() (rx, tx uint64) {
	for _, line := range strings.Split(c.read("net/dev"), "\n") {
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		f := strings.Fields(rest)
		if len(f) < 9 || !c.countIface(name) {
			continue
		}
		r, _ := strconv.ParseUint(f[0], 10, 64)
		t, _ := strconv.ParseUint(f[8], 10, 64)
		rx += r
		tx += t
	}
	return
}

// diskIO sums whole physical block devices (no partitions, loop, dm, md...).
var skipBlockPrefixes = []string{"loop", "ram", "zram", "dm-", "md", "sr", "fd", "nbd", "zd"}

func (c *Collector) diskIO() (read, written uint64) {
	for _, line := range strings.Split(c.read("diskstats"), "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		name := f[2]
		skip := false
		for _, p := range skipBlockPrefixes {
			if strings.HasPrefix(name, p) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		if _, err := os.Stat(filepath.Join(c.SysRoot, "block", name)); err != nil {
			continue // partition or unknown
		}
		r, _ := strconv.ParseUint(f[5], 10, 64)
		w, _ := strconv.ParseUint(f[9], 10, 64)
		read += r * 512
		written += w * 512
	}
	return
}

var realFS = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true,
	"f2fs": true, "vfat": true, "exfat": true, "ntfs": true, "ntfs3": true, "jfs": true, "reiserfs": true,
	"bcachefs": true, "fuseblk": true}

var skipMountPrefixes = []string{"/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/docker", "/var/lib/containers", "/var/lib/kubelet"}

func (c *Collector) disks() []*fleetv1.DiskUsage {
	var out []*fleetv1.DiskUsage
	seen := map[string]bool{}
	for _, line := range strings.Split(c.read("self/mounts"), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || !realFS[f[2]] {
			continue
		}
		dev, mount, fstype := f[0], unescapeMount(f[1]), f[2]
		skip := false
		for _, p := range skipMountPrefixes {
			if mount == p || strings.HasPrefix(mount, p+"/") {
				skip = true
				break
			}
		}
		if skip || seen[dev] { // bind mounts: keep the first
			continue
		}
		seen[dev] = true
		total, free, avail, files, ffree, err := c.Statfs(mount)
		if err != nil || total == 0 {
			continue
		}
		used := total - free
		d := &fleetv1.DiskUsage{Mount: mount, Fstype: fstype, TotalBytes: used + avail, UsedBytes: used} // df semantics
		if files > 0 {
			d.InodesUsedPct = 100 * float64(files-ffree) / float64(files)
		}
		out = append(out, d)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Mount < out[j].Mount })
	if c.MaxDisks > 0 && len(out) > c.MaxDisks {
		out = out[:c.MaxDisks]
	}
	return out
}

// unescapeMount decodes \040-style octal escapes used in /proc/mounts.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func delta(a, b uint64) uint64 {
	if b < a { // counter reset (reboot, wrap)
		return 0
	}
	return b - a
}

func clampPct(v float64) float64 { return max(0, min(100, v)) }
