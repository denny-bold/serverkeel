//go:build windows

package sysinfo

import (
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	kernel32                 = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")
	procGetTickCount64       = kernel32.NewProc("GetTickCount64")
)

// MemoryStatusEx is MEMORYSTATUSEX.
type MemoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

// Memory reads physical memory and the page file.
func Memory() (MemoryStatusEx, bool) {
	m := MemoryStatusEx{}
	m.Length = uint32(unsafe.Sizeof(m))
	r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&m)))
	return m, r != 0
}

// UptimeS is seconds since boot.
func UptimeS() uint64 {
	r, _, _ := procGetTickCount64.Call()
	return uint64(r) / 1000
}

func regString(k registry.Key, name string) string {
	v, _, err := k.GetStringValue(name)
	if err != nil {
		return ""
	}
	return v
}

func ReadHost() Host {
	h := Host{OS: runtime.GOOS, Arch: runtime.GOARCH}
	h.Hostname, _ = os.Hostname()
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		name, disp, build := regString(k, "ProductName"), regString(k, "DisplayVersion"), regString(k, "CurrentBuild")
		ubr, _, _ := k.GetIntegerValue("UBR")
		k.Close()
		// Windows 11 and Server 2025 still say "Windows 10" in ProductName; the build tells them apart.
		if b := atoi(build); b >= 22000 && len(name) >= 10 && name[:10] == "Windows 10" {
			name = "Windows 11" + name[10:]
		}
		h.OSPretty = name
		if disp != "" {
			h.OSPretty += " " + disp
		}
		if build != "" {
			h.Kernel = fmt.Sprintf("%s.%d", build, ubr)
		}
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
		h.MachineID = regString(k, "MachineGuid")
		k.Close()
	}
	return h
}

func ReadSnapshot() Snapshot {
	s := Snapshot{UptimeS: UptimeS()}
	if m, ok := Memory(); ok {
		s.MemTotalBytes, s.MemAvailableBytes = m.TotalPhys, m.AvailPhys
	}
	return s
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return n
		}
		n = n*10 + int(c-'0')
	}
	return n
}
