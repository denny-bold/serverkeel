// Package sysinfo reads host facts and a cheap load/memory snapshot from
// /proc on Linux, the registry and kernel32 on Windows.
package sysinfo

type Host struct {
	Hostname  string
	OS        string
	Arch      string
	OSPretty  string
	Kernel    string
	MachineID string
}

type Snapshot struct {
	UptimeS           uint64
	Load1             float64
	Load5             float64
	Load15            float64
	MemTotalBytes     uint64
	MemAvailableBytes uint64
}
