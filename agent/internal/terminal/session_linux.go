//go:build linux

package terminal

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

// killSession signals every process whose session id is sid (field 6 of
// /proc/<pid>/stat), which covers background jobs and their children.
func killSession(sid int, sig syscall.Signal) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		_ = syscall.Kill(-sid, sig)
		return
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/stat")
		if err != nil {
			continue
		}
		// comm (field 2) may contain spaces/parens: parse after the last ')'.
		rest := string(b)
		if i := strings.LastIndexByte(rest, ')'); i >= 0 {
			rest = rest[i+1:]
		}
		f := strings.Fields(rest) // state ppid pgrp session ...
		if len(f) >= 4 {
			if s, _ := strconv.Atoi(f[3]); s == sid {
				_ = syscall.Kill(pid, sig)
			}
		}
	}
}
