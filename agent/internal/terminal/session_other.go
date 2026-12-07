//go:build !linux && !windows

package terminal

import "syscall"

func killSession(sid int, sig syscall.Signal) { _ = syscall.Kill(-sid, sig) }
