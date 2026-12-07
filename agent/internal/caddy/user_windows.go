//go:build windows

package caddy

import "os/exec"

func asUser(*exec.Cmd, int, int) {}
