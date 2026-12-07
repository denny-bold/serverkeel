//go:build !windows

package scripts

import (
	"os"
	"os/exec"
	"syscall"
)

// Interpreters a script may use.
var Interpreters = map[string][]string{
	"bash":    {"/bin/bash", "/usr/bin/bash"},
	"sh":      {"/bin/sh", "/usr/bin/sh"},
	"python3": {"/usr/bin/python3", "/usr/local/bin/python3", "/bin/python3"},
}

const interpreterHelp = "interpreter is bash, sh or python3"

func extension(string) string { return "" }

// command runs the script as root in its own process group.
func command(bin, _ string, file string) *exec.Cmd {
	c := exec.Command(bin, file)
	c.Dir = "/root"
	if _, err := os.Stat("/root"); err != nil {
		c.Dir = "/"
	}
	c.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "USER=root", "LOGNAME=root", "SHELL=/bin/bash",
		"LANG=C.UTF-8", "DEBIAN_FRONTEND=noninteractive", "FLEET_CONSOLE=1"}
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	return c
}

// stop signals the whole process group: TERM first, KILL when hard.
func stop(c *exec.Cmd, hard bool) {
	sig := syscall.SIGTERM
	if hard {
		sig = syscall.SIGKILL
	}
	_ = syscall.Kill(-c.Process.Pid, sig)
}
