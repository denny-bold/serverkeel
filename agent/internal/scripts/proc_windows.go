//go:build windows

package scripts

import (
	"os"
	"os/exec"
	"strconv"
	"syscall"
)

// Interpreters a script may use on Windows. Windows PowerShell is always
// there; PowerShell 7 (pwsh) and Python when installed.
var Interpreters = map[string][]string{
	"powershell": {os.Getenv("SystemRoot") + `\System32\WindowsPowerShell\v1.0\powershell.exe`},
	"pwsh":       {os.Getenv("ProgramFiles") + `\PowerShell\7\pwsh.exe`},
	"cmd":        {os.Getenv("SystemRoot") + `\System32\cmd.exe`},
	"python3":    {},
}

const interpreterHelp = "interpreter is powershell, pwsh, cmd or python3"

func extension(interp string) string {
	switch interp {
	case "powershell", "pwsh":
		return ".ps1"
	case "cmd":
		return ".cmd"
	case "python3":
		return ".py"
	}
	return ""
}

// command runs the script as the agent's service account (LocalSystem).
func command(bin, interp, file string) *exec.Cmd {
	var c *exec.Cmd
	switch interp {
	case "powershell", "pwsh":
		c = exec.Command(bin, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file)
	case "cmd":
		c = exec.Command(bin, "/D", "/C", file)
	default:
		c = exec.Command(bin, file)
	}
	c.Dir = os.Getenv("SystemDrive") + `\`
	c.Env = append(os.Environ(), "FLEET_CONSOLE=1")
	c.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
	return c
}

// stop ends the script and everything it started (taskkill /T walks the
// process tree); there is no gentle signal to send first.
func stop(c *exec.Cmd, hard bool) {
	if !hard {
		_ = exec.Command("taskkill", "/T", "/PID", strconv.Itoa(c.Process.Pid)).Run()
		return
	}
	_ = exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(c.Process.Pid)).Run()
}
