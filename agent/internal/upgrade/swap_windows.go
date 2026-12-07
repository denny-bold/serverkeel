//go:build windows

package upgrade

import (
	"os"

	"golang.org/x/sys/windows/svc"
)

const notSupervised = "This agent isn't running as the ServerKeel Agent Windows service, so it can't restart itself. Re-run the installer instead."

// supervised reports whether the Windows service manager runs the agent (its
// recovery actions start it again after an upgrade).
func supervised() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// swap moves the running binary aside to prev (Windows can rename a running
// executable but not overwrite it), then puts the new one in its place.
func swap(exe, newPath, prev string) (string, error) {
	_ = os.Remove(prev)
	if err := os.Rename(exe, prev); err != nil {
		return "backup", err
	}
	if err := os.Rename(newPath, exe); err != nil {
		_ = os.Rename(prev, exe)
		return "swap", err
	}
	return "", nil
}

// putBack restores prev over exe. The running (new) binary is moved aside first.
func putBack(prev, exe string) error {
	failed := exe + ".failed"
	_ = os.Remove(failed)
	if err := os.Rename(exe, failed); err != nil && !os.IsNotExist(err) {
		return err
	}
	return os.Rename(prev, exe)
}
