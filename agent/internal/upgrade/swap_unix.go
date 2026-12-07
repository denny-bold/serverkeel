//go:build !windows

package upgrade

import "os"

const notSupervised = "This agent isn't run by systemd, so it can't restart itself. Re-run the installer instead."

// supervised reports whether systemd runs the agent (it restarts it after an upgrade).
func supervised() bool { return os.Getenv("INVOCATION_ID") != "" }

// swap keeps the running binary as prev (a hard link, or a copy) and renames
// the new one over it; the running process keeps its open inode.
func swap(exe, newPath, prev string) (string, error) {
	_ = os.Remove(prev)
	if err := os.Link(exe, prev); err != nil {
		if err := copyFile(exe, prev); err != nil {
			return "backup", err
		}
	}
	if err := os.Rename(newPath, exe); err != nil {
		return "swap", err
	}
	return "", nil
}

func putBack(prev, exe string) error { return os.Rename(prev, exe) }
