//go:build windows

package config

import (
	"os"

	"golang.org/x/sys/windows"
)

const (
	DefaultPath     = `C:\ProgramData\ServerKeel\agent.yaml`
	DefaultStateDir = `C:\ProgramData\ServerKeel\state`
)

// Protect gives a folder (and what's in it) to SYSTEM and Administrators
// only, without inherited entries: ProgramData lets every user read by
// default, and the state folder holds the agent's private key.
func Protect(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
