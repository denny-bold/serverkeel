//go:build !windows

package config

const (
	DefaultPath     = "/etc/fleet-agent/agent.yaml"
	DefaultStateDir = "/var/lib/fleet-agent"
)

// Protect limits a folder to the agent's own user (Unix: the folder's mode does it).
func Protect(string) error { return nil }
