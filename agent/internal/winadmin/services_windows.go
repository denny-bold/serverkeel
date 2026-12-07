//go:build windows

package winadmin

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Service is one Windows service.
type Service struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Description string `json:"description,omitempty"`
	State       string `json:"state"`   // running | stopped | starting | stopping | paused
	StartType   string `json:"start"`   // auto | delayed | manual | disabled | boot | system
	Account     string `json:"account"` // LocalSystem, NT AUTHORITY\NetworkService ...
	Path        string `json:"path,omitempty"`
	PID         uint32 `json:"pid,omitempty"`
}

func stateName(s svc.State) string {
	switch s {
	case svc.Running:
		return "running"
	case svc.Stopped:
		return "stopped"
	case svc.StartPending:
		return "starting"
	case svc.StopPending:
		return "stopping"
	case svc.Paused, svc.PausePending, svc.ContinuePending:
		return "paused"
	}
	return "unknown"
}

func startName(c mgr.Config) string {
	switch c.StartType {
	case mgr.StartAutomatic:
		if c.DelayedAutoStart {
			return "delayed"
		}
		return "auto"
	case mgr.StartManual:
		return "manual"
	case mgr.StartDisabled:
		return "disabled"
	case windows.SERVICE_BOOT_START:
		return "boot"
	case windows.SERVICE_SYSTEM_START:
		return "system"
	}
	return "unknown"
}

// Services lists every Win32 service with its state and start type.
func Services() ([]Service, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, fmt.Errorf("can't open the service manager: %w", err)
	}
	defer m.Disconnect()
	names, err := m.ListServices()
	if err != nil {
		return nil, err
	}
	out := make([]Service, 0, len(names))
	for _, n := range names {
		s, err := m.OpenService(n)
		if err != nil {
			continue
		}
		cfg, cerr := s.Config()
		st, serr := s.Query()
		s.Close()
		if cerr != nil || serr != nil || cfg.ServiceType&(windows.SERVICE_WIN32_OWN_PROCESS|windows.SERVICE_WIN32_SHARE_PROCESS) == 0 {
			continue // drivers and per-user templates
		}
		out = append(out, Service{Name: n, DisplayName: cfg.DisplayName, Description: trim(cfg.Description, 300), State: stateName(st.State),
			StartType: startName(cfg), Account: cfg.ServiceStartName, Path: trim(cfg.BinaryPathName, 300), PID: st.ProcessId})
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].DisplayName) < strings.ToLower(out[j].DisplayName) })
	return out, nil
}

// Protected services: stopping or disabling them would cut the console off.
func protected(name string) bool {
	switch strings.ToLower(name) {
	case strings.ToLower(ServiceName), "rpcss", "lsm", "samss", "eventlog", "dcomlaunch", "plugplay", "power", "winmgmt":
		return true
	}
	return false
}

// ServiceAction starts, stops, restarts or changes the start type of a service.
func ServiceAction(name, action string) (string, error) {
	if !serviceRe.MatchString(name) {
		return "", fmt.Errorf("%w: bad service name", ErrInvalid)
	}
	if protected(name) && action != "start" && action != "restart" {
		return "", fmt.Errorf("%w: %s is needed for this server to work or to reach the console; it can't be stopped or disabled from here", ErrInvalid, name)
	}
	if strings.EqualFold(name, ServiceName) && action == "restart" {
		return "", fmt.Errorf("%w: restart the agent from the machine page (Upgrade or Restart agent)", ErrInvalid)
	}
	m, err := mgr.Connect()
	if err != nil {
		return "", err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return "", fmt.Errorf("%w: no service %s", ErrNotFound, name)
	}
	defer s.Close()
	switch action {
	case "start":
		if err := s.Start(); err != nil && err != windows.ERROR_SERVICE_ALREADY_RUNNING {
			return "", err
		}
		return waitState(s, svc.Running, name+" started.")
	case "stop":
		if err := stopService(m, s); err != nil {
			return "", err
		}
		return waitState(s, svc.Stopped, name+" stopped.")
	case "restart":
		if err := stopService(m, s); err != nil {
			return "", err
		}
		if _, err := waitState(s, svc.Stopped, ""); err != nil {
			return "", err
		}
		if err := s.Start(); err != nil {
			return "", err
		}
		return waitState(s, svc.Running, name+" restarted.")
	case "auto", "delayed", "manual", "disabled":
		c, err := s.Config()
		if err != nil {
			return "", err
		}
		c.DelayedAutoStart = action == "delayed"
		c.StartType = map[string]uint32{"auto": mgr.StartAutomatic, "delayed": mgr.StartAutomatic, "manual": mgr.StartManual, "disabled": mgr.StartDisabled}[action]
		if err := s.UpdateConfig(c); err != nil {
			return "", err
		}
		return fmt.Sprintf("%s now starts: %s.", name, action), nil
	}
	return "", fmt.Errorf("%w: unknown action %q", ErrInvalid, action)
}

// stopService stops the service; services that depend on it are stopped first.
func stopService(m *mgr.Mgr, s *mgr.Service) error {
	deps, _ := s.ListDependentServices(svc.Active)
	for _, d := range deps {
		if ds, err := m.OpenService(d); err == nil {
			_, _ = ds.Control(svc.Stop)
			ds.Close()
		}
	}
	if _, err := s.Control(svc.Stop); err != nil && err != windows.ERROR_SERVICE_NOT_ACTIVE {
		return err
	}
	return nil
}

func waitState(s *mgr.Service, want svc.State, msg string) (string, error) {
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		st, err := s.Query()
		if err != nil {
			return "", err
		}
		if st.State == want {
			return msg, nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return "", fmt.Errorf("%s didn't reach %s within a minute", s.Name, stateName(want))
}
