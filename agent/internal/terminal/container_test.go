//go:build !windows

package terminal

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

func TestContainerCommand(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "docker")
	_ = os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755)
	running := map[string]bool{"shop-app-1": true}
	m := New(Config{Enabled: true, Max: 2, ContainerShell: true, DockerBin: bin, Inspect: func(id string) bool { return running[id] }}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	cmd, code := m.containerCommand(&fleetv1.ContainerTarget{Id: "shop-app-1", User: "www-data"})
	if code != "" || cmd.Path != bin {
		t.Fatal(code)
	}
	want := []string{"docker", "exec", "-it", "-e", "TERM=xterm-256color", "-u", "www-data", "shop-app-1", "sh", "-c", containerShell}
	if !reflect.DeepEqual(cmd.Args, want) {
		t.Fatalf("%q", cmd.Args)
	}
	for c, wantCode := range map[*fleetv1.ContainerTarget]string{
		{Id: "stopped-one"}: "container_not_running", {Id: "-it"}: "container_not_found", {Id: "a;b"}: "container_not_found", {Id: "web", User: "root -v /:/x"}: "container_not_found",
	} {
		if _, code := m.containerCommand(c); code != wantCode {
			t.Errorf("%v: %q, want %q", c, code, wantCode)
		}
	}
	m.cfg.ContainerShell = false
	if _, code := m.containerCommand(&fleetv1.ContainerTarget{Id: "shop-app-1"}); code != "container_shell_disabled" {
		t.Fatal(code)
	}
}
