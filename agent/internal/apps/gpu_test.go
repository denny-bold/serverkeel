package apps

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denny-bold/fleet-console/protocol/catalog"
)

func TestWriteGPU(t *testing.T) {
	dev := t.TempDir()
	m := &Manager{DevDir: dev}
	r := &catalog.Recipe{GPU: []string{"app"}}
	dir := t.TempDir()
	if err := m.writeGPU(r, dir, io.Discard); !errors.Is(err, ErrNoGPU) {
		t.Fatalf("empty /dev/dri: %v", err)
	}
	_ = os.WriteFile(filepath.Join(dev, "card0"), nil, 0o660)
	if err := m.writeGPU(r, dir, io.Discard); !errors.Is(err, ErrNoGPU) {
		t.Fatalf("card only: %v", err)
	}
	_ = os.WriteFile(filepath.Join(dev, "renderD128"), nil, 0o660)
	if err := m.writeGPU(r, dir, io.Discard); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, gpuFile))
	if !strings.Contains(string(b), "services:\n  app:\n    devices:\n      - "+dev+":/dev/dri\n") {
		t.Fatal(string(b))
	}
	if os.Getgid() != 0 && !strings.Contains(string(b), "group_add:") {
		t.Fatal(string(b))
	}
}
