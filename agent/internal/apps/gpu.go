package apps

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/denny-bold/fleet-console/protocol/catalog"
)

const gpuFile = "compose.gpu.yml"

// ErrNoGPU means the server has no graphics device an app could use.
var ErrNoGPU = errors.New("this server has no GPU apps can use (/dev/dri has no render device); install without the GPU, or pass the GPU through to this machine first")

func (m *Manager) devDir() string {
	if m.DevDir != "" {
		return m.DevDir
	}
	return "/dev/dri"
}

// writeGPU writes compose.gpu.yml: /dev/dri into the recipe's gpu services,
// with the groups that own the device nodes so non-root processes can open them.
func (m *Manager) writeGPU(r *catalog.Recipe, dir string, out io.Writer) error {
	ents, err := os.ReadDir(m.devDir())
	if err != nil {
		return ErrNoGPU
	}
	gids := map[uint32]bool{}
	render := false
	for _, e := range ents {
		n := e.Name()
		if !strings.HasPrefix(n, "renderD") && !strings.HasPrefix(n, "card") {
			continue
		}
		render = render || strings.HasPrefix(n, "renderD")
		var st syscall.Stat_t
		if syscall.Stat(filepath.Join(m.devDir(), n), &st) == nil && st.Gid != 0 {
			gids[st.Gid] = true
		}
	}
	if !render {
		return ErrNoGPU
	}
	list := make([]int, 0, len(gids))
	for g := range gids {
		list = append(list, int(g))
	}
	sort.Ints(list)
	var b strings.Builder
	b.WriteString("# Written by the agent: the GPU for video transcoding.\nservices:\n")
	for _, svc := range r.GPU {
		fmt.Fprintf(&b, "  %s:\n    devices:\n      - %s:/dev/dri\n", svc, m.devDir())
		if len(list) > 0 {
			b.WriteString("    group_add:\n")
			for _, g := range list {
				b.WriteString("      - \"" + strconv.Itoa(g) + "\"\n")
			}
		}
	}
	step(out, "Giving %s the GPU (%s)", strings.Join(r.GPU, ", "), m.devDir())
	return os.WriteFile(filepath.Join(dir, gpuFile), []byte(b.String()), 0o640)
}
