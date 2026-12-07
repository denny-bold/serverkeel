package pve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/rtcheck"
)

// RTSpec is a restore test of one guest's backup: it is restored into a
// scratch guest on this node, cut off from the network, started, checked
// from inside, and deleted again.
type RTSpec struct {
	VMID        int       `json:"vmid"`
	VolID       string    `json:"volid,omitempty"`   // empty: the newest backup
	Storage     string    `json:"storage,omitempty"` // where the scratch disks go; empty: as in the backup
	Min         int       `json:"min,omitempty"`     // scratch guest ids (default 9900-9999)
	Max         int       `json:"max,omitempty"`
	BootTimeout int       `json:"boot_timeout,omitempty"` // seconds (default 300)
	Checks      []RTCheck `json:"checks,omitempty"`
	Keep        bool      `json:"keep,omitempty"` // keep the scratch guest (stopped) to look at
}

// RTCheck is one check inside the scratch guest.
type RTCheck struct {
	Type  string `json:"type"` // service | port | http | command
	Value string `json:"value"`
	Name  string `json:"name,omitempty"`
}

// Marker goes in the scratch guest's description; cleanup only deletes guests that carry it.
const Marker = "ServerKeel restore test"

var (
	unitRe     = regexp.MustCompile(`^[A-Za-z0-9@._:\\-]{1,128}$`)
	localURLRe = regexp.MustCompile(`^https?://(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?(/[A-Za-z0-9._~%!$&'()*+,;=:@/?-]*)?$`)
)

func (c RTCheck) validate() error {
	switch c.Type {
	case "service":
		if !unitRe.MatchString(c.Value) {
			return fmt.Errorf("%w: bad service name %q", ErrInvalid, c.Value)
		}
	case "port":
		if n, err := strconv.Atoi(c.Value); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("%w: bad port %q", ErrInvalid, c.Value)
		}
	case "http":
		if !localURLRe.MatchString(c.Value) || strings.Contains(c.Value, "'") {
			return fmt.Errorf("%w: HTTP checks go to localhost inside the guest (http://localhost/...), got %q", ErrInvalid, c.Value)
		}
	case "command":
		if strings.TrimSpace(c.Value) == "" || len(c.Value) > 1000 {
			return fmt.Errorf("%w: empty or too long command", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: unknown check type %q", ErrInvalid, c.Type)
	}
	return nil
}

// RestoreTest runs one restore test. Errors before anything was restored come
// back as an error; everything after that is in the result's checks.
func (p *PVE) RestoreTest(ctx context.Context, s RTSpec, w io.Writer) (*rtcheck.Result, error) {
	if !p.Available() {
		return nil, fmt.Errorf("%w: this isn't a Proxmox VE host", ErrNoPVE)
	}
	if s.Min == 0 {
		s.Min, s.Max = 9900, 9999
	}
	if s.Min < 100 || s.Max < s.Min || s.Max-s.Min > 100000 {
		return nil, fmt.Errorf("%w: bad scratch id range", ErrInvalid)
	}
	if s.BootTimeout <= 0 {
		s.BootTimeout = 300
	}
	if s.Storage != "" && !storageRe.MatchString(s.Storage) {
		return nil, fmt.Errorf("%w: bad storage name", ErrInvalid)
	}
	for _, c := range s.Checks {
		if err := c.validate(); err != nil {
			return nil, err
		}
	}
	if s.VMID >= s.Min && s.VMID <= s.Max {
		return nil, fmt.Errorf("%w: guest %d is inside the scratch id range", ErrInvalid, s.VMID)
	}
	node := p.localNode(ctx)
	if !nodeRe.MatchString(node) {
		return nil, errors.New("can't tell this node's name")
	}
	b, err := p.pickBackup(ctx, node, s.VMID, s.VolID)
	if err != nil {
		return nil, err
	}
	kind := "lxc"
	if strings.Contains(b.VolID, "vzdump-qemu-") || strings.Contains(b.VolID, "backup/vm/") {
		kind = "qemu"
	}
	list, err := p.Guests(ctx)
	if err != nil {
		return nil, err
	}
	used := map[int]bool{}
	for _, g := range list {
		used[g.VMID] = true
	}
	sid := 0
	for id := s.Min; id <= s.Max; id++ {
		if !used[id] {
			sid = id
			break
		}
	}
	if sid == 0 {
		return nil, fmt.Errorf("no free guest id between %d and %d for the scratch guest", s.Min, s.Max)
	}

	r := &rtcheck.Result{Kind: "proxmox", Target: strconv.Itoa(s.VMID), Backup: b.VolID, BackupTime: b.Time, BackupBytes: b.Size, Scratch: strconv.Itoa(sid)}
	path := "/nodes/" + node + "/" + kind + "/" + strconv.Itoa(sid)
	created := false
	defer func() {
		if !created {
			return
		}
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Minute)
		defer cancel()
		if err := p.cleanupScratch(cctx, node, kind, sid, s.Keep, w); err != nil {
			r.Add("cleaned up", "warn", fmt.Sprintf("couldn't delete scratch guest %d: %v; delete it by hand", sid, err))
			return
		}
		if s.Keep {
			r.Kept = true
			r.Notes = append(r.Notes, fmt.Sprintf("kept as guest %d (stopped, network off)", sid))
		} else {
			r.Cleaned = true
		}
	}()

	fmt.Fprintf(w, "→ Restoring %s into scratch guest %d on %s\n", b.VolID, sid, node)
	args := []string{"--vmid", strconv.Itoa(sid), "--unique", "1", "--start", "0"}
	if kind == "lxc" {
		args = append(args, "--ostemplate", b.VolID, "--restore", "1")
	} else {
		args = append(args, "--archive", b.VolID)
	}
	if s.Storage != "" {
		args = append(args, "--storage", s.Storage)
	}
	start := time.Now()
	upid, err := p.create(ctx, "/nodes/"+node+"/"+kind, args...)
	if err == nil {
		created = true // Proxmox accepted the restore: from here on the scratch id is ours to clean up
		err = p.wait(ctx, node, upid, w)
	}
	r.RestoreS = time.Since(start).Seconds()
	if err != nil {
		r.Add("restores", "fail", err.Error())
		return r, nil
	}
	r.Add("restores", "ok", fmt.Sprintf("in %s", dur(r.RestoreS)))

	// Cut it off: no network, no passthrough devices, no bind mounts to live data, no autostart.
	var cfg map[string]any
	if err := p.get(ctx, path+"/config", &cfg); err != nil {
		r.Add("isolated", "fail", "couldn't read the scratch guest's config: "+err.Error())
		return r, nil
	}
	set, del := isolate(kind, cfg)
	set = append(set, "--description", fmt.Sprintf("%s of guest %d from %s. Deleted after the test.", Marker, s.VMID, b.VolID), "--onboot", "0")
	if len(del) > 0 {
		set = append(set, "--delete", strings.Join(del, ","))
	}
	if _, err := p.set(ctx, path+"/config", set...); err != nil {
		r.Add("isolated", "fail", "couldn't cut the scratch guest off the network: "+err.Error())
		return r, nil
	}
	r.Add("isolated", "ok", isolationWords(kind, del, len(set)))

	if err := p.startGuest(ctx, node, kind, sid, w); err != nil {
		r.Add("starts", "fail", err.Error())
		return r, nil
	}
	r.Add("starts", "ok", "")

	ex := p.execIn(kind, sid)
	agent := kind == "lxc" || guestAgent(cfg)
	bootStart := time.Now()
	state, err := p.waitBoot(ctx, kind, sid, agent, time.Duration(s.BootTimeout)*time.Second, ex)
	r.BootS = time.Since(bootStart).Seconds()
	if err != nil {
		r.Add("boots", "fail", err.Error())
		return r, nil
	}
	if !agent {
		r.Add("boots", "ok", fmt.Sprintf("running after %s", dur(r.BootS)))
		r.Add("checks inside", "skip", "the VM has no QEMU guest agent, so nothing could be checked inside it; turn the agent on in the VM's options and install qemu-guest-agent in it")
		return r, nil
	}
	switch state {
	case "running", "nosystemd":
		r.Add("boots", "ok", fmt.Sprintf("up in %s", dur(r.BootS)))
	case "degraded":
		failed, _ := ex(ctx, "systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | head -n 10 | tr '\\n' ' '")
		r.Add("boots", "warn", fmt.Sprintf("up in %s, but some services failed: %s", dur(r.BootS), strings.TrimSpace(failed)))
	default:
		r.Add("boots", "fail", "the system is "+state)
		return r, nil
	}
	for _, c := range s.Checks {
		name, level, detail := runCheck(ctx, c, ex, p.sleep)
		r.Add(name, level, detail)
	}
	return r, nil
}

func dur(s float64) string {
	d := time.Duration(s * float64(time.Second)).Round(time.Second)
	return d.String()
}

func isolationWords(kind string, del []string, _ int) string {
	if kind == "qemu" {
		return "network links down" + map[bool]string{true: ", passthrough devices removed", false: ""}[len(del) > 0]
	}
	return "network removed" + map[bool]string{true: " (" + strings.Join(del, ", ") + ")", false: ""}[len(del) > 0]
}

var (
	netKey  = regexp.MustCompile(`^net\d+$`)
	passKey = regexp.MustCompile(`^(hostpci|usb)\d+$`)
	ctDev   = regexp.MustCompile(`^dev\d+$`)
	mpKey   = regexp.MustCompile(`^mp\d+$`)
)

// isolate works out the config changes that cut a scratch guest off.
func isolate(kind string, cfg map[string]any) (set []string, del []string) {
	keys := make([]string, 0, len(cfg))
	for k := range cfg {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := fmt.Sprint(cfg[k])
		switch {
		case kind == "qemu" && netKey.MatchString(k):
			if !strings.Contains(v, "link_down=1") {
				set = append(set, "--"+k, v+",link_down=1")
			}
		case kind == "qemu" && passKey.MatchString(k):
			del = append(del, k)
		case kind == "lxc" && netKey.MatchString(k), kind == "lxc" && ctDev.MatchString(k):
			del = append(del, k)
		case kind == "lxc" && mpKey.MatchString(k) && strings.HasPrefix(v, "/"):
			del = append(del, k) // bind mount of a host folder: live data
		case k == "startup" || k == "hookscript":
			del = append(del, k)
		}
	}
	return set, del
}

func guestAgent(cfg map[string]any) bool {
	v := fmt.Sprint(cfg["agent"])
	return v == "1" || strings.HasPrefix(v, "1,") || strings.Contains(v, "enabled=1")
}

// pickBackup finds the backup to test among the backup storages this node sees.
func (p *PVE) pickBackup(ctx context.Context, node string, vmid int, volid string) (Backup, error) {
	if vmid < 100 {
		return Backup{}, fmt.Errorf("%w: bad VM id", ErrInvalid)
	}
	if volid != "" && (!volidRe.MatchString(volid) || strings.Contains(volid, "..")) {
		return Backup{}, fmt.Errorf("%w: bad backup id", ErrInvalid)
	}
	var sts []Storage
	if err := p.get(ctx, "/nodes/"+node+"/storage", &sts, "--content", "backup", "--enabled", "1"); err != nil {
		return Backup{}, err
	}
	var all []Backup
	for _, st := range sts {
		if !storageRe.MatchString(st.Storage) {
			continue
		}
		var bs []Backup
		if err := p.get(ctx, "/nodes/"+node+"/storage/"+st.Storage+"/content", &bs, "--content", "backup", "--vmid", strconv.Itoa(vmid)); err != nil {
			continue
		}
		for i := range bs {
			bs[i].Storage = st.Storage
		}
		all = append(all, bs...)
	}
	if len(all) == 0 {
		return Backup{}, fmt.Errorf("%w: no backups of guest %d on the backup storages %s can see", ErrNotFound, vmid, node)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Time > all[j].Time })
	if volid == "" {
		return all[0], nil
	}
	for _, b := range all {
		if b.VolID == volid {
			return b, nil
		}
	}
	return Backup{}, fmt.Errorf("%w: backup %s isn't one of guest %d's on this node", ErrNotFound, volid, vmid)
}

// execIn runs a shell command inside the scratch guest and returns its output.
func (p *PVE) execIn(kind string, sid int) func(ctx context.Context, cmd string) (string, error) {
	id := strconv.Itoa(sid)
	return func(ctx context.Context, cmd string) (string, error) {
		cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		if kind == "lxc" {
			out, err := p.run(cctx, "pct", "exec", id, "--", "sh", "-c", cmd)
			return string(out), err
		}
		out, err := p.run(cctx, "qm", "guest", "exec", id, "--timeout", "60", "--", "sh", "-c", cmd)
		if err != nil {
			return string(out), err
		}
		var res struct {
			Exit   int    `json:"exitcode"`
			Out    string `json:"out-data"`
			Err    string `json:"err-data"`
			Exited int    `json:"exited"`
		}
		if json.Unmarshal(out, &res) != nil {
			return string(out), errors.New("unexpected answer from the guest agent")
		}
		if res.Exit != 0 {
			msg := strings.TrimSpace(res.Err)
			if msg == "" {
				msg = "exit status " + strconv.Itoa(res.Exit)
			}
			return res.Out, errors.New(msg)
		}
		return res.Out, nil
	}
}

const bootProbe = "if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then systemctl is-system-running 2>/dev/null; true; else echo nosystemd; fi"

// waitBoot waits until the guest's system is up (or settled) and returns its state.
func (p *PVE) waitBoot(ctx context.Context, kind string, sid int, agent bool, timeout time.Duration, ex func(context.Context, string) (string, error)) (string, error) {
	deadline := time.Now().Add(timeout)
	last := ""
	for {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if kind == "qemu" && !agent {
			var st struct {
				Status string `json:"status"`
			}
			if err := p.get(ctx, "/nodes/"+p.localNode(ctx)+"/qemu/"+strconv.Itoa(sid)+"/status/current", &st); err == nil && st.Status == "running" {
				p.sleep(30 * time.Second) // give it a moment; nothing more can be seen from outside
				return "running", nil
			}
		} else if out, err := ex(ctx, bootProbe); err == nil {
			s := strings.TrimSpace(out)
			last = s
			switch s {
			case "running", "degraded", "nosystemd":
				return s, nil
			case "maintenance", "emergency", "stopping", "offline":
				return s, nil
			}
		} else {
			last = err.Error()
		}
		if time.Now().After(deadline) {
			if last == "" {
				last = "no answer"
			}
			return "", fmt.Errorf("not up after %s (last: %s)", timeout, rtcheck.Trim(last, 160))
		}
		p.sleep(3 * time.Second)
	}
}

// runCheck runs one check, retrying for up to 90 seconds: services take a while after boot.
func runCheck(ctx context.Context, c RTCheck, ex func(context.Context, string) (string, error), sleep func(time.Duration)) (name, level, detail string) {
	name = c.Name
	var cmd string
	switch c.Type {
	case "service":
		if name == "" {
			name = "service " + c.Value
		}
		cmd = "systemctl is-active '" + c.Value + "'"
	case "port":
		if name == "" {
			name = "port " + c.Value
		}
		cmd = "(ss -ltnH 2>/dev/null || netstat -ltn 2>/dev/null) | awk '{print $4}' | grep -Eq '[:.]" + c.Value + "$'"
	case "http":
		if name == "" {
			name = c.Value
		}
		cmd = "c=$(curl -ks -o /dev/null -w '%{http_code}' --max-time 10 '" + c.Value + "' 2>/dev/null) || c=$(wget -q -S --no-check-certificate -O /dev/null '" + c.Value +
			"' 2>&1 | awk '/HTTP\\//{s=$2} END{print s}'); echo \"${c:-000}\""
	case "command":
		if name == "" {
			name = rtcheck.Trim(c.Value, 60)
		}
		cmd = c.Value
	}
	tries := 18
	if c.Type == "command" {
		tries = 1
	}
	var out string
	var err error
	for i := 0; i < tries; i++ {
		out, err = ex(ctx, cmd)
		if c.Type == "http" && err == nil {
			code, _ := strconv.Atoi(strings.TrimSpace(out))
			switch {
			case code >= 200 && code < 400:
				return name, "ok", "answers " + strconv.Itoa(code)
			case code >= 400 && code < 500 && i == tries-1:
				return name, "warn", "answers " + strconv.Itoa(code)
			}
			err = fmt.Errorf("answers %s", strings.TrimSpace(out))
			if strings.TrimSpace(out) == "000" {
				err = errors.New("no answer")
			}
		} else if err == nil {
			d := strings.TrimSpace(out)
			if c.Type == "service" {
				d = "active"
			}
			if c.Type == "port" {
				d = "listening"
			}
			return name, "ok", rtcheck.Trim(d, 200)
		}
		if i < tries-1 && ctx.Err() == nil {
			sleep(5 * time.Second)
		}
	}
	msg := strings.TrimSpace(out)
	if err != nil {
		msg = strings.TrimSpace(err.Error() + " " + msg)
	}
	if c.Type == "port" {
		msg = "nothing listens on port " + c.Value
	}
	if c.Type == "service" && strings.TrimSpace(out) != "" {
		msg = strings.TrimSpace(out)
	}
	return name, "fail", rtcheck.Trim(msg, 300)
}

// cleanupScratch stops the scratch guest and deletes it (or leaves it stopped when keep).
// It is only called for the id this test's own restore created.
func (p *PVE) cleanupScratch(ctx context.Context, node, kind string, sid int, keep bool, w io.Writer) error {
	path := "/nodes/" + node + "/" + kind + "/" + strconv.Itoa(sid)
	g, err := p.find(ctx, sid)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil // the failed restore left nothing behind
		}
		return err
	}
	if g.Status == "running" {
		fmt.Fprintf(w, "→ Stopping scratch guest %d\n", sid)
		upid, err := p.create(ctx, path+"/status/stop")
		if err != nil {
			return err
		}
		if err := p.wait(ctx, node, upid, w); err != nil {
			return err
		}
	}
	if keep {
		return nil
	}
	fmt.Fprintf(w, "→ Deleting scratch guest %d\n", sid)
	args := []string{"--purge", "1", "--destroy-unreferenced-disks", "1"}
	if g.Lock != "" {
		args = append(args, "--skiplock", "1")
	}
	upid, err := p.del(ctx, path, args...)
	if err != nil {
		return err
	}
	return p.wait(ctx, node, upid, w)
}
