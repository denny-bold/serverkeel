// Package pve drives the Proxmox VE host the agent runs on, through pvesh as
// root (no API token needed; cluster guests on other nodes are reached the
// same way): guest status, start/shutdown/stop/reboot/suspend/resume,
// snapshots (take, roll back, delete) and vzdump backups (run, list, delete).
// Long tasks are followed through their Proxmox task id until they finish.
package pve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/topology"
)

var (
	ErrInvalid  = errors.New("invalid")
	ErrNotFound = errors.New("not_found")
	ErrNoPVE    = errors.New("unsupported")
)

// Runner runs pvesh/pvesm and returns stdout; stderr comes back in the error.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

func execRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, name, args...)
	var errb bytes.Buffer
	c.Stderr = &errb
	c.WaitDelay = 10 * time.Second
	out, err := c.Output()
	if err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return out, errors.New(msg)
	}
	return out, nil
}

// PVE is the Proxmox host.
type PVE struct {
	Run   Runner
	Look  func(string) bool
	Sleep func(time.Duration)
	Root  string // "/" (tests: a temp dir for snippet files)
	// GuestInstall puts the agent in a new container (nil: guest_install is off).
	GuestInstall func(ctx context.Context, r topology.InstallRequest, w io.Writer) error
}

func (p *PVE) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if p.Run != nil {
		return p.Run(ctx, name, args...)
	}
	return execRunner(ctx, name, args...)
}

func (p *PVE) sleep(d time.Duration) {
	if p.Sleep != nil {
		p.Sleep(d)
		return
	}
	time.Sleep(d)
}

// Available reports whether this is a Proxmox host.
func (p *PVE) Available() bool {
	if p.Look != nil {
		return p.Look("pvesh")
	}
	_, err := exec.LookPath("pvesh")
	return err == nil
}

func (p *PVE) get(ctx context.Context, path string, v any, args ...string) error {
	out, err := p.run(ctx, "pvesh", append([]string{"get", path, "--output-format", "json"}, args...)...)
	if err != nil {
		return clean(err)
	}
	return json.Unmarshal(out, v)
}

// create runs a POST and returns its result (a task id for most calls).
func (p *PVE) create(ctx context.Context, path string, args ...string) (string, error) {
	out, err := p.run(ctx, "pvesh", append([]string{"create", path, "--output-format", "json"}, args...)...)
	if err != nil {
		return "", clean(err)
	}
	return taskID(out), nil
}

var upidRe = regexp.MustCompile(`UPID:[A-Za-z0-9._@:!-]+`)

// taskID is what pvesh answered: on the command line pvesh can run the task
// itself and print its log before the task id, so the id is taken from the
// end of the output; without one the answer is returned as it is.
func taskID(out []byte) string {
	var s string
	if json.Unmarshal(out, &s) == nil {
		return s
	}
	if ids := upidRe.FindAllString(string(out), -1); len(ids) > 0 {
		return strings.TrimRight(ids[len(ids)-1], ":") + ":"
	}
	return strings.TrimSpace(string(out))
}

func (p *PVE) del(ctx context.Context, path string, args ...string) (string, error) {
	out, err := p.run(ctx, "pvesh", append([]string{"delete", path, "--output-format", "json"}, args...)...)
	if err != nil {
		return "", clean(err)
	}
	return taskID(out), nil
}

func clean(err error) error {
	msg := strings.TrimSpace(err.Error())
	var keep []string
	for _, l := range strings.Split(msg, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "Use of uninitialized") {
			keep = append(keep, l)
		}
	}
	return errors.New(strings.Join(keep, "\n"))
}

// Guest is a VM or container with its live numbers.
type Guest struct {
	VMID     int     `json:"vmid"`
	Type     string  `json:"type"` // qemu | lxc
	Name     string  `json:"name"`
	Node     string  `json:"node"`
	Status   string  `json:"status"`
	CPU      float64 `json:"cpu"`
	MaxCPU   float64 `json:"maxcpu"`
	Mem      int64   `json:"mem"`
	MaxMem   int64   `json:"maxmem"`
	Disk     int64   `json:"disk"`
	MaxDisk  int64   `json:"maxdisk"`
	Uptime   int64   `json:"uptime"`
	Template int     `json:"template"`
	Lock     string  `json:"lock,omitempty"`
	Tags     string  `json:"tags,omitempty"`
	HAState  string  `json:"hastate,omitempty"`
}

// Guests lists every VM and container in the cluster.
func (p *PVE) Guests(ctx context.Context) ([]Guest, error) {
	if !p.Available() {
		return nil, fmt.Errorf("%w: this isn't a Proxmox VE host", ErrNoPVE)
	}
	var list []Guest
	if err := p.get(ctx, "/cluster/resources", &list, "--type", "vm"); err != nil {
		return nil, err
	}
	sort.Slice(list, func(i, j int) bool { return list[i].VMID < list[j].VMID })
	return list, nil
}

func (p *PVE) find(ctx context.Context, vmid int) (Guest, error) {
	if vmid < 100 || vmid > 999999999 {
		return Guest{}, fmt.Errorf("%w: bad VM id", ErrInvalid)
	}
	list, err := p.Guests(ctx)
	if err != nil {
		return Guest{}, err
	}
	for _, g := range list {
		if g.VMID == vmid {
			if !nodeRe.MatchString(g.Node) || (g.Type != "qemu" && g.Type != "lxc") {
				return Guest{}, fmt.Errorf("%w: unexpected guest record", ErrInvalid)
			}
			return g, nil
		}
	}
	return Guest{}, fmt.Errorf("%w: no guest %d", ErrNotFound, vmid)
}

var (
	nodeRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$`)
	snapRe    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{1,39}$`)
	storageRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`)
	volidRe   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}:[A-Za-z0-9_./-]{1,255}$`)
)

func base(g Guest) string { return "/nodes/" + g.Node + "/" + g.Type + "/" + strconv.Itoa(g.VMID) }

// Snapshot is one snapshot ("current" is left out).
type Snapshot struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Time        int64  `json:"snaptime,omitempty"`
	VMState     int    `json:"vmstate,omitempty"`
	Parent      string `json:"parent,omitempty"`
}

// Backup is one vzdump archive.
type Backup struct {
	VolID     string `json:"volid"`
	Size      int64  `json:"size"`
	Time      int64  `json:"ctime"`
	Format    string `json:"format,omitempty"`
	Notes     string `json:"notes,omitempty"`
	Protected int    `json:"protected,omitempty"`
	Storage   string `json:"storage"`
}

// Storage is where backups can go.
type Storage struct {
	Storage string `json:"storage"`
	Type    string `json:"type"`
	Avail   int64  `json:"avail"`
	Total   int64  `json:"total"`
	Active  int    `json:"active"`
	Shared  int    `json:"shared"`
}

// Detail is one guest with its config, snapshots and backups.
type Detail struct {
	Guest     Guest             `json:"guest"`
	Config    map[string]any    `json:"config"`
	Snapshots []Snapshot        `json:"snapshots"`
	Backups   []Backup          `json:"backups"`
	Storages  []Storage         `json:"storages"`
	Errors    map[string]string `json:"errors,omitempty"`
}

// Detail reads a guest's config, snapshots and backups (on the backup storages its node sees).
func (p *PVE) Detail(ctx context.Context, vmid int) (*Detail, error) {
	g, err := p.find(ctx, vmid)
	if err != nil {
		return nil, err
	}
	d := &Detail{Guest: g, Config: map[string]any{}, Snapshots: []Snapshot{}, Backups: []Backup{}, Storages: []Storage{}, Errors: map[string]string{}}
	if err := p.get(ctx, base(g)+"/config", &d.Config); err != nil {
		d.Errors["config"] = err.Error()
	}
	for k := range d.Config { // keep secrets out of the panel
		if k == "cipassword" || strings.HasPrefix(k, "cicustom") {
			d.Config[k] = "(hidden)"
		}
	}
	var snaps []Snapshot
	if err := p.get(ctx, base(g)+"/snapshot", &snaps); err != nil {
		d.Errors["snapshots"] = err.Error()
	}
	for _, s := range snaps {
		if s.Name != "current" {
			d.Snapshots = append(d.Snapshots, s)
		}
	}
	sort.Slice(d.Snapshots, func(i, j int) bool { return d.Snapshots[i].Time > d.Snapshots[j].Time })
	if err := p.get(ctx, "/nodes/"+g.Node+"/storage", &d.Storages, "--content", "backup", "--enabled", "1"); err != nil {
		d.Errors["storages"] = err.Error()
	}
	for _, st := range d.Storages {
		if st.Active == 0 || !storageRe.MatchString(st.Storage) {
			continue
		}
		var bs []Backup
		if err := p.get(ctx, "/nodes/"+g.Node+"/storage/"+st.Storage+"/content", &bs, "--content", "backup", "--vmid", strconv.Itoa(vmid)); err != nil {
			d.Errors["backups:"+st.Storage] = err.Error()
			continue
		}
		for i := range bs {
			bs[i].Storage = st.Storage
		}
		d.Backups = append(d.Backups, bs...)
	}
	sort.Slice(d.Backups, func(i, j int) bool { return d.Backups[i].Time > d.Backups[j].Time })
	if len(d.Errors) == 0 {
		d.Errors = nil
	}
	return d, nil
}

// Actions a guest can be asked to do.
var Actions = map[string]bool{"start": true, "shutdown": true, "stop": true, "reboot": true, "suspend": true, "resume": true}

// Action changes a guest's power state and waits for Proxmox to finish.
func (p *PVE) Action(ctx context.Context, vmid int, action string, w io.Writer) (string, error) {
	if !Actions[action] {
		return "", fmt.Errorf("%w: action is start, shutdown, stop, reboot, suspend or resume", ErrInvalid)
	}
	g, err := p.find(ctx, vmid)
	if err != nil {
		return "", err
	}
	if g.Template == 1 {
		return "", fmt.Errorf("%w: %d is a template", ErrInvalid, vmid)
	}
	if g.Type == "lxc" && action == "suspend" {
		return "", fmt.Errorf("%w: containers can't be suspended here; stop or shut it down", ErrInvalid)
	}
	upid, err := p.create(ctx, base(g)+"/status/"+action)
	if err != nil {
		return "", err
	}
	if err := p.wait(ctx, g.Node, upid, w); err != nil {
		return upid, err
	}
	return upid, nil
}

// TakeSnapshot takes a snapshot (with RAM for a running VM when vmstate).
func (p *PVE) TakeSnapshot(ctx context.Context, vmid int, name, description string, vmstate bool, w io.Writer) error {
	if !snapRe.MatchString(name) {
		return fmt.Errorf("%w: snapshot names start with a letter: letters, digits, _ and -, 2 to 40", ErrInvalid)
	}
	if len(description) > 1000 || strings.ContainsRune(description, 0) {
		return fmt.Errorf("%w: description too long", ErrInvalid)
	}
	g, err := p.find(ctx, vmid)
	if err != nil {
		return err
	}
	args := []string{"--snapname", name}
	if description != "" {
		args = append(args, "--description", description)
	}
	if vmstate && g.Type == "qemu" && g.Status == "running" {
		args = append(args, "--vmstate", "1")
	}
	upid, err := p.create(ctx, base(g)+"/snapshot", args...)
	if err != nil {
		return err
	}
	return p.wait(ctx, g.Node, upid, w)
}

// Rollback goes back to a snapshot (what changed since is lost).
func (p *PVE) Rollback(ctx context.Context, vmid int, name string, w io.Writer) error {
	if !snapRe.MatchString(name) {
		return fmt.Errorf("%w: bad snapshot name", ErrInvalid)
	}
	g, err := p.find(ctx, vmid)
	if err != nil {
		return err
	}
	upid, err := p.create(ctx, base(g)+"/snapshot/"+name+"/rollback")
	if err != nil {
		return err
	}
	return p.wait(ctx, g.Node, upid, w)
}

// DeleteSnapshot deletes a snapshot (the guest stays as it is now).
func (p *PVE) DeleteSnapshot(ctx context.Context, vmid int, name string, w io.Writer) error {
	if !snapRe.MatchString(name) {
		return fmt.Errorf("%w: bad snapshot name", ErrInvalid)
	}
	g, err := p.find(ctx, vmid)
	if err != nil {
		return err
	}
	upid, err := p.del(ctx, base(g)+"/snapshot/"+name)
	if err != nil {
		return err
	}
	return p.wait(ctx, g.Node, upid, w)
}

// Modes vzdump can back up in.
var Modes = map[string]bool{"snapshot": true, "suspend": true, "stop": true}

// RunBackup runs vzdump for one guest to a backup storage, streaming its log to w.
func (p *PVE) RunBackup(ctx context.Context, vmid int, storage, mode, notes string, protect bool, w io.Writer) error {
	if !storageRe.MatchString(storage) {
		return fmt.Errorf("%w: bad storage name", ErrInvalid)
	}
	if mode == "" {
		mode = "snapshot"
	}
	if !Modes[mode] {
		return fmt.Errorf("%w: mode is snapshot, suspend or stop", ErrInvalid)
	}
	if len(notes) > 500 || strings.ContainsAny(notes, "\n\r\x00") {
		return fmt.Errorf("%w: notes are one line", ErrInvalid)
	}
	g, err := p.find(ctx, vmid)
	if err != nil {
		return err
	}
	args := []string{"--vmid", strconv.Itoa(vmid), "--storage", storage, "--mode", mode, "--compress", "zstd"}
	if notes != "" {
		args = append(args, "--notes-template", notes)
	}
	if protect {
		args = append(args, "--protected", "1")
	}
	upid, err := p.create(ctx, "/nodes/"+g.Node+"/vzdump", args...)
	if err != nil {
		return err
	}
	return p.wait(ctx, g.Node, upid, w)
}

// DeleteBackup frees a backup volume (refused by Proxmox when it's protected).
func (p *PVE) DeleteBackup(ctx context.Context, volid string) error {
	if !volidRe.MatchString(volid) || strings.Contains(volid, "..") {
		return fmt.Errorf("%w: bad backup id", ErrInvalid)
	}
	if !strings.Contains(volid, "vzdump-") && !strings.Contains(volid, "backup/") && !strings.Contains(volid, ":backup") {
		return fmt.Errorf("%w: that isn't a backup", ErrInvalid)
	}
	if _, err := p.run(ctx, "pvesm", "free", volid); err != nil {
		return clean(err)
	}
	return nil
}

type taskStatus struct {
	Status     string `json:"status"`
	ExitStatus string `json:"exitstatus"`
}

type logLine struct {
	N int    `json:"n"`
	T string `json:"t"`
}

// wait follows a task until it stops, copying new log lines to w.
func (p *PVE) wait(ctx context.Context, node, upid string, w io.Writer) error {
	if !strings.HasPrefix(upid, "UPID:") {
		return nil // not a task (some calls finish at once)
	}
	path := "/nodes/" + node + "/tasks/" + upid
	seen := 0
	follow := func() {
		if w == nil {
			return
		}
		var ls []logLine
		if err := p.get(ctx, path+"/log", &ls, "--start", strconv.Itoa(seen), "--limit", "500"); err != nil {
			return
		}
		for _, l := range ls {
			if l.N > seen {
				_, _ = io.WriteString(w, l.T+"\n")
				seen = l.N
			}
		}
	}
	for {
		if ctx.Err() != nil {
			return fmt.Errorf("stopped waiting for Proxmox task %s (it keeps running): %w", upid, ctx.Err())
		}
		var st taskStatus
		if err := p.get(ctx, path+"/status", &st); err != nil {
			return err
		}
		follow()
		if st.Status == "stopped" {
			if st.ExitStatus == "OK" || strings.HasPrefix(st.ExitStatus, "WARNINGS") {
				return nil
			}
			return errors.New(p.taskError(ctx, path, st.ExitStatus))
		}
		p.sleep(time.Second)
	}
}

func (p *PVE) taskError(ctx context.Context, path, exit string) string {
	var ls []logLine
	if err := p.get(ctx, path+"/log", &ls, "--limit", "1000"); err != nil || len(ls) == 0 {
		return exit
	}
	for i := len(ls) - 1; i >= 0; i-- {
		t := strings.TrimSpace(ls[i].T)
		if t == "TASK ERROR: job errors" {
			continue // vzdump's summary line; the reason is further up
		}
		if strings.Contains(t, "ERROR") || strings.HasPrefix(t, "can't") || strings.Contains(t, "failed") {
			// vzdump: "ERROR: Backup of VM 213 failed - command '<long tar|zstd line>' failed: exit code 1".
			// Drop the command; the shell's reason is a few lines above it.
			if m := vzdumpCmd.FindStringSubmatchIndex(t); m != nil {
				t = strings.TrimSpace(t[:m[0]])
				for j := i - 1; j >= 0 && j >= i-6; j-- {
					if r := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ls[j].T), "INFO:")); taskReason.MatchString(r) {
						return t + ": " + r
					}
				}
			}
			return t
		}
	}
	return exit
}

var (
	vzdumpCmd  = regexp.MustCompile(` - command '.*' failed: exit code \d+$`)
	taskReason = regexp.MustCompile(`(?i)no such file|permission denied|no space|read-only|not found|cannot|can't|operation not permitted`)
)
