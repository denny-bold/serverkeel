// Package docker is the panel's Docker manager: containers, images,
// volumes, networks and compose projects on this server, with the usual
// actions, logs, stats, pulls and prunes. It drives the docker CLI, so it
// sees exactly what `docker` on the server sees.
//
//	docker.overview                           containers, images, volumes, networks, compose projects, disk use
//	docker.action {kind, id, action}          container: start|stop|restart|pause|unpause|kill|remove
//	                                          compose:   up|down|restart|pull|stop|start
//	docker.logs {id, tail, since}             a container's last lines
//	docker.stats                              CPU, memory, network and block I/O of running containers
//	docker.inspect {kind, id}                 docker inspect of a container, image, volume or network
//	docker.pull {image}
//	docker.prune {what}                       images|containers|volumes|networks|builder|system
//	docker.remove {kind, id}                  image|volume|network
//	docker.run {image, name, ports, public,   pull and start a container (env base64 KEY=VALUE lines)
//	            volumes, env, restart, memory, network, command, by}
package docker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Errors the panel maps to codes.
var (
	ErrInvalid  = errors.New("invalid")
	ErrNoDocker = errors.New("no_docker")
)

// Runner runs a program; tests replace it.
type Runner func(ctx context.Context, dir string, out io.Writer, name string, args ...string) error

func execRunner(ctx context.Context, dir string, out io.Writer, name string, args ...string) error {
	c := exec.CommandContext(ctx, name, args...)
	c.Dir = dir
	c.Stdout = out
	var stderr bytes.Buffer
	c.Stderr = io.MultiWriter(out, &stderr)
	c.Env = append(c.Environ(), "COMPOSE_ANSI=never", "DOCKER_CLI_HINTS=false")
	c.WaitDelay = 10 * time.Second
	if err := c.Run(); err != nil {
		if msg := lastLine(stderr.String()); msg != "" {
			return fmt.Errorf("%s", msg)
		}
		return err
	}
	return nil
}

type Docker struct {
	Run  Runner
	Look func(string) bool
}

func (d *Docker) run(ctx context.Context, dir string, out io.Writer, args ...string) error {
	if d.Run != nil {
		return d.Run(ctx, dir, out, "docker", args...)
	}
	return execRunner(ctx, dir, out, "docker", args...)
}

func (d *Docker) output(ctx context.Context, args ...string) (string, error) {
	var b bytes.Buffer
	err := d.run(ctx, "", &b, args...)
	return b.String(), err
}

func (d *Docker) ready() error {
	look := d.Look
	if look == nil {
		look = func(n string) bool { _, err := exec.LookPath(n); return err == nil }
	}
	if !look("docker") {
		return fmt.Errorf("%w: Docker is not installed on this server", ErrNoDocker)
	}
	return nil
}

var (
	reID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,250}$`)
	reImage  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,250}$`)
	reSince  = regexp.MustCompile(`^(\d{1,4}[smhd]|\d{4}-\d{2}-\d{2}(T[\d:]+Z?)?)$`)
	reProj   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	jsonLine = func(s string) []map[string]any {
		var out []map[string]any
		sc := bufio.NewScanner(strings.NewReader(s))
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) == nil {
				out = append(out, m)
			}
		}
		return out
	}
)

// Overview is everything the Docker tab shows at once.
type Overview struct {
	Version    string           `json:"version"`
	Containers []map[string]any `json:"containers"`
	Images     []map[string]any `json:"images"`
	Volumes    []map[string]any `json:"volumes"`
	Networks   []map[string]any `json:"networks"`
	Compose    []map[string]any `json:"compose"`
	Disk       []map[string]any `json:"disk"`
}

func (d *Docker) Overview(ctx context.Context) (*Overview, error) {
	if err := d.ready(); err != nil {
		return nil, err
	}
	o := &Overview{}
	v, err := d.output(ctx, "version", "--format", "{{.Server.Version}}")
	if err != nil {
		return nil, fmt.Errorf("%w: %v (is the Docker daemon running?)", ErrNoDocker, err)
	}
	o.Version = strings.TrimSpace(v)
	f := "{{json .}}"
	if s, err := d.output(ctx, "ps", "-a", "--no-trunc", "--format", f); err == nil {
		o.Containers = jsonLine(s)
	}
	if s, err := d.output(ctx, "images", "--format", f); err == nil {
		o.Images = jsonLine(s)
	}
	if s, err := d.output(ctx, "volume", "ls", "--format", f); err == nil {
		o.Volumes = jsonLine(s)
	}
	if s, err := d.output(ctx, "network", "ls", "--format", f); err == nil {
		o.Networks = jsonLine(s)
	}
	if s, err := d.output(ctx, "compose", "ls", "-a", "--format", "json"); err == nil {
		var arr []map[string]any
		if json.Unmarshal([]byte(strings.TrimSpace(s)), &arr) == nil {
			o.Compose = arr
		}
	}
	if s, err := d.output(ctx, "system", "df", "--format", f); err == nil {
		o.Disk = jsonLine(s)
	}
	for _, p := range []*[]map[string]any{&o.Containers, &o.Images, &o.Volumes, &o.Networks, &o.Compose, &o.Disk} {
		if *p == nil {
			*p = []map[string]any{}
		}
	}
	return o, nil
}

var containerActions = map[string][]string{
	"start": {"start"}, "stop": {"stop", "--time", "20"}, "restart": {"restart", "--time", "20"}, "pause": {"pause"}, "unpause": {"unpause"},
	"kill": {"kill"}, "remove": {"rm", "--force"},
}

var composeActions = map[string][]string{
	"up": {"up", "-d", "--remove-orphans"}, "down": {"down", "--remove-orphans"}, "restart": {"restart"}, "pull": {"pull"}, "stop": {"stop"}, "start": {"start"},
}

// Action runs a container or compose project action.
func (d *Docker) Action(ctx context.Context, kind, id, action string, out io.Writer) error {
	if err := d.ready(); err != nil {
		return err
	}
	switch kind {
	case "container":
		args, ok := containerActions[action]
		if !ok || !reID.MatchString(id) {
			return fmt.Errorf("%w: unknown container action or id", ErrInvalid)
		}
		return d.run(ctx, "", out, append(args, id)...)
	case "compose":
		args, ok := composeActions[action]
		if !ok || !reProj.MatchString(id) {
			return fmt.Errorf("%w: unknown compose action or project", ErrInvalid)
		}
		files, dir, err := d.composeFiles(ctx, id)
		if err != nil {
			return err
		}
		full := []string{"compose", "-p", id}
		for _, f := range files {
			full = append(full, "-f", f)
		}
		return d.run(ctx, dir, out, append(full, args...)...)
	}
	return fmt.Errorf("%w: kind is container or compose", ErrInvalid)
}

// composeFiles finds a project's compose files from `docker compose ls`.
func (d *Docker) composeFiles(ctx context.Context, project string) ([]string, string, error) {
	s, err := d.output(ctx, "compose", "ls", "-a", "--format", "json")
	if err != nil {
		return nil, "", err
	}
	var arr []struct {
		Name        string `json:"Name"`
		ConfigFiles string `json:"ConfigFiles"`
	}
	_ = json.Unmarshal([]byte(strings.TrimSpace(s)), &arr)
	for _, p := range arr {
		if p.Name == project && p.ConfigFiles != "" {
			files := strings.Split(p.ConfigFiles, ",")
			return files, filepath.Dir(files[0]), nil
		}
	}
	return nil, "", fmt.Errorf("%w: compose project %s not found", ErrInvalid, project)
}

func (d *Docker) Logs(ctx context.Context, id string, tail int, since string, out io.Writer) error {
	if err := d.ready(); err != nil {
		return err
	}
	if !reID.MatchString(id) || (since != "" && !reSince.MatchString(since)) {
		return fmt.Errorf("%w: bad id or since", ErrInvalid)
	}
	if tail <= 0 || tail > 5000 {
		tail = 300
	}
	args := []string{"logs", "--tail", strconv.Itoa(tail), "--timestamps"}
	if since != "" {
		args = append(args, "--since", since)
	}
	return d.run(ctx, "", out, append(args, id)...)
}

func (d *Docker) Stats(ctx context.Context) ([]map[string]any, error) {
	if err := d.ready(); err != nil {
		return nil, err
	}
	s, err := d.output(ctx, "stats", "--no-stream", "--format", "{{json .}}")
	if err != nil {
		return nil, err
	}
	rows := jsonLine(s)
	if rows == nil {
		rows = []map[string]any{}
	}
	return rows, nil
}

func (d *Docker) Inspect(ctx context.Context, kind, id string) (string, error) {
	if err := d.ready(); err != nil {
		return "", err
	}
	sub := map[string]string{"container": "container", "image": "image", "volume": "volume", "network": "network"}[kind]
	if sub == "" || !reID.MatchString(id) {
		return "", fmt.Errorf("%w: bad kind or id", ErrInvalid)
	}
	return d.output(ctx, sub, "inspect", id)
}

func (d *Docker) Pull(ctx context.Context, image string, out io.Writer) error {
	if err := d.ready(); err != nil {
		return err
	}
	if !reImage.MatchString(image) {
		return fmt.Errorf("%w: bad image name", ErrInvalid)
	}
	return d.run(ctx, "", out, "pull", image)
}

var pruneArgs = map[string][]string{
	"images": {"image", "prune", "-a", "-f"}, "containers": {"container", "prune", "-f"}, "volumes": {"volume", "prune", "-f"},
	"networks": {"network", "prune", "-f"}, "builder": {"builder", "prune", "-f"}, "system": {"system", "prune", "-f"},
}

func (d *Docker) Prune(ctx context.Context, what string, out io.Writer) error {
	if err := d.ready(); err != nil {
		return err
	}
	args, ok := pruneArgs[what]
	if !ok {
		return fmt.Errorf("%w: prune images, containers, volumes, networks, builder or system", ErrInvalid)
	}
	return d.run(ctx, "", out, args...)
}

func (d *Docker) Remove(ctx context.Context, kind, id string, out io.Writer) error {
	if err := d.ready(); err != nil {
		return err
	}
	args := map[string][]string{"image": {"image", "rm"}, "volume": {"volume", "rm"}, "network": {"network", "rm"}}[kind]
	if args == nil || !reID.MatchString(id) {
		return fmt.Errorf("%w: bad kind or id", ErrInvalid)
	}
	return d.run(ctx, "", out, append(args, id)...)
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}
