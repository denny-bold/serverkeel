package docker

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

type call struct {
	dir  string
	args string
}

func fake(answers map[string]string) (*Docker, *[]call) {
	var calls []call
	d := &Docker{Look: func(string) bool { return true }, Run: func(_ context.Context, dir string, out io.Writer, name string, args ...string) error {
		line := strings.Join(args, " ")
		calls = append(calls, call{dir, line})
		for k, v := range answers {
			if strings.HasPrefix(line, k) {
				_, _ = io.WriteString(out, v)
				return nil
			}
		}
		return nil
	}}
	return d, &calls
}

func TestOverview(t *testing.T) {
	d, _ := fake(map[string]string{
		"version":    "27.3.1\n",
		"ps -a":      `{"ID":"abc","Names":"web","State":"running","Labels":"com.docker.compose.project=shop"}` + "\n" + `{"ID":"def","Names":"db","State":"exited"}` + "\n",
		"images":     `{"Repository":"nginx","Tag":"latest","Size":"190MB"}` + "\n",
		"compose ls": `[{"Name":"shop","Status":"running(2)","ConfigFiles":"/srv/shop/compose.yml"}]`,
	})
	o, err := d.Overview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if o.Version != "27.3.1" || len(o.Containers) != 2 || o.Containers[1]["Names"] != "db" || len(o.Images) != 1 || o.Compose[0]["Name"] != "shop" {
		t.Fatalf("%+v", o)
	}
	if o.Volumes == nil || o.Networks == nil {
		t.Fatal("nil lists")
	}
}

func TestActionsValidateAndFindComposeFiles(t *testing.T) {
	d, calls := fake(map[string]string{"compose ls": `[{"Name":"shop","ConfigFiles":"/srv/shop/compose.yml,/srv/shop/compose.prod.yml"}]`})
	if err := d.Action(context.Background(), "container", "web", "restart", io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := d.Action(context.Background(), "compose", "shop", "up", io.Discard); err != nil {
		t.Fatal(err)
	}
	last := (*calls)[len(*calls)-1]
	if last.dir != "/srv/shop" || last.args != "compose -p shop -f /srv/shop/compose.yml -f /srv/shop/compose.prod.yml up -d --remove-orphans" {
		t.Fatalf("%+v", last)
	}
	for _, bad := range [][3]string{{"container", "web; rm -rf /", "stop"}, {"container", "web", "exec"}, {"compose", "Shop!", "up"}, {"compose", "missing", "up"}, {"volume", "x", "rm"}} {
		if err := d.Action(context.Background(), bad[0], bad[1], bad[2], io.Discard); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
	if err := d.Prune(context.Background(), "everything", io.Discard); !errors.Is(err, ErrInvalid) {
		t.Fatal("bad prune accepted")
	}
	if err := d.Logs(context.Background(), "web", 0, "1h; ls", io.Discard); !errors.Is(err, ErrInvalid) {
		t.Fatal("bad since accepted")
	}
}

func TestNoDocker(t *testing.T) {
	d := &Docker{Look: func(string) bool { return false }}
	if _, err := d.Overview(context.Background()); !errors.Is(err, ErrNoDocker) {
		t.Fatalf("got %v", err)
	}
}

func TestRunImage(t *testing.T) {
	d, calls := fake(map[string]string{"run -d": "abc123def456\n"})
	var envSeen string
	inner := d.Run
	d.Run = func(ctx context.Context, dir string, out io.Writer, name string, args ...string) error {
		for i, a := range args {
			if a == "--env-file" {
				b, _ := os.ReadFile(args[i+1])
				envSeen = string(b)
			}
		}
		return inner(ctx, dir, out, name, args...)
	}
	id, err := d.RunImage(context.Background(), RunSpec{Image: "nginx:1.27", Name: "web", Ports: []string{"8080:80", "5353:53/udp"}, Volumes: []string{"data:/usr/share/nginx/html", "/srv/site:/site:ro"},
		Env: []byte("A=1\n# c\nexport B=two words\n"), Memory: "256m", Command: "nginx -g daemon_off", By: "Denny"}, io.Discard)
	if err != nil || id != "abc123def456" {
		t.Fatal(id, err)
	}
	if (*calls)[0].args != "pull nginx:1.27" {
		t.Fatal((*calls)[0])
	}
	run := (*calls)[1].args
	for _, want := range []string{"run -d --label serverkeel.run=1 --label serverkeel.by=Denny --name web --restart unless-stopped", "-p 127.0.0.1:8080:80", "-p 127.0.0.1:5353:53/udp",
		"-v data:/usr/share/nginx/html", "-v /srv/site:/site:ro", "--memory 256m", "nginx:1.27 nginx -g daemon_off"} {
		if !strings.Contains(run, want) {
			t.Errorf("missing %q in %s", want, run)
		}
	}
	if envSeen != "A=1\nB=two words\n" || strings.Contains(run, "two words") {
		t.Fatalf("env %q / %s", envSeen, run)
	}
	// The env file is gone afterwards.
	for _, a := range strings.Fields(run) {
		if strings.HasSuffix(a, ".env") {
			if _, err := os.Stat(a); err == nil {
				t.Fatal("env file left behind")
			}
		}
	}
	for _, bad := range []RunSpec{{Image: "x; rm -rf /"}, {Image: "nginx", Ports: []string{"80"}}, {Image: "nginx", Ports: []string{"70000:80"}},
		{Image: "nginx", Volumes: []string{"/:/host"}}, {Image: "nginx", Volumes: []string{"/etc/ssh:/x"}}, {Image: "nginx", Volumes: []string{"/var/run/docker.sock:/var/run/docker.sock"}},
		{Image: "nginx", Volumes: []string{"/srv/../etc:/x"}}, {Image: "nginx", Restart: "sometimes"}, {Image: "nginx", Memory: "lots"}, {Image: "nginx", Env: []byte("1BAD=x")}, {Image: "nginx", Name: "-rm"}} {
		if _, err := d.RunImage(context.Background(), bad, io.Discard); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	d2, calls2 := fake(nil)
	if _, err := d2.RunImage(context.Background(), RunSpec{Image: "redis", Ports: []string{"6379:6379"}, Public: true}, io.Discard); err != nil || !strings.Contains((*calls2)[1].args, "-p 6379:6379") || strings.Contains((*calls2)[1].args, "127.0.0.1") {
		t.Fatal(err, *calls2)
	}
}
