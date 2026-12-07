package deploy

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withImages(d *Deployer, f *fakeEnv) {
	inner := d.Run
	d.Run = func(ctx context.Context, dir string, env []string, out io.Writer, name string, args ...string) error {
		line := name + " " + strings.Join(args, " ")
		switch {
		case strings.HasPrefix(line, "docker pull "):
			f.images[args[1]] = true
			for _, e := range env {
				if strings.HasPrefix(e, "DOCKER_CONFIG=") {
					b, _ := os.ReadFile(filepath.Join(strings.TrimPrefix(e, "DOCKER_CONFIG="), "config.json"))
					f.calls = append(f.calls, "config "+string(b))
				}
			}
		case strings.HasPrefix(line, "docker image inspect --format"):
			f.calls = append(f.calls, line)
			io.WriteString(out, "sha256:"+strings.Repeat("ab", 32)+"\n")
			return nil
		case strings.HasPrefix(line, "docker tag "):
			f.images[args[2]] = true
		}
		return inner(ctx, dir, env, out, name, args...)
	}
}

func TestImageDeployPullsAndRollsBack(t *testing.T) {
	f := &fakeEnv{images: map[string]bool{}, healthy: true}
	d := newDeployer(t, f)
	withImages(d, f)
	s := Spec{App: "web", Build: "image", Image: "ghcr.io/acme/web", Ref: "v1.4.0", Port: 8080, RegistryUser: "acme-bot"}
	st, err := d.DeployWith(context.Background(), s, nil, "", "ghp_secret", io.Discard)
	if err != nil {
		t.Fatal(err, f.calls)
	}
	want := strings.Repeat("ab", 20)
	if st.Sha != want || !f.images["fleet-app-web:"+short(want)] {
		t.Fatalf("%+v %v", st, f.images)
	}
	joined := strings.Join(f.calls, "\n")
	if !strings.Contains(joined, "docker pull ghcr.io/acme/web:v1.4.0") || !strings.Contains(joined, `"ghcr.io":{"auth":"`) || strings.Contains(joined, "git ") || strings.Contains(joined, "docker build") {
		t.Fatal(joined)
	}
	// rollback to that release: no pull
	f.calls = nil
	s.Sha = want
	if _, err := d.DeployWith(context.Background(), s, nil, "", "", io.Discard); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(f.calls, "\n"), "docker pull") {
		t.Fatal("pulled again")
	}
	for _, bad := range []Spec{{App: "web", Build: "image", Image: "Not An Image", Port: 80}, {App: "web", Build: "image", Image: "ghcr.io/a/b", Ref: "bad tag", Port: 80},
		{App: "web", Build: "image", Image: "ghcr.io/a/b", Port: 0}, {App: "web", Build: "image", Image: "ghcr.io/a/b", Port: 80, Repo: "https://github.com/a/b"}} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	if registryHost("acme/web") != "https://index.docker.io/v1/" || registryHost("localhost:5000/web") != "localhost:5000" {
		t.Fatal("registry host")
	}
}

func TestBuildAndPush(t *testing.T) {
	f := &fakeEnv{images: map[string]bool{}, healthy: true, head: sha1}
	d := newDeployer(t, f)
	withImages(d, f)
	s := spec()
	s.Push = "registry.acme.test:5000/web"
	s.RegistryUser = "ci"
	img, sha, msg, err := d.Build(context.Background(), s, "tok", "regpass", io.Discard)
	if err != nil {
		t.Fatal(err, f.calls)
	}
	if img != "registry.acme.test:5000/web:"+short(sha1) || sha != sha1 || msg != "Fix the thing" {
		t.Fatal(img, sha, msg)
	}
	var pushEnv []string
	for i, c := range f.calls {
		if strings.HasPrefix(c, "docker push ") {
			pushEnv = f.envs[i]
		}
	}
	if len(pushEnv) != 1 || !strings.HasPrefix(pushEnv[0], "DOCKER_CONFIG=") {
		t.Fatal(pushEnv)
	}
	if _, err := os.Stat(strings.TrimPrefix(pushEnv[0], "DOCKER_CONFIG=")); !os.IsNotExist(err) {
		t.Fatal("login left behind")
	}
	if strings.Contains(strings.Join(f.calls, "\n"), "docker run") {
		t.Fatal("a build server runs nothing")
	}
	s.Push = ""
	if _, _, _, err := d.Build(context.Background(), s, "", "", io.Discard); err == nil {
		t.Fatal("no push target accepted")
	}
}
