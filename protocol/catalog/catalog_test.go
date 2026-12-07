package catalog

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The real catalog must always build.
func TestRepositoryCatalogBuildsAndVerifies(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	c, raw, sig, err := Build("../../catalog", "test", key)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Apps) < 20 {
		t.Fatalf("%d apps", len(c.Apps))
	}
	if _, err := VerifyCatalog(pub, raw, sig); err != nil {
		t.Fatal(err)
	}
	for _, e := range c.Apps {
		r, err := VerifyRecipe(pub, []byte(e.Recipe), e.Sig)
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Images) == 0 {
			t.Fatalf("%s has no images", r.ID)
		}
	}
	tampered := strings.Replace(c.Apps[0].Recipe, `"compose":"`, `"compose":"x`, 1)
	if _, err := VerifyRecipe(pub, []byte(tampered), c.Apps[0].Sig); err != ErrBadSignature {
		t.Fatalf("tampered recipe: %v", err)
	}
	if _, err := VerifyCatalog(pub, raw, c.Apps[0].Sig); err != ErrBadSignature {
		t.Fatal("a recipe signature must not verify the catalog")
	}
}

func TestRulesRejectUnsafeCompose(t *testing.T) {
	base := func(compose string) error {
		dir := t.TempDir()
		app := filepath.Join(dir, "demo")
		_ = os.MkdirAll(app, 0o755)
		_ = os.WriteFile(filepath.Join(app, "app.yaml"), []byte("id: demo\nname: Demo\nversion: '1'\ncategory: developer\nsummary: s\nwebsite: https://x\nlicense: MIT\nbadge: open\nweb: {service: app, port: 80}\n"), 0o644)
		_ = os.WriteFile(filepath.Join(app, "compose.yml"), []byte(compose), 0o644)
		_, err := Load(app)
		return err
	}
	ok := "services:\n  app:\n    image: nginx:1.27\n    ports: [\"127.0.0.1:${APP_PORT}:80\"]\n    volumes: [./data:/data]\n"
	if err := base(ok); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]string{
		"privileged":  strings.Replace(ok, "    volumes", "    privileged: true\n    volumes", 1),
		"host net":    strings.Replace(ok, "    volumes", "    network_mode: host\n    volumes", 1),
		"socket":      strings.Replace(ok, "./data:/data", "/var/run/docker.sock:/var/run/docker.sock", 1),
		"abs mount":   strings.Replace(ok, "./data:/data", "/etc:/host-etc", 1),
		"escape":      strings.Replace(ok, "./data:/data", "./../../etc:/x", 1),
		"public port": strings.Replace(ok, `"127.0.0.1:${APP_PORT}:80"`, `"80:80"`, 1),
		"latest":      strings.Replace(ok, "nginx:1.27", "nginx:latest", 1),
		"untagged":    strings.Replace(ok, "nginx:1.27", "nginx", 1),
		"named vol":   ok + "volumes:\n  data: {}\n",
		"undeclared":  strings.Replace(ok, "    volumes", "    environment: {X: ${SECRET_THING}}\n    volumes", 1),
		"cap_add":     strings.Replace(ok, "    volumes", "    cap_add: [SYS_ADMIN]\n    volumes", 1),
		"root user":   strings.Replace(ok, "    volumes", "    user: root\n    volumes", 1),
	} {
		if err := base(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestVars(t *testing.T) {
	got := Vars(`a ${A} $B $$NOT ${C:-x} $$`)
	if strings.Join(got, ",") != "A,B,C" {
		t.Fatal(got)
	}
}

func TestElevationsMustBeDeclared(t *testing.T) {
	load := func(extra, compose string) error {
		dir := t.TempDir()
		app := filepath.Join(dir, "demo")
		_ = os.MkdirAll(app, 0o755)
		_ = os.WriteFile(filepath.Join(app, "app.yaml"), []byte("id: demo\nname: Demo\nversion: '1'\ncategory: monitoring\nsummary: s\nwebsite: https://x\nlicense: MIT\nbadge: open\n"+extra), 0o644)
		_ = os.WriteFile(filepath.Join(app, "compose.yml"), []byte(compose), 0o644)
		_, err := Load(app)
		return err
	}
	sock := "services:\n  app:\n    image: amir20/dozzle:v8.1.0\n    volumes: [/var/run/docker.sock:/var/run/docker.sock:ro]\n"
	vpn := "services:\n  app:\n    image: wg:15\n    cap_add: [NET_ADMIN, SYS_MODULE]\n    sysctls: {net.ipv4.ip_forward: 1}\n"
	hostpid := "services:\n  app:\n    image: nd:2\n    pid: host\n    cap_add: [SYS_PTRACE]\n    security_opt: [apparmor:unconfined]\n"
	cases := []struct {
		name, extra, compose string
		ok                   bool
	}{
		{"socket without elevation", "", sock, false},
		{"socket with elevation", "elevated: [{kind: docker-socket, why: reads container logs}]\n", sock, true},
		{"elevation without reason", "elevated: [{kind: docker-socket, why: ''}]\n", sock, false},
		{"unknown elevation", "elevated: [{kind: root, why: x}]\n", sock, false},
		{"vpn with net-admin", "elevated: [{kind: net-admin, why: WireGuard interface}]\n", vpn, true},
		{"vpn without", "", vpn, false},
		{"other cap with net-admin", "elevated: [{kind: net-admin, why: x}]\n", strings.Replace(vpn, "SYS_MODULE", "SYS_ADMIN", 1), false},
		{"host pid", "elevated: [{kind: host-pid, why: process charts}]\n", hostpid, true},
		{"host pid wrong kind", "elevated: [{kind: net-admin, why: x}]\n", hostpid, false},
		{"pid other than host", "elevated: [{kind: host-pid, why: x}]\n", strings.Replace(hostpid, "pid: host", "pid: service:db", 1), false},
		{"host network", "elevated: [{kind: host-network, why: agent}]\n", "services:\n  app:\n    image: a:1\n    network_mode: host\n", true},
		{"host network with ports", "elevated: [{kind: host-network, why: agent}]\n", "services:\n  app:\n    image: a:1\n    network_mode: host\n    ports: [\"127.0.0.1:${APP_PORT}:80\"]\n", false},
		{"privileged stays out", "elevated: [{kind: docker-socket, why: x}, {kind: host-pid, why: x}]\n", "services:\n  app:\n    image: a:1\n    privileged: true\n", false},
	}
	for _, c := range cases {
		if err := load(c.extra, c.compose); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", c.name, err)
		}
	}
}

func TestSecretFormatsAndJWT(t *testing.T) {
	r := &Recipe{ID: "demo", Name: "D", Version: "1", Category: "developer", Summary: "s", Website: "https://x", License: "MIT", Badge: "open",
		Secrets: []Secret{{Key: "JWT_SECRET", Length: 40}, {Key: "ENC_KEY", Format: "hex"}},
		Derived: []Derived{{Key: "ANON_KEY", JWTSecret: "JWT_SECRET", JWTRole: "anon"}},
		Compose: "services:\n  app:\n    image: a:1\n    environment: {A: \"${ANON_KEY}\", E: \"${ENC_KEY}\"}\n"}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	r.Secrets[1].Format = "base32"
	r.Derived = append(r.Derived, Derived{Key: "BAD", JWTSecret: "NOPE", JWTRole: "anon"}, Derived{Key: "BOTH", Bcrypt: "JWT_SECRET", JWTSecret: "JWT_SECRET", JWTRole: "x"})
	err := r.Validate()
	for _, want := range []string{"format", "derived BAD", "derived BOTH"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q in %v", want, err)
		}
	}
}

func TestGPUServicesAndMediaMounts(t *testing.T) {
	load := func(extra, compose string) error {
		dir := t.TempDir()
		app := filepath.Join(dir, "demo")
		_ = os.MkdirAll(app, 0o755)
		_ = os.WriteFile(filepath.Join(app, "app.yaml"), []byte("id: demo\nname: Demo\nversion: '1'\ncategory: media\nsummary: s\nwebsite: https://x\nlicense: MIT\nbadge: open\n"+extra), 0o644)
		_ = os.WriteFile(filepath.Join(app, "compose.yml"), []byte(compose), 0o644)
		_, err := Load(app)
		return err
	}
	two := "services:\n  app:\n    image: a:1\n  db:\n    image: b:1\n"
	media := "services:\n  app:\n    image: a:1\n    volumes:\n      - type: bind\n        source: /srv/media\n        target: /media\n        read_only: true\n        bind: {propagation: rslave, create_host_path: true}\n"
	cases := []struct {
		name, extra, compose string
		ok                   bool
	}{
		{"gpu service exists", "gpu: [app]\n", two, true},
		{"gpu unknown service", "gpu: [web]\n", two, false},
		{"gpu too many", "gpu: [app, db, app, db]\n", two, false},
		{"devices still refused", "gpu: [app]\n", "services:\n  app:\n    image: a:1\n    devices: [/dev/dri:/dev/dri]\n", false},
		{"media read-only declared", "host_mounts: [{path: /srv/media, ro: true}]\n", media, true},
		{"media undeclared", "", media, false},
		{"media writable", "host_mounts: [{path: /srv/media, ro: true}]\n", strings.Replace(media, "read_only: true", "read_only: false", 1), false},
	}
	for _, c := range cases {
		if err := load(c.extra, c.compose); (err == nil) != c.ok {
			t.Errorf("%s: err = %v", c.name, err)
		}
	}
}
