package deploy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Images built somewhere else: CI or a build server pushes to a registry, the
// app's server pulls (build "image"). deploy.build is the build-server half:
// fetch, build and push, without running anything.
//
//	deploy.build {spec (JSON, push set), token, registry_token}   data: image, sha, message

var (
	reImage = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(\.[a-z0-9-]+)*(:\d{1,5})?(/[a-z0-9]+([._-][a-z0-9]+)*)+$`)
	reTag   = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	reHex   = regexp.MustCompile(`[0-9a-f]{40,64}`)
)

// registryHost is the part of an image name docker logs in to.
func registryHost(img string) string {
	first, _, ok := strings.Cut(img, "/")
	if ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		return first
	}
	return "https://index.docker.io/v1/"
}

// dockerConfig writes a throwaway docker config with the registry login and returns
// the env for docker and a cleanup. No login: the normal config (public images).
func dockerConfig(img, user, token string) ([]string, func(), error) {
	if token == "" {
		return nil, func() {}, nil
	}
	dir, err := os.MkdirTemp("", "fleet-docker-*")
	if err != nil {
		return nil, nil, err
	}
	if user == "" {
		user = "oauth2"
	}
	cfg := map[string]any{"auths": map[string]any{registryHost(img): map[string]string{"auth": base64.StdEncoding.EncodeToString([]byte(user + ":" + token))}}}
	b, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), b, 0o600); err != nil {
		os.RemoveAll(dir)
		return nil, nil, err
	}
	return []string{"DOCKER_CONFIG=" + dir}, func() { os.RemoveAll(dir) }, nil
}

// pullImage pulls image:tag and tags it as this app's release; returns the release id (the image digest).
func (d *Deployer) pullImage(ctx context.Context, spec Spec, registryToken string, out io.Writer) (sha, msg string, err error) {
	ref := spec.Image + ":" + spec.Ref
	env, done, err := dockerConfig(spec.Image, spec.RegistryUser, registryToken)
	if err != nil {
		return "", "", err
	}
	defer done()
	step(out, "Pulling %s", ref)
	if err := d.run(ctx, "", env, out, "docker", "pull", ref); err != nil {
		return "", "", fmt.Errorf("pull failed (check the image name, tag and registry login): %w", err)
	}
	id, err := d.output(ctx, "", "docker", "image", "inspect", "--format", "{{.Id}}", ref)
	if err != nil {
		return "", "", err
	}
	sha = reHex.FindString(id)
	if sha == "" {
		return "", "", fmt.Errorf("no image id for %s", ref)
	}
	sha = sha[:40]
	if err := d.run(ctx, "", nil, io.Discard, "docker", "tag", ref, image(spec.App)+":"+short(sha)); err != nil {
		return "", "", err
	}
	return sha, "Image " + ref, nil
}

// Build fetches and builds on this server and pushes the image to spec.Push, tagged with the commit.
func (d *Deployer) Build(ctx context.Context, spec Spec, token, registryToken string, out io.Writer) (img, sha, msg string, err error) {
	if spec.Push == "" || !reImage.MatchString(spec.Push) {
		return "", "", "", fmt.Errorf("%w: the image to push, like ghcr.io/acme/app", ErrInvalid)
	}
	spec.Build = "dockerfile"
	if err := spec.Validate(); err != nil {
		return "", "", "", err
	}
	if spec.Stack() {
		return "", "", "", fmt.Errorf("%w: only apps from a repository can be built on a build server", ErrInvalid)
	}
	if err := d.ready(true, true); err != nil {
		return "", "", "", err
	}
	unlock, err := d.lock(spec.App)
	if err != nil {
		return "", "", "", err
	}
	defer unlock()
	if err := os.MkdirAll(d.appDir(spec.App), 0o700); err != nil {
		return "", "", "", err
	}
	ref := spec.Ref
	if spec.Sha != "" {
		ref = spec.Sha
	}
	if sha, msg, err = d.fetch(ctx, spec, ref, token, out); err != nil {
		return "", "", "", err
	}
	if err := d.writeFiles(spec, d.srcDir(spec), out); err != nil {
		return "", "", "", err
	}
	img = spec.Push + ":" + short(sha)
	buildDir := filepath.Join(d.appDir(spec.App), "src", spec.Path)
	step(out, "Building %s", img)
	if err := d.run(ctx, buildDir, nil, out, "docker", "build", "--pull", "-t", img, "-f", filepath.Join(buildDir, spec.Dockerfile),
		"--label", "fleet.app="+spec.App, "--label", "fleet.sha="+sha, buildDir); err != nil {
		return "", "", "", fmt.Errorf("build failed: %w", err)
	}
	env, done, err := dockerConfig(spec.Push, spec.RegistryUser, registryToken)
	if err != nil {
		return "", "", "", err
	}
	defer done()
	step(out, "Pushing %s", img)
	if err := d.run(ctx, "", env, out, "docker", "push", img); err != nil {
		return "", "", "", fmt.Errorf("push failed (check the registry login): %w", err)
	}
	// Builds pile up on a build server; keep the last few of this app.
	if ids, err := d.output(ctx, "", "docker", "images", "--filter", "label=fleet.app="+spec.App, "--format", "{{.Repository}}:{{.Tag}}"); err == nil {
		for i, r := range strings.Fields(ids) {
			if i >= max(spec.Keep, 3) && r != img {
				_ = d.run(ctx, "", nil, io.Discard, "docker", "rmi", r)
			}
		}
	}
	return img, sha, msg, nil
}
