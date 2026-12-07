package claudecode

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

func me(t *testing.T) string {
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	return u.Username
}

func TestRunBuildsTheCommandAndStreams(t *testing.T) {
	name := me(t)
	w, _ := lookup(name)
	if binary(w) == "" {
		bin := filepath.Join(t.TempDir(), "claude")
		os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755)
		t.Setenv("PATH", filepath.Dir(bin)+":"+os.Getenv("PATH"))
	}
	var got *exec.Cmd
	c := &Claude{Exec: func(_ context.Context, cmd *exec.Cmd) error {
		got = cmd
		io.WriteString(cmd.Stdout, `{"type":"system","subtype":"init","session_id":"0b8e2f9a-1c2d-4e5f-8a9b-0c1d2e3f4a5b"}`+"\n\n")
		io.WriteString(cmd.Stdout, `{"type":"assistant","message":{"content":[{"type":"text","text":"key sk-ant-123 seen"}]}}`+"\n")
		io.WriteString(cmd.Stdout, `{"type":"result","subtype":"success","total_cost_usd":0.0123,"num_turns":3,"is_error":false,"result":"Done","session_id":"0b8e2f9a-1c2d-4e5f-8a9b-0c1d2e3f4a5b"}`+"\n")
		return nil
	}}
	var out bytes.Buffer
	dir := t.TempDir()
	res, err := c.Do(context.Background(), Run{User: name, Cwd: dir, Prompt: "fix the tests", Session: "0b8e2f9a-1c2d-4e5f-8a9b-0c1d2e3f4a5b", Mode: "acceptEdits",
		Model: "sonnet", Allowed: []string{"Bash(npm test:*)", "Edit"}, APIKey: "sk-ant-123"}, &out)
	if err != nil {
		t.Fatal(err)
	}
	if res.Session != "0b8e2f9a-1c2d-4e5f-8a9b-0c1d2e3f4a5b" || res.Turns != 3 || res.Cost != 0.0123 {
		t.Fatalf("%+v", res)
	}
	a := strings.Join(got.Args[1:], " ")
	for _, want := range []string{"-p fix the tests", "--output-format stream-json --verbose", "--permission-mode acceptEdits", "--resume 0b8e2f9a", "--model sonnet", "--allowedTools Bash(npm test:*),Edit"} {
		if !strings.Contains(a, want) {
			t.Fatalf("missing %q in %s", want, a)
		}
	}
	if got.Dir != dir || !strings.Contains(strings.Join(got.Env, " "), "ANTHROPIC_API_KEY=sk-ant-123") {
		t.Fatal(got.Dir, got.Env)
	}
	if n := strings.Count(out.String(), "\n"); n != 3 {
		t.Fatalf("%d lines: %q", n, out.String())
	}
}

func TestRunRules(t *testing.T) {
	name := me(t)
	c := &Claude{Exec: func(context.Context, *exec.Cmd) error { return nil }}
	for _, r := range []Run{{User: name, Cwd: "relative", Prompt: "x"}, {User: name, Cwd: "/tmp", Prompt: ""}, {User: name, Cwd: "/tmp", Prompt: "x", Mode: "yolo"},
		{User: name, Cwd: "/tmp", Prompt: "x", Session: "not-a-uuid"}, {User: name, Cwd: "/tmp", Prompt: "x", Allowed: []string{"rm -rf /"}}, {User: "Bad User", Cwd: "/tmp", Prompt: "x"}} {
		if _, err := c.Do(context.Background(), r, io.Discard); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%+v: %v", r, err)
		}
	}
}

func TestSessionsAndTranscript(t *testing.T) {
	home := t.TempDir()
	w := &Who{Name: "x", Home: home}
	d := projectDir(w, "/srv/my.app")
	if !strings.HasSuffix(d, "/.claude/projects/-srv-my-app") {
		t.Fatal(d)
	}
	os.MkdirAll(d, 0o700)
	id := "0b8e2f9a-1c2d-4e5f-8a9b-0c1d2e3f4a5b"
	os.WriteFile(filepath.Join(d, id+".jsonl"), []byte(`{"type":"summary"}`+"\n"+`{"type":"user","message":{"content":[{"type":"text","text":"Add   a health   endpoint"}]}}`+"\n"), 0o600)
	if got := firstPrompt(filepath.Join(d, id+".jsonl")); got != "Add a health endpoint" {
		t.Fatal(got)
	}
}
