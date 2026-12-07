package scripts

import (
	"context"
	"encoding/base64"
	"os"
	"strings"
	"testing"
	"time"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

func collect() (*streamWriter, *streamWriter, *strings.Builder, *strings.Builder) {
	var o, e strings.Builder
	out := func(s fleetv1.CommandOutput_Stream, b []byte) {
		if s == fleetv1.CommandOutput_STREAM_STDOUT {
			o.Write(b)
		} else {
			e.Write(b)
		}
	}
	return &streamWriter{out: out, stream: fleetv1.CommandOutput_STREAM_STDOUT}, &streamWriter{out: out, stream: fleetv1.CommandOutput_STREAM_STDERR}, &o, &e
}

func args(script string, extra map[string]string) map[string]string {
	a := map[string]string{"interpreter": "sh", "script": base64.StdEncoding.EncodeToString([]byte(script))}
	for k, v := range extra {
		a[k] = v
	}
	return a
}

func TestRunWithEnvAndExitCode(t *testing.T) {
	r := &Runner{Dir: t.TempDir(), Enabled: true}
	req, err := Parse(args("echo \"hello $SITE\"; echo oops >&2; exit 3", map[string]string{"env": `{"SITE":"example.com; rm -rf /"}`}))
	if err != nil {
		t.Fatal(err)
	}
	so, se, o, e := collect()
	code, err := r.Run(context.Background(), req, so, se)
	if err != nil || code != 3 {
		t.Fatalf("%d %v", code, err)
	}
	if o.String() != "hello example.com; rm -rf /\n" || e.String() != "oops\n" {
		t.Fatalf("%q %q", o.String(), e.String())
	}
	if ents, _ := os.ReadDir(r.Dir); len(ents) != 0 {
		t.Fatal("script file left behind")
	}
}

func TestTimeoutKillsTheGroup(t *testing.T) {
	r := &Runner{Dir: t.TempDir(), Enabled: true}
	req, _ := Parse(args("sleep 30 & sleep 30; echo never", nil))
	req.Timeout = 300 * time.Millisecond
	so, se, o, _ := collect()
	start := time.Now()
	code, err := r.Run(context.Background(), req, so, se)
	if err == nil || !strings.Contains(err.Error(), "timeout") || code != -1 || time.Since(start) > 4*time.Second || strings.Contains(o.String(), "never") {
		t.Fatalf("%d %v %s", code, err, time.Since(start))
	}
}

func TestParseRefusesBadInput(t *testing.T) {
	for _, a := range []map[string]string{
		{"interpreter": "perl", "script": "ZWNobw=="},
		{"interpreter": "sh", "script": "!!"},
		{"interpreter": "sh", "script": ""},
		args("echo", map[string]string{"env": `{"lower":"x"}`}),
		args("echo", map[string]string{"env": `{"OK":"a\u0000b"}`}),
	} {
		if _, err := Parse(a); err == nil {
			t.Fatalf("%v accepted", a)
		}
	}
	req, err := Parse(args("echo", map[string]string{"timeout": "99999"}))
	if err != nil || req.Timeout != 600*time.Second {
		t.Fatalf("%v %v", req.Timeout, err)
	}
}
