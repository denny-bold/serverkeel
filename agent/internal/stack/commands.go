package stack

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"

	"github.com/denny-bold/fleet-console/agent/internal/dispatch"
	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// RegisterCommands installs the web stack commands:
//
//	stack.status                         JSON on stdout
//	stack.install   {web, php: "8.3,8.4", node: "22,24", db, sftp, email}
//	stack.prepare   {docker, caddy}       Git, Docker Engine + compose, Caddy for apps from Git
//	site.create     {user, domain, aliases, kind, php, db_engine, db_name, db_user, db_password, sftp_password,
//	                 node, repo, branch, token, template, install_cmd, build_cmd, start_cmd, env}
//	site.php        {user, php}
//	site.deploy     {user, token}        Node.js: pull, build, restart
//	site.env        {user, env}          Node.js: replace the environment, restart
//	site.env_read   {user}               JSON on stdout
//	site.service    {user, action}       Node.js: start | stop | restart
//	site.logs       {user, lines}        Node.js output on stdout
//	vhost.cert      {name}               retry the Let's Encrypt certificate
//	site.delete     {user, keep_files, drop_db}
//	site.backup     {user}               data: snapshot, repo_password (first time only)
//	site.snapshots  {user}               JSON on stdout
//	site.restore    {user, snapshot}
//
// enabled=false (agent.yaml stack: false) refuses everything but status.
func RegisterCommands(d *dispatch.Dispatcher, s *Stack, enabled bool) {
	reg := func(kind string, fn func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error)) {
		d.Register(kind, func(ctx context.Context, cmd *fleetv1.Command, out dispatch.Output) *fleetv1.CommandResult {
			if !enabled && kind != "stack.status" {
				return &fleetv1.CommandResult{Error: "disabled", Data: map[string]string{"message": "the web stack is turned off on this server (stack: false in /etc/fleet-agent/agent.yaml)"}}
			}
			w := &writer{out: out}
			data, err := fn(ctx, cmd.GetArgs(), w)
			if err != nil {
				code := "failed"
				switch {
				case errors.Is(err, ErrUnsupported):
					code = "unsupported"
				case errors.Is(err, ErrNoSite):
					code = "not_found"
				case ctx.Err() != nil:
					code = "timeout"
				}
				return &fleetv1.CommandResult{Error: code, Data: map[string]string{"message": err.Error()}}
			}
			return &fleetv1.CommandResult{Ok: true, Data: data}
		})
	}
	siteData := func(st *Site) map[string]string {
		d := map[string]string{"user": st.User, "domain": st.Domain, "php": st.PHP, "db_engine": st.DBEngine, "db_name": st.DBName, "root": st.Root,
			"kind": map[bool]string{true: "node", false: "php"}[st.Kind == "node"], "tls": st.TLS, "tls_error": st.TLSError}
		if st.Node != nil {
			d["node"], d["port"], d["commit"] = st.Node.Version, strconv.Itoa(st.Node.Port), st.Node.Commit
		}
		return d
	}
	list := func(v string) []string {
		var out []string
		for _, x := range strings.Split(v, ",") {
			if x = strings.TrimSpace(x); x != "" {
				out = append(out, strings.ToLower(x))
			}
		}
		return out
	}

	reg("stack.status", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		st := s.Status(ctx)
		b, _ := json.Marshal(st)
		_, _ = w.Write(b)
		return map[string]string{"supported": strconv.FormatBool(st.Supported), "sites": strconv.Itoa(len(st.Sites))}, nil
	})
	reg("stack.install", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		if err := s.Install(ctx, InstallArgs{Web: a["web"], PHP: list(a["php"]), Node: list(a["node"]), DB: a["db"], SFTP: a["sftp"] == "true", Email: strings.TrimSpace(a["email"])}, w); err != nil {
			return nil, err
		}
		return map[string]string{"web": s.Web(), "php": strings.Join(s.installedPHP(), ","), "node": strings.Join(s.nodeMajors(), ",")}, nil
	})
	reg("stack.prepare", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		if err := s.Prepare(ctx, PrepareArgs{Docker: a["docker"] == "true", Caddy: a["caddy"] == "true"}, w); err != nil {
			return nil, err
		}
		return map[string]string{"docker": strconv.FormatBool(s.hasDocker(ctx))}, nil
	})
	reg("site.create", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		st, err := s.CreateSite(ctx, SiteArgs{User: a["user"], Domain: a["domain"], Aliases: list(a["aliases"]), PHP: a["php"], Kind: a["kind"],
			DBEngine: a["db_engine"], DBName: a["db_name"], DBUser: a["db_user"], DBPassword: a["db_password"], SFTPPassword: a["sftp_password"],
			Node: NodeArgs{Version: a["node"], Repo: strings.TrimSpace(a["repo"]), Branch: strings.TrimSpace(a["branch"]), Token: a["token"], Template: a["template"],
				Install: a["install_cmd"], Build: a["build_cmd"], Start: a["start_cmd"], Env: a["env"]}}, w)
		if err != nil {
			return nil, err
		}
		return siteData(st), nil
	})
	reg("site.deploy", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		st, err := s.Deploy(ctx, a["user"], a["token"], w)
		if err != nil {
			return nil, err
		}
		return siteData(st), nil
	})
	reg("site.env", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		return nil, s.SetEnv(ctx, a["user"], a["env"], w)
	})
	reg("site.env_read", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		st, err := s.site(a["user"])
		if err != nil {
			return nil, err
		}
		env := s.readEnv(st)
		for _, k := range []string{"NODE_ENV", "PORT", "HOST", "HOSTNAME"} {
			delete(env, k)
		}
		b, _ := json.Marshal(env)
		_, _ = w.Write(b)
		return map[string]string{"count": strconv.Itoa(len(env))}, nil
	})
	reg("site.service", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		return nil, s.NodeAction(ctx, a["user"], a["action"], w)
	})
	reg("site.logs", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		st, err := s.site(a["user"])
		if err != nil {
			return nil, err
		}
		n, _ := strconv.Atoi(a["lines"])
		if n <= 0 || n > 2000 {
			n = 200
		}
		s.tailLog(st, w, n)
		return nil, nil
	})
	reg("vhost.cert", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		v, err := s.Certify(ctx, a["name"], w)
		if err != nil {
			return nil, err
		}
		return map[string]string{"name": v.Name, "tls": v.TLS, "tls_error": v.TLSError, "cert_expires": strconv.FormatInt(v.Expires, 10)}, nil
	})
	reg("site.php", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		st, err := s.SetPHP(ctx, a["user"], a["php"], w)
		if err != nil {
			return nil, err
		}
		return siteData(st), nil
	})
	reg("site.delete", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		kept, err := s.DeleteSite(ctx, a["user"], a["keep_files"] == "true", a["drop_db"] == "true", w)
		if err != nil {
			return nil, err
		}
		return map[string]string{"kept": kept}, nil
	})
	reg("site.backup", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		snap, created, err := s.BackupSite(ctx, a["user"], w)
		if err != nil {
			return nil, err
		}
		data := map[string]string{"snapshot": snap.ID, "short": snap.Short, "bytes": strconv.FormatInt(snap.Bytes, 10)}
		if created {
			data["repo_password"] = s.RepoPassword()
		}
		return data, nil
	})
	reg("site.snapshots", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		snaps, err := s.Snapshots(ctx, a["user"])
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(snaps)
		_, _ = w.Write(b)
		return map[string]string{"count": strconv.Itoa(len(snaps))}, nil
	})
	reg("site.restore", func(ctx context.Context, a map[string]string, w *writer) (map[string]string, error) {
		return nil, s.RestoreSite(ctx, a["user"], a["snapshot"], w)
	})
}

type writer struct {
	mu  sync.Mutex
	out dispatch.Output
}

func (w *writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	total := len(p)
	for len(p) > 0 {
		n := min(len(p), 16<<10)
		w.out(fleetv1.CommandOutput_STREAM_STDOUT, append([]byte(nil), p[:n]...))
		p = p[n:]
	}
	return total, nil
}
