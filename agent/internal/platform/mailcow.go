package platform

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/denny-bold/fleet-console/agent/internal/stack"
)

// Mailcow is a handle on the Mailcow this agent installed: its API (with the
// key kept in mailcow.conf), its database and its mail volume. Imports use
// it to add domains, mailboxes and aliases.
type Mailcow struct {
	Dir      string // the mailcow-dockerized folder
	Hostname string
	APIBase  string // http://127.0.0.1:<port>/api/v1
	APIKey   string
	m        *Manager
}

var ErrNoMailcow = errors.New("no_mailcow")

func randomAlnum(n int) string {
	const a = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, n)
	for i := range b {
		x, _ := rand.Int(rand.Reader, big.NewInt(int64(len(a))))
		b[i] = a[x.Int64()]
	}
	return string(b)
}

// mailcowAPIConf adds an API key that only the host (through Docker's
// gateway on Mailcow's network) may use.
func mailcowAPIConf(conf map[string]string) map[string]string {
	net := conf["IPV4_NETWORK"]
	if net == "" {
		net = "172.22.1"
	}
	return map[string]string{"API_KEY": randomAlnum(32), "API_ALLOW_FROM": "127.0.0.1,::1," + net + ".1"}
}

// Mailcow returns the installed Mailcow, giving it an API key first if it
// has none (Mailcows installed before keys were set up).
func (m *Manager) Mailcow(ctx context.Context) (*Mailcow, error) {
	st, err := m.state("mailcow")
	if err != nil {
		return nil, ErrNoMailcow
	}
	dir := m.projectDir("mailcow")
	confPath := filepath.Join(dir, "mailcow.conf")
	conf := readEnv(confPath)
	if conf["API_KEY"] == "" {
		if err := setEnv(confPath, mailcowAPIConf(conf)); err != nil {
			return nil, err
		}
		if err := m.compose(ctx, dir, io.Discard, "up", "-d", "--quiet-pull"); err != nil {
			return nil, fmt.Errorf("restart Mailcow with an API key: %w", err)
		}
		conf = readEnv(confPath)
	}
	port := conf["HTTP_PORT"]
	if port == "" {
		port = fmt.Sprint(st.Port)
	}
	return &Mailcow{Dir: dir, Hostname: conf["MAILCOW_HOSTNAME"], APIBase: "http://127.0.0.1:" + port + "/api/v1", APIKey: conf["API_KEY"], m: m}, nil
}

// API calls Mailcow's REST API. Write calls answer a list of
// {type, msg}; anything but "success" is an error.
func (c *Mailcow) API(ctx context.Context, method, path string, body, into any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	cl := c.m.HTTP
	if cl == nil {
		cl = &http.Client{Timeout: 60 * time.Second}
	}
	var last error
	for i := 0; i < 20; i++ { // the API answers once php-fpm is up
		req, _ := http.NewRequestWithContext(ctx, method, c.APIBase+path, rd)
		req.Header.Set("X-API-Key", c.APIKey)
		req.Header.Set("Content-Type", "application/json")
		if c.Hostname != "" {
			req.Host = c.Hostname
		}
		res, err := cl.Do(req)
		if err == nil && res.StatusCode < 500 {
			defer res.Body.Close()
			raw, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
			if res.StatusCode == 401 || res.StatusCode == 403 {
				return fmt.Errorf("Mailcow refused the API key (HTTP %d)", res.StatusCode)
			}
			if method != http.MethodGet {
				var rs []struct {
					Type string `json:"type"`
					Msg  any    `json:"msg"`
				}
				if json.Unmarshal(raw, &rs) == nil {
					for _, r := range rs {
						if r.Type != "success" {
							return fmt.Errorf("Mailcow: %v", r.Msg)
						}
					}
				}
			}
			if into != nil {
				return json.Unmarshal(raw, into)
			}
			return nil
		}
		if err == nil {
			res.Body.Close()
			err = fmt.Errorf("HTTP %d", res.StatusCode)
		}
		last = err
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.m.poll() / 2):
		}
	}
	return fmt.Errorf("Mailcow API did not answer: %v", last)
}

// SQL runs statements in Mailcow's database.
func (c *Mailcow) SQL(ctx context.Context, sql string) error {
	env := readEnv(filepath.Join(c.Dir, "mailcow.conf"))
	var b bytes.Buffer
	err := c.m.run().Run(ctx, stack.Cmd{Name: "docker", Args: []string{"compose", "exec", "-T", "mysql-mailcow", "mysql", "-u" + env["DBUSER"], "-p" + env["DBPASS"], env["DBNAME"]},
		Dir: c.Dir, Stdin: []byte(sql)}, &b)
	if err != nil {
		return fmt.Errorf("Mailcow database: %s", strings.TrimSpace(b.String()))
	}
	return nil
}

// VmailPath is where the mail volume lives on the host.
func (c *Mailcow) VmailPath(ctx context.Context) (string, error) {
	project := readEnv(filepath.Join(c.Dir, "mailcow.conf"))["COMPOSE_PROJECT_NAME"]
	if project == "" {
		project = "mailcowdockerized"
	}
	out, err := c.m.quiet(ctx, c.Dir, "docker", "volume", "inspect", "--format", "{{.Mountpoint}}", project+"_vmail-vol-1")
	p := strings.TrimSpace(out)
	if err != nil || !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("Mailcow's mail volume was not found: %s", p)
	}
	return p, nil
}

// Doveadm runs doveadm in Mailcow's Dovecot.
func (c *Mailcow) Doveadm(ctx context.Context, args ...string) error {
	return c.m.sh(ctx, c.Dir, io.Discard, "docker", append([]string{"compose", "exec", "-T", "dovecot-mailcow", "doveadm"}, args...)...)
}
