package stack

// Host pieces for native app deploys (the deploy package's native mode):
// OS packages, a PHP-FPM pool per app, databases and the server's Caddy.
// Every call is safe to repeat; packages already present are skipped so a
// redeploy doesn't touch apt.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// NativeNeeds is what an app needs from the host.
type NativeNeeds struct {
	PHP       string // "8.3"; "" for none
	DB        string // postgresql | mariadb | ""
	Cache     string // valkey | redis | ""
	Caddy     bool   // the app is served by the server's own Caddy (PHP, static)
	BuildDeps bool   // compilers and headers (Ruby, Erlang, native extensions)
	Composer  bool
}

var nativeAppRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,40}$`)

func (s *Stack) look(name string) bool {
	if s.Root != "" && s.Root != "/" {
		return exists(s.path("/usr/bin/" + name))
	}
	_, err := exec.LookPath(name)
	return err == nil
}

// EnsureNative installs what's missing for a native app.
func (s *Stack) EnsureNative(ctx context.Context, n NativeNeeds, out io.Writer) error {
	o := s.osRelease()
	if !supported(o) {
		return fmt.Errorf("%w: native deploys run on Debian 12/13 and Ubuntu 22.04/24.04 (this is %s)", ErrUnsupported, orUnknown(o.Pretty))
	}
	if n.PHP != "" && !versionRe.MatchString(n.PHP) {
		return fmt.Errorf("PHP %q is not offered", n.PHP)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var pkgs []string
	for _, p := range []string{"git", "curl", "ca-certificates", "xz-utils", "unzip", "tar"} {
		if !s.look(p) && !(p == "ca-certificates" && exists(s.path("/etc/ssl/certs/ca-certificates.crt"))) {
			pkgs = append(pkgs, p)
		}
	}
	if n.BuildDeps && !s.look("gcc") {
		pkgs = append(pkgs, "build-essential", "pkg-config", "autoconf", "m4", "libssl-dev", "libyaml-dev", "zlib1g-dev", "libffi-dev", "libreadline-dev", "libncurses-dev", "libgmp-dev")
	}
	switch n.DB {
	case "postgresql":
		if !s.look("psql") || !exists(s.path("/usr/lib/postgresql")) {
			pkgs = append(pkgs, "postgresql")
		}
	case "mariadb":
		if !s.look("mariadb") {
			pkgs = append(pkgs, "mariadb-server", "mariadb-client")
		}
	case "":
	default:
		return fmt.Errorf("database %q isn't installed natively (use Docker mode)", n.DB)
	}
	cacheUnit := ""
	switch n.Cache {
	case "valkey", "redis":
		switch {
		case s.look("valkey-server"):
			cacheUnit = "valkey-server"
		case s.look("redis-server"):
			cacheUnit = "redis-server"
		}
	case "":
	default:
		return fmt.Errorf("cache %q isn't installed natively", n.Cache)
	}
	needApt := len(pkgs) > 0 || (n.Cache != "" && cacheUnit == "") || (n.PHP != "" && !exists(s.path("/usr/sbin/php-fpm"+n.PHP)))
	if needApt {
		step(out, "Updating package lists")
		if err := s.apt(ctx, out, "update"); err != nil {
			return err
		}
	}
	if n.Cache != "" && cacheUnit == "" {
		// Valkey where the distribution has it (Debian 13, newer Ubuntu), Redis otherwise.
		if n.Cache == "valkey" && s.hasCandidate(ctx, "valkey-server") {
			pkgs, cacheUnit = append(pkgs, "valkey-server"), "valkey-server"
		} else {
			pkgs, cacheUnit = append(pkgs, "redis-server"), "redis-server"
			if n.Cache == "valkey" {
				fmt.Fprintln(out, "Valkey isn't packaged for this release; installing Redis (same protocol, same clients).")
			}
		}
	}
	if len(pkgs) > 0 {
		step(out, "Installing %s", strings.Join(pkgs, ", "))
		if err := s.apt(ctx, out, append([]string{"install", "-y", "--no-install-recommends"}, pkgs...)...); err != nil {
			return err
		}
	}
	if n.DB != "" {
		_ = s.sh(ctx, io.Discard, "systemctl", "enable", "--now", n.DB)
	}
	if cacheUnit != "" {
		_ = s.sh(ctx, io.Discard, "systemctl", "enable", "--now", cacheUnit)
	}
	if n.PHP != "" && !exists(s.path("/usr/sbin/php-fpm"+n.PHP)) {
		if err := s.installPHP(ctx, o, []string{n.PHP}, out); err != nil {
			return err
		}
	}
	if n.Composer && !exists(s.path("/usr/local/bin/composer")) {
		if err := s.installComposer(ctx, out); err != nil {
			return err
		}
	}
	if n.Caddy {
		if web := s.state().Web; web != "" && web != WebCaddy {
			return fmt.Errorf("this server's web stack uses %s; native PHP and static apps are served by Caddy (Node, Python, Go… apps work with any web server)", webName(web))
		}
		if s.hostCaddy(ctx) == nil {
			if err := s.canUseWeb(ctx, WebCaddy); err != nil {
				return err
			}
			if err := s.installCaddy(ctx, o, out); err != nil {
				return err
			}
			ss := s.state()
			ss.Web = WebCaddy
			_ = s.saveState(ss)
			if s.Caddy != nil {
				s.Caddy.Rescan(ctx)
			}
		}
	}
	return nil
}

// installComposer fetches the stable composer.phar and checks it against the published SHA-256.
func (s *Stack) installComposer(ctx context.Context, out io.Writer) error {
	step(out, "Installing Composer")
	script := `set -e
d=$(mktemp -d)
curl -fsSL -o "$d/composer.phar" https://getcomposer.org/download/latest-stable/composer.phar
want=$(curl -fsSL https://getcomposer.org/download/latest-stable/composer.phar.sha256 | cut -d' ' -f1)
got=$(sha256sum "$d/composer.phar" | cut -d' ' -f1)
[ -n "$want" ] && [ "$want" = "$got" ] || { echo "composer.phar checksum mismatch"; exit 1; }
install -m 0755 "$d/composer.phar" /usr/local/bin/composer
rm -rf "$d"`
	return s.run().Run(ctx, Cmd{Name: "sh", Args: []string{"-c", script}}, out)
}

// NativePool writes the app's PHP-FPM pool (socket /run/php/fleet-<user>.sock) and reloads FPM.
func (s *Stack) NativePool(ctx context.Context, user, version, root string, out io.Writer) (string, error) {
	if !userRe.MatchString(strings.ReplaceAll(user, "-", "")) || !versionRe.MatchString(version) {
		return "", errors.New("bad pool user or PHP version")
	}
	_, group := s.webUser()
	if group == "" {
		group = "www-data"
	}
	owner, _ := s.webUser()
	for _, d := range []string{"tmp", "logs"} {
		_ = os.MkdirAll(filepath.Join(root, d), 0o750)
		_ = s.sh(ctx, io.Discard, "chown", user+":"+user, filepath.Join(root, d))
	}
	p := s.poolPath(version, user)
	body := pool(user, root, owner, group)
	if old, err := os.ReadFile(p); err != nil || string(old) != body {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			return "", err
		}
		if err := s.reloadFPM(ctx, version, out); err != nil {
			return "", err
		}
	}
	return "/run/php/fleet-" + user + ".sock", nil
}

// ReloadPHP clears opcache after a release switch.
func (s *Stack) ReloadPHP(ctx context.Context, version string, out io.Writer) error {
	return s.reloadFPM(ctx, version, out)
}

// RemoveNativePool drops the pool and reloads.
func (s *Stack) RemoveNativePool(ctx context.Context, user, version string, out io.Writer) {
	if versionRe.MatchString(version) {
		if os.Remove(s.poolPath(version, user)) == nil {
			_ = s.reloadFPM(ctx, version, out)
		}
	}
}

// NativeWebUser is the account the front server reads files as.
func (s *Stack) NativeWebUser() string { u, _ := s.webUser(); return u }

// NativeDB creates (or updates the password of) the app's database and user.
func (s *Stack) NativeDB(ctx context.Context, engine, name, user, password string, out io.Writer) error {
	if !dbNameRe.MatchString(name) || !dbNameRe.MatchString(user) || !secretRe.MatchString(password) {
		return errors.New("database name, user or password has unexpected characters")
	}
	switch engine {
	case "mariadb":
		sql := fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%[1]s` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;\n"+
			"CREATE USER IF NOT EXISTS '%[2]s'@'localhost' IDENTIFIED BY '%[3]s';\nALTER USER '%[2]s'@'localhost' IDENTIFIED BY '%[3]s';\n"+
			"CREATE USER IF NOT EXISTS '%[2]s'@'127.0.0.1' IDENTIFIED BY '%[3]s';\nALTER USER '%[2]s'@'127.0.0.1' IDENTIFIED BY '%[3]s';\n"+
			"GRANT ALL PRIVILEGES ON `%[1]s`.* TO '%[2]s'@'localhost';\nGRANT ALL PRIVILEGES ON `%[1]s`.* TO '%[2]s'@'127.0.0.1';\nFLUSH PRIVILEGES;\n", name, user, password)
		return s.run().Run(ctx, Cmd{Name: "mariadb", Stdin: []byte(sql)}, out)
	case "postgresql":
		sql := fmt.Sprintf("DO $$BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '%[2]s') THEN CREATE ROLE %[2]s LOGIN; END IF; END$$;\n"+
			"ALTER ROLE %[2]s WITH LOGIN PASSWORD '%[3]s';\n"+
			"SELECT 'CREATE DATABASE %[1]s OWNER %[2]s' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '%[1]s')\\gexec\n", name, user, password)
		return s.run().Run(ctx, Cmd{Name: "runuser", Args: []string{"-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-q"}, Stdin: []byte(sql)}, out)
	}
	return fmt.Errorf("database %q isn't installed natively", engine)
}

// DropNativeDB removes the app's database and user.
func (s *Stack) DropNativeDB(ctx context.Context, engine, name, user string, out io.Writer) error {
	if !dbNameRe.MatchString(name) || !dbNameRe.MatchString(user) {
		return errors.New("bad database name")
	}
	return s.dropDB(ctx, &Site{DBEngine: engine, DBName: name, DBUser: user}, out)
}

// NativeCaddy writes a Caddy fragment for a native app and reloads.
func (s *Stack) NativeCaddy(ctx context.Context, name string, body []byte) error {
	if !nativeAppRe.MatchString(strings.TrimPrefix(name, "dev-")) {
		return errors.New("bad fragment name")
	}
	hc := s.hostCaddy(ctx)
	if hc == nil {
		return errors.New("Caddy isn't running on this server")
	}
	if msg, err := hc.PutFragment(ctx, name, body); err != nil {
		return fmt.Errorf("caddy: %v %s", err, msg)
	}
	go s.Caddy.Rescan(context.WithoutCancel(ctx))
	return nil
}

// RemoveNativeCaddy drops the fragment.
func (s *Stack) RemoveNativeCaddy(ctx context.Context, name string) {
	if hc := s.hostCaddy(ctx); hc != nil {
		_, _ = hc.RemoveFragment(ctx, name)
		go s.Caddy.Rescan(context.WithoutCancel(ctx))
	}
}
