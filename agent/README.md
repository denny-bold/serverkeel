# fleet-agent

Single static Go binary that runs on every monitored server and dials **out**
to the Fleet Console gateway over gRPC. No inbound ports, works behind NAT and
on cPanel/Plesk hosts.

## Layout

```
(protocol lives in ../protocol: proto, generated code, wire formats)
cmd/fleet-agent/             the agent CLI: enroll | run | status | sysinfo | version
cmd/devgateway/              in-memory gateway for local dev + tests
internal/agent/              enroll, connect loop, heartbeats, reconnect/backoff
internal/dispatch/           command registry: concurrency cap, timeouts, cancel
internal/devgateway/         AgentGateway server used by tests and cmd/devgateway
deploy/                      systemd unit + example config
```

## Protocol in one screen

1. **Enroll** (once). The panel mints a single-use token:
   `fe1.<b64url payload>.<b64url HMAC-SHA256(enrollSecret, "fleet-enroll-token|"+payload)>`
   where `enrollSecret = HKDF(installSecret, licenseSignature, "fleet-agent-enroll")`.
   The agent sends the token + a fresh ed25519 public key; the gateway returns
   an `agent_id` and its license key. The agent verifies that license against
   the vendor public key compiled into the binary and refuses to enroll if it
   doesn't verify.
2. **Connect** (always). One bidirectional stream. Auth is gRPC metadata signed
   with the agent's key (`x-fleet-agent-id/ts/nonce/sig`), ±5 min skew, nonces
   single-use. Gateway sends `Welcome`, then `Command`/`Cancel`; agent sends
   `Heartbeat`, `CommandOutput`, `CommandResult`.
3. **Reconnect** with exponential backoff 1s→60s ±20% jitter. `PermissionDenied`
   (server removed in the panel) stops the agent instead of retrying forever.

License effects: a removed/forged panel license changes `enrollSecret`, so no
token validates. An **expired** license blocks only *new* enrollments (after
14-day grace); connected agents keep running. Max-servers is enforced at enroll.

## Telemetry

- **Metrics** — one point per minute (gateway can change the interval):
  CPU + iowait, load, memory, swap, network in/out, disk read/write, process
  count, uptime, and usage per real filesystem. Virtual/overlay interfaces,
  bond slaves, partitions, loop and device-mapper disks are skipped so nothing
  is double counted. Points queue for up to 3 hours while the gateway is
  unreachable and are sent on reconnect.
- **Events** (timeline) — checked every 30s: reboots (boot id), SSH logins
  (`wtmp`; remote root logins are warnings), failed-login bursts (`btmp`,
  batched into one summary per 15 min), systemd units failing/recovering,
  package changes (`dpkg.log`, `dnf.rpm.log`, `yum.log`; one event per apt/dnf
  run), disks crossing 90% / 95% (back under 85% clears). Log progress and
  undelivered events live in `state_dir/watch.json`: restarts neither replay
  history nor lose events, and logs that rotate (even with inode reuse) or
  appear later are handled.
- **Logs** — sent only when the gateway has log storage (VictoriaLogs). The
  agent follows the systemd journal (`journalctl -f -o json`), log files
  (`/var/log/nginx`, `/var/log/apache2`, `/usr/local/lsws/logs`,
  `/var/www/*/logs`, PHP-FPM, MySQL, Caddy, plus `log_files:` globs) and Docker
  `json-file` container logs (name, image and Compose project read from
  `config.v2.json`; 16 KiB parts joined). Levels come from the journal's
  priority, from the line (`[error]`, `WARNING:`, `level=warn`,
  `"level":"error"`) or, in access logs, from the status code (5xx error,
  4xx warning). Files are polled every second and followed through rotation
  (rename or copytruncate); a file found on first start is read from its end,
  one that appears later from its start. Positions (`state_dir/logship.json`)
  move on only once a batch is handed to the gateway, so a reconnect carries on
  where it stopped. After a long disconnect it skips ahead instead of
  replaying: journal gaps over 6 h and files more than 64 MiB behind are left
  out with a line from source `agent` saying so. `log_rate` (2000 lines/s)
  slows reading down rather than dropping lines; lines over 16 KiB are cut.
  `logs: false` turns it off, `log_docker: false` skips containers.

## Addresses

Every heartbeat carries the host's IP addresses (IPv4 and IPv6, public and
private, Tailscale included; no loopback, link-local or container bridges).
The panel matches DNS records against them, together with the address the
gateway sees the agent connect from.

## Sites (Caddy and FrankenPHP)

The agent finds every running Caddy or FrankenPHP:

- **on the host**: any `caddy run` / `frankenphp run` process (systemd or not).
  Commands use that process's own binary, working directory and environment,
  so `{$ENV}` placeholders and relative `import`s resolve as they do live.
- **in Docker**: running containers whose image or command is caddy/frankenphp,
  through `docker exec`. The config is edited through its bind mount on the
  host; a config baked into the image or mounted `:ro` is listed read-only.

Every `sites_scan_s` (300) it runs `caddy adapt` and reports each site: host,
port, TLS mode (auto, internal, custom, off), upstreams, handlers, root,
redirect. Every `site_check_s` (60; 0 = off) it checks each concrete host
against the local server itself (SNI + Host header, no proxy, no DNS): status
of `GET /`, response time, and the certificate's expiry, issuer and whether
it is publicly trusted.

Panel commands: `caddy.read`, `caddy.validate` (the candidate is written next
to the real file, validated with the server's own binary, then removed) and
`caddy.apply`, which refuses if the file changed since it was read, validates
again, keeps a backup (`<file>.fleet-<time>.bak`, newest 10), writes the file in
place (the inode stays, so single-file Docker mounts see it) and reloads. If
the reload fails, the previous file is written back and reloaded. The agent
only ever writes the config file it discovered; paths never come from the
panel. `caddy_edit: false` in agent.yaml makes every config read-only.

## Logins in config files

`vault.scan` walks /var/www, /srv, /opt and /home (5 levels; skips vendor,
node_modules, .git, storage, cache) plus the project folder of every running
Compose stack, and reads `.env` (not `.env.example`), `wp-config.php` and
`docker-compose.yml`/`compose.yaml`. It reports database, mail, Redis, AWS and
other `*_PASSWORD`/`*_SECRET`/`*_TOKEN`/`*_API_KEY` entries with the file,
key, user, host and database, but no values; framework and signing keys
(`APP_KEY`, `JWT_SECRET`, …), empty values, placeholders and `${VAR}`
references are skipped. `vault.fetch {path, key}` returns one value, only from
a file the scan itself would read, under the same roots, with symlinks
resolved. `vault_scan: false` in agent.yaml turns both off; `vault_paths`
replaces the default roots.

## Plesk and cPanel

`hosting.scan` detects the panel (`/usr/local/cpanel` + `whmapi1`, or
`/usr/local/psa` + `plesk`) and lists accounts with plan, disk used and quota,
mailboxes, PHP version and status. cPanel: `whmapi1 listaccts`,
`php_get_vhost_versions`, `version`, mailboxes counted from `~/mail/<domain>/`.
Plesk: `plesk version` and one read-only query on the psa database (with a
simpler fallback query if the schema differs). No panel = an empty report.
`hosting.login {user}` returns a one-time sign-in link for that account's
owner (`whmapi1 create_user_session` / `plesk login`), or for the
administrator when no user is given; `app: files|backups` opens cPanel's File
Manager or Backup directly. The scan also reports whether a newer panel
version is available (cPanel tier from `/etc/cpupdate.conf` vs
`get_available_tiers`, Plesk `plesk listupgrade`). User names are checked against a strict
pattern and the account must exist. `hosting_login: false` in agent.yaml
turns sign-in links off.

## Projects

`projects.scan` walks /var/www, /srv, /opt, /home and /root (or
`project_paths`), up to four levels deep plus every Compose working
directory, and reports project folders: git repositories, Compose stacks and
framework apps (Laravel, WordPress, PHP, Node, Go, Python, Ruby, Rust). It
does not descend into a project, skips vendor / node_modules, and stops at
500. For git folders it adds the branch, the remote (credentials removed),
the last commit and the uncommitted count. `projects.log {path, since, max}`
returns commits and up to 50 changed files, only for a git folder under the
scan roots (symlinks resolved). Git runs read-only with
`-c safe.directory=*`. `projects_scan: false` in agent.yaml turns both off.

## Topology and connections

`topology.scan` reports what the machine runs on: bare metal, a VM (kvm,
vmware, hyperv, xen) or a container (lxc, docker), the DMI system UUID
(blank in containers, where the host's shows through), listening TCP
ports, and on a Proxmox VE node the guests defined in /etc/pve (name, VMID,
type, SMBIOS UUID or hostname, cores, memory, template) with their status
from `pvesh get /cluster/resources` when available. Files only, plus that
one read-only `pvesh` call.

Every metrics sample also carries the established TCP connections
(`/proc/net/tcp` and `tcp6`): inbound ones grouped by remote address and
local listening port, outbound ones by remote address and port. The 32
busiest addresses per direction are listed; the rest are folded into `*`
per port. Loopback is left out. The panel's Map draws these.

## Apps (App Store)

`apps.*` run App Store recipes with Docker Compose. Each app lives in
`/opt/fleet-apps/<instance>/` (`apps_dir`): `compose.yml`, `.env` (0600,
generated values), `recipe.json` + `recipe.sig`, `state.json`, its data
folders. Before anything runs, the recipe's signature is checked against the
vendor key compiled into the agent (dev builds without a key accept any
recipe only with `dev_mode: true`). `apps.install` picks a free local port
(20000–29999), pulls the images (Docker Hub rate limits are waited out and
retried), runs the recipe's hooks, starts the containers, and with a domain
adds `fleet.d/app-<instance>.caddy` to the host Caddy (validated, reloaded,
rolled back on failure). If a container keeps restarting the install fails
with its last log lines and is cleaned up. A recipe with `elevated` access
runs only when the command carries the admin's consent (`elevated: true`).
Local services without a web page (databases) also get a 127.0.0.1 port. `apps.update` keeps every value in
`.env`; `apps.backup` / `apps.restore` use restic in a container
(`restic/restic`, repository `/opt/fleet-apps/.backups/restic`, the data is
moved to `.pre-restore/` first); `apps.uninstall` can keep the data in
`.removed/`. `apps: false` in agent.yaml turns them off.

## Web stack

`stack.install {web, php, node, db, sftp, email}` sets up the front web
server, PHP-FPM versions side by side (distro packages, plus Ondřej Surý's
repository when a version needs it), Node.js majors (the official build from
nodejs.org into `/opt/fleet-stack/node/<major>`, checked against
`SHASUMS256.txt`), MariaDB or PostgreSQL, restic and an SFTP chroot
(`/etc/ssh/sshd_config.d/fleet-sftp.conf`, checked with `sshd -t`). Every
step can be repeated; the server choice is kept in
`/etc/fleet-stack/stack.json` and cannot change while sites, vhosts or Caddy
app fragments exist, and a program the stack does not manage holding port 80
or 443 stops the install.

| web | config | test / reload | TLS |
|---|---|---|---|
| `caddy` | `fleet.d/<vhost>.caddy` | `caddy validate`, reload as Caddy's user | Caddy's own |
| `nginx` | `sites-available/fleet-<vhost>.conf` (+ a default server that drops unknown hosts) | `nginx -t`, reload | certbot |
| `apache` | `sites-available/fleet-<vhost>.conf`, event MPM + `proxy_fcgi`, `AllowOverride All` | `apache2ctl configtest`, reload | certbot |
| `openlitespeed` | `conf/vhosts/fleet-<vhost>/vhconf.conf` + a managed block (listeners on 80/443, vhosts) in `httpd_config.conf`; PHP through the same PHP-FPM pools (`fcgi` over the pool socket); WebAdmin moved to 127.0.0.1:7080 | output of `openlitespeed -t`, `lswsctrl restart` until it runs again | certbot |

A rejected config puts the previous files back. With certbot the vhost is
written for HTTP first (challenges from `/var/lib/fleet-stack/acme`, also
through basic auth), then `certbot certonly --webroot --cert-name <vhost>
--deploy-hook <reload>`; with a certificate it is rewritten for HTTPS
(HTTP/2, a redirect, HSTS). Without one the vhost keeps serving HTTP, the
reason is recorded, `vhost.cert {name}` retries, and the agent retries every
6 hours. On Nginx and Apache a challenge token certbot did not write is
passed to a proxied backend, so a backend with its own ACME client (Mailcow)
still gets its certificate. `acme_server` / `acme_ca` in agent.yaml point
certbot at another ACME server (tests use Pebble). Vhost records live in
`/etc/fleet-stack/vhosts/`.

`site.create` makes a Linux user and `/var/www/<user>` (root-owned chroot
with `public/`, `logs/`, `tmp/`), the database and its user, the SFTP
password and the vhost; anything that fails is undone. A PHP site gets a
PHP-FPM pool running as that user with `open_basedir`. A Node.js site
(`kind: node`) clones its repository into `app/` as the site user (a token
rides in a one-off `http.extraHeader`, never in `.git/config`) or creates a
Payload / Strapi project with its own generator, installs dependencies from
the lockfile (npm, pnpm or yarn through corepack), builds, and runs
`fleet-node-<user>.service` (site user, `ProtectSystem=strict`, environment
in `.fleet/node.env`, `PORT`/`HOST` on a 127.0.0.1 port in 30000–30999,
output in `logs/node.log`); the vhost proxies to it. `site.deploy` fetches
the branch, rebuilds and restarts (a failed build goes back to the previous
commit and leaves the app running), `site.env` / `site.env_read`,
`site.service`, `site.logs`. `site.php` moves a PHP site to another version,
`site.backup` / `site.restore` snapshot the folder and a database dump with
restic (`/var/backups/fleet-sites`; `node_modules` is left out and rebuilt
on restore), `site.delete` can keep the files and the database. App Store
apps with a domain use the same vhosts when the server is not Caddy. Debian
12/13 and Ubuntu 22.04/24.04. `stack: false` turns it off.

Caddy is found as a running process, including the packaged service whose
unit gives it its own mount namespace; `caddy validate` and `caddy reload`
run as Caddy's own user, so its local CA and certificates stay readable.

## Platforms

`platform.list`, `platform.check {id, domain}`, `platform.install {id,
domain, email, password, timezone, skip_clamav}`, `platform.action`,
`platform.status`, `platform.remove` (`internal/platform`, folders in
`/opt/fleet-platforms`). Versions are pinned in code. The check looks at
cores, memory, free disk, Docker, the web stack, ports and the OS.

- **Mailcow** (`2026-11b`): `mailcow-dockerized` cloned at the release on
  its `master` branch (so `update.sh` keeps working), `generate_config.sh`
  run with the hostname and timezone, HTTP/HTTPS bound to 127.0.0.1 ports
  behind the web stack, the admin password written to the database
  (`{SSHA256}`) once it is up.
- **Supabase** (`self-hosted/v0.8.5`): the `docker/` folder from a sparse
  clone, URLs set in `.env`, secrets and keys from Supabase's own
  `utils/generate-keys.sh` and `add-new-auth-keys.sh`, a
  `docker-compose.override.yml` that publishes only the gateway (127.0.0.1)
  and keeps the pooler on 127.0.0.1.
- **Appwrite** (`2.7.4`): its installer image (`--interactive=N
  --no-start`, ports on 127.0.0.1), then `_APP_CONSOLE_WHITELIST_EMAILS` set
  to the admin email before the first start.
- **BigBlueButton** (`noble-410`): `bbb-install.sh` downloaded at a pinned
  commit and run only if its SHA-256 matches, with Greenlight; the Greenlight
  admin is created afterwards. Ubuntu 24.04, 4 cores, IPv6, nothing else on
  80/443, no web stack.

A failed install removes what it set up. `platforms: false` turns them off.

## Moving sites from cPanel and Plesk

`internal/migrate`. On the old server `hosting.export_key {id}` makes an
ed25519 key for the job; on the new one `import.prepare {id, public_key}`
creates the `fleetxfer` system user (password field `*`), puts the key in
`/var/lib/fleet-import/.ssh/authorized_keys` (root-owned) as
`restrict,command="fleet-agent rsync-guard /var/lib/fleet-import/<id>/in"`,
and answers its SSH port and host key. `fleet-agent rsync-guard` accepts
only an rsync receiver writing inside that folder and forces
`--safe-links`. `hosting.export {id, user | domain, host, port, host_key,
...}` packs the account (cPanel: `scripts/pkgacct --skipbwdata --skiplogs`;
Plesk: `manifest.json` from the psa database, database dumps with
`mysqldump` as admin or `plesk db dump`, mail passwords from
`mail_auth_view` hashed to `{SSHA256}` at once) into
`/var/lib/fleet-export/<id>` and pushes it with rsync over SSH, checking the
host key it was given. `import.run {id, file?, files, databases, mail}`
reads the cpmove archive (or a cPanel backup file at `file`), or the Plesk
manifest, and:

- creates a web stack site per domain (main, addon domains, subdomains;
  parked domains and aliases kept; users named from the domain), copies the
  document root (other sites' nested document roots left out), keeps the
  PHP version when installed or takes the next newer one;
- creates each MySQL database in MariaDB, loads the dump (MySQL 8 collations
  mapped, `DEFINER` clauses dropped), re-creates its users with the same
  `mysql_native_password` hash (a new password otherwise, reported), and
  attaches it to the site whose config file names it; the site record keeps
  extra databases and users, backs them up, restores and drops them;
- with Mailcow on the server (the agent gives it an API key limited to the
  host), adds mail domains, mailboxes (cPanel `$6$` hashes as
  `{SHA512-CRYPT}`, Plesk as `{SSHA256}`; others get a new password),
  forwarders, copies the Maildirs into the mail volume and resyncs Dovecot;
- installs cron jobs on the main site's user, paths rewritten and commented
  out for review;
- lists files that still mention the old home folder.

A failure before the mail step removes the sites and databases it made.
`hosting.export_clean` and `import.clean` remove the key and files.
`migrate: false` turns all of it off.

## Commands

| kind | state |
|---|---|
| `ping`, `sysinfo` | working |
| `sites.scan`, `caddy.read`, `caddy.validate`, `caddy.apply` | implemented (see Sites) |
| `vault.scan`, `vault.fetch` | implemented (see Logins in config files) |
| `hosting.scan`, `hosting.login` | implemented (see Plesk and cPanel) |
| `projects.scan`, `projects.log` | implemented (see Projects) |
| `topology.scan` | implemented (see Topology and connections) |
| `apps.install`, `apps.update`, `apps.status`, `apps.control`, `apps.logs`, `apps.backup`, `apps.snapshots`, `apps.restore`, `apps.uninstall` | implemented (see Apps) |
| `stack.status`, `stack.install`, `site.create`, `site.php`, `site.delete`, `site.backup`, `site.snapshots`, `site.restore`, `site.deploy`, `site.env`, `site.env_read`, `site.service`, `site.logs`, `vhost.cert` | implemented (see Web stack) |
| `platform.list`, `platform.check`, `platform.install`, `platform.action`, `platform.status`, `platform.remove` | implemented (see Platforms) |
| `hosting.export_key`, `hosting.export`, `hosting.export_clean`, `import.prepare`, `import.run`, `import.clean` | implemented (see Moving sites) |
| `exec`, `metrics.snapshot`, `logs.tail`, `discovery.scan` | wired, return `not_implemented` |

`exec` stays off for now; roles and the audit log it needs are in place.

## Browser terminal

The panel's Terminal tab opens a login shell as the agent's user (root) on a
PTY, relayed through the gateway (`TerminalOpen/Input/Resize/Close` →
`TerminalOutput/Closed` in `agent.proto`). Settings in `agent.yaml`:

| key | default | |
|---|---|---|
| `allow_terminal` | `true` | `false` refuses every shell on this server |
| `services` | `true` | `false` refuses listing, starting and stopping systemd services from the panel |
| `files` | `true` | `false` turns off the panel's file manager for this server |
| `databases` | `true` | `false` turns off database management (MySQL/MariaDB and PostgreSQL on the host and in containers) |
| `system` | `true` | `false` turns off OS management: updates and reboots, cron, firewall, fail2ban, Linux users and SSH keys, and the Cloudflare tunnel connector (`tunnel.*`) |
| `proxmox` | `true` | `false` turns off Proxmox guest management (power, snapshots, backups) on a Proxmox VE host |
| `allow_scripts` | same as `allow_terminal` | `false` refuses fleet-wide scripts (`script.run`) on this server |
| `self_upgrade` | `true` | `false` refuses upgrades sent from the console (`agent.upgrade`); re-run the installer instead |
| `docker` | `true` | `false` turns off the Docker manager (`docker.*`: containers, compose projects, images, volumes, networks) |
| `deploy` | `true` | `false` refuses apps deployed from Git and the Stack Builder (`deploy.*`, Docker and native); releases already running keep running |
| `max_terminals` | `4` | concurrent shells |
| `terminal_idle_minutes` | `30` | close a shell with no input or output; `0` = never |

Shells end when the browser tab closes, when the stream to the gateway drops,
or on idle timeout. Closing hangs up every process in the shell's session, not
just its process group, so foreground and background jobs (`top`, an editor,
`sleep 600 &`) go too; whatever ignores SIGHUP is killed after 3 s.

## Try it locally

```bash
make test
make build devgateway

# a license from license/php/demo.php (or keygen + sign):
./bin/devgateway -license "$LICENSE" -pubkey "$PUBKEY" -install-hex "$INSTALL_HEX"
# copy the printed token, then in another shell:
FLEET_ENROLL_TOKEN=fe1... ./bin/fleet-agent enroll --dev --insecure \
  --gateway 127.0.0.1:7443 --config ./agent.yaml --state-dir ./state
./bin/fleet-agent run --config ./agent.yaml
```

## Install on a server

Panel → Servers → **Add server** gives a one-liner:

```bash
curl -fsSL https://<panel>/agent/install.sh -o /tmp/fleet-install.sh && \
echo '<sha256> */tmp/fleet-install.sh' | sha256sum -c --quiet && \
FLEET_ENROLL_TOKEN='fe1…' bash /tmp/fleet-install.sh
```

Trust chain: the command (copied from the authenticated panel) pins
`install.sh`; `install.sh` pins each binary's sha256; those hashes come from a
manifest the panel verified against the vendor key on import. Only `sha256sum`
is needed on the target. The same command without the token **upgrades** an
enrolled server in place; `--uninstall [--purge]` removes it. Options:
`--gateway`, `--ca-file` (private gateway CA), `--force-enroll`, `--no-start`.
Linux amd64 / arm64 / armv7, systemd; bash 4.2+ (CentOS 7 cPanel boxes OK).

## Upgrading from the console

From 1.6.1 the agent can upgrade itself (`agent.upgrade`). The console sends
the served release's `manifest.json` and `manifest.sig`; the agent checks the
signature against the vendor key built into it, so neither the console nor
the network can make it install something the vendor didn't sign. Then it:

1. downloads `fleet-agent-linux-<arch>` from `<console>/agent/download/<version>/`
   and checks size and sha256 against the manifest;
2. runs `<new> version` to make sure the binary starts on this machine;
3. keeps the current binary as `fleet-agent.prev`, writes
   `<state_dir>/upgrade.json`, swaps the new binary in and restarts (a clean
   exit; systemd's `Restart=always` starts the new one).

The new agent deletes `upgrade.json` as soon as it is connected. If it starts
3 times without connecting, or runs 5 minutes without connecting, it puts
`fleet-agent.prev` back, notes why in `<state_dir>/upgrade-rolled-back.txt`
and exits so systemd starts the old one. It refuses releases that aren't
newer, and agents not run by systemd. Agents before 1.6.1 need the install
command once.

## Releasing

```bash
make release sign bundle VERSION=1.2.3 LICENSE_PUBKEY=<b64url> SIGNING_KEY=../license/php/keys/license_secret.key
# -> dist/fleet-agent-1.2.3.tar.gz ; on the panel host:
php artisan fleet:agent-import fleet-agent-1.2.3.tar.gz     # or Agent releases -> Import
```

Or push a tag `agent-v1.2.3` and `.github/workflows/agent-release.yml` builds,
signs and attaches the bundle to a GitHub Release (needs repo secrets
`FLEET_LICENSE_PUBKEY` and `FLEET_SIGNING_KEY_B64`).

Manifest signature = ed25519 over `"fleet-release-v1\n" + manifest.json`,
same vendor key as licenses but domain-separated, so a manifest can never be
replayed as a license. The panel refuses releases dated after the license's
`updates_until`.

## Two console nodes

`gateways:` in agent.yaml lists more addresses of the same console (a second
node), tried in order when the first can't be reached or answers that it is
the standby; the agent moves on straight away and backs off only once every
address failed. `fleet-agent enroll --gateways a:443,b:443` writes it; the
install script passes the console's `FLEET_GATEWAY_ADDRESSES`. Agents behind a
Cloudflare load balancer need none of this: they follow its hostname.
