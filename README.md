<div align="center">

# ServerKeel

**One self-hosted console to see, run and change your servers.**

Monitoring, a recorded browser terminal, services, files, databases, sites and certificates,
cron, firewall, users, an App Store and alerts, behind one sign-in, on your own box.

[Website](https://serverkeel.com) · [Docs](https://serverkeel.com/docs) · [Pricing](https://store.serverkeel.com/pricing)

<img src="docs/home.webp" alt="ServerKeel home: fleet status, live load and machines" width="900">

</div>

---

## Free edition

This repository installs the **ServerKeel Free edition**: free to use, no key, no card, no account.

| | Free | Paid plans (Solo and up) |
|---|---|---|
| Servers | **1** | 3 (Solo), 10, 50 or unlimited |
| Monitoring, metrics, timeline, uptime, checks, alerts | ✅ | ✅ |
| Terminal (recorded), services, files and editor, databases | ✅ | ✅ |
| Sites and certificates, cron, firewall, Linux users, updates | ✅ | ✅ |
| App Store, Docker, deploy from Git, logins vault | ✅ | ✅ |
| Automations, playbooks on many servers, drift, approvals | | ✅ |
| Create VMs and containers on Proxmox, VPSes on Virtualizor | | ✅ |
| Cloudflare Tunnels and Access, site failover | | ✅ |
| Claude Studio, more users, SSO, API and webhooks, audit export | | ✅ |
| Paid modules (billing, AI providers, hosting, MSP and more) | | ✅ |

**A server is any machine the console manages:** a VPS, a bare-metal box, a Proxmox VM or a container each count as one.

To upgrade, buy a plan in the [store](https://store.serverkeel.com/pricing) and paste the key in **Settings › License**.
Everything unlocks right away; nothing is reinstalled and nothing is lost.

## Install

You need a Linux box with Docker Engine and Compose v2, about 2 GB of RAM, and a DNS name pointing at it
(ports 80 and 443 open for Let's Encrypt). On a LAN, use the built-in private CA with a name, not a bare IP:
`10.0.0.5.sslip.io` resolves to `10.0.0.5` and works out of the box, and so does a Tailscale MagicDNS name.

```bash
git clone https://github.com/denny-bold/serverkeel.git
cd serverkeel/deploy
./setup.sh
```

`setup.sh` asks for the domain, the TLS mode and the owner account (leave the license key empty for the Free edition).
It writes the secrets to a private `.env`, pulls the images, starts the stack and creates the owner.

Then open the console, go to **Machines › Add server**, and run the one-line command it shows on the server you want to manage.
The agent connects *out* to the console over gRPC: no inbound SSH and no open ports on your server.

Day to day:

```bash
docker compose ps                  # health
docker compose pull && docker compose up -d   # update
./backup.sh                        # database, files, certificates, settings
./restore.sh backups/<timestamp>   # same box or a new one
```

## What's in this repository

| Path | What | License |
|---|---|---|
| `deploy/` | Docker Compose stack, setup, backup and restore scripts | MIT |
| `agent/` | The Go agent that runs on each managed server | MIT |
| `protocol/`, `license/go/` | The agent's wire protocol and license check | MIT |

The console itself (panel and gateway) ships as Docker images (`ghcr.io/denny-bold/fleet-panel`, `fleet-gateway`).
Its source is not public; using the images is covered by the [EULA](EULA.md).

The agent is open so you can read exactly what runs as root on your servers.
Build it yourself with `cd agent && make build` (Go 1.25).

## Help

- [Docs](https://serverkeel.com/docs)
- Bugs and ideas: [issues](https://github.com/denny-bold/serverkeel/issues)
- Security reports: see [SECURITY.md](SECURITY.md)
- Sales and licensing: licenses@serverkeel.com
