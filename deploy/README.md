# Deploy

`./setup.sh` writes `.env`, pulls the console images, starts the stack and creates the owner.
Leave the license key empty for the Free edition (1 server); paste a key later in Settings › License.

- Update: `docker compose pull && docker compose up -d`
- Back up: `./backup.sh` (database, files, certificates, settings)
- Restore: `./restore.sh backups/<timestamp>` (same box or a new one)

Full guide: https://serverkeel.com/docs/install/
