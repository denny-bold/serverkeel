#!/usr/bin/env bash
# Restore a backup made by backup.sh into this stack.
#
#   ./restore.sh backups/20261126T030000Z
#   FLEET_RESTORE_YES=1 ./restore.sh ...    (no prompts, for automation)
#
# On a NEW box: copy the backup's `env` to .env first (same APP_KEY and install
# secret), then `docker compose up -d`, then run this.
set -euo pipefail
cd "$(dirname "$0")"
src="${1:?usage: ./restore.sh backups/<timestamp>}"
for f in fleet.dump storage.tar.gz caddy-data.tar.gz env; do [ -f "$src/$f" ] || { echo "missing $src/$f" >&2; exit 1; }; done
( cd "$src" && sha256sum -c --quiet SHA256SUMS ) || { echo "backup checksums do not match" >&2; exit 1; }

if ! cmp -s <(grep -E '^(APP_KEY|FLEET_INSTALL_SECRET)=' "$src/env") <(grep -E '^(APP_KEY|FLEET_INSTALL_SECRET)=' .env); then
  echo "!! APP_KEY / FLEET_INSTALL_SECRET in .env differ from the backup."
  echo "   Copy $src/env to .env (then docker compose up -d) or sessions and enrollment tokens won't work."
  [ "${FLEET_RESTORE_YES:-}" = "1" ] || { read -r -p "Continue anyway? [y/N] " a </dev/tty; [ "$a" = "y" ] || exit 1; }
fi

if [ "${FLEET_RESTORE_YES:-}" != "1" ]; then
  read -r -p "This REPLACES the current database and panel storage. Type 'restore' to continue: " a </dev/tty
  [ "$a" = "restore" ] || exit 1
fi

docker compose stop caddy gateway panel
docker compose up -d postgres
until docker compose exec -T postgres pg_isready -U fleet -d fleet >/dev/null 2>&1; do sleep 1; done
docker compose exec -T postgres pg_restore -U fleet -d fleet --clean --if-exists --no-owner < "$src/fleet.dump"
# Live state in the dump is from backup time; agents re-establish it on reconnect.
docker compose exec -T postgres psql -U fleet -d fleet -qc \
  "UPDATE servers SET status = 'offline', session_id = NULL; DELETE FROM agent_nonces;
   UPDATE agent_commands SET status = 'failed', error = 'restored_from_backup', finished_at = now()
   WHERE status IN ('sent', 'cancel_requested');"
docker compose run --rm --no-deps -T --entrypoint sh panel -c \
  'find /app/panel/storage/app -mindepth 1 -delete && tar -C /app/panel/storage/app -xzf -' < "$src/storage.tar.gz"
docker compose run --rm --no-deps -T --entrypoint sh caddy -c \
  'find /data -mindepth 1 -delete && tar -C /data -xzf -' < "$src/caddy-data.tar.gz"
docker compose up -d
echo "restored from $src — agents reconnect on their own within a minute"
