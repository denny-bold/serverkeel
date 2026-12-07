#!/usr/bin/env bash
# Back up the Fleet Console stack: Postgres (custom-format dump), panel storage
# (imported agent releases), Caddy data (TLS certs and, with CADDY_TLS=internal,
# the private CA every agent trusts — lose it and the whole fleet disconnects)
# and .env (APP_KEY + install secret — without them a restore can't decrypt
# sessions or validate enrollment tokens).
#
#   ./backup.sh                 -> backups/<UTC timestamp>/
#   KEEP_DAYS=30 ./backup.sh    retention (default 14)
# Copy backups/ off this box (rclone, restic, S3...) — a backup on the same disk isn't one.
set -euo pipefail
cd "$(dirname "$0")"
[ -f .env ] || { echo "no .env here — run from the stack directory" >&2; exit 1; }

ts="$(date -u +%Y%m%dT%H%M%SZ)"
dir="backups/$ts"
umask 077
mkdir -p "$dir"

docker compose exec -T postgres pg_dump -U fleet -d fleet -Fc > "$dir/fleet.dump"
docker compose exec -T panel tar -C /app/panel/storage/app -czf - . > "$dir/storage.tar.gz"
docker compose exec -T caddy tar -C /data -czf - . > "$dir/caddy-data.tar.gz"
cp .env "$dir/env"
( cd "$dir" && sha256sum fleet.dump storage.tar.gz caddy-data.tar.gz env > SHA256SUMS )

# sanity: the dump must be readable
docker compose exec -T postgres pg_restore --list < "$dir/fleet.dump" >/dev/null

find backups -mindepth 1 -maxdepth 1 -type d -mtime +"${KEEP_DAYS:-14}" -exec rm -rf {} +
echo "backup ok: $dir ($(du -sh "$dir" | cut -f1))"
