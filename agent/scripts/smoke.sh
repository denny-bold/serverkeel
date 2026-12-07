#!/usr/bin/env bash
# End-to-end smoke test across languages:
#   PHP signs a license AND mints the enrollment token (the panel's job),
#   the Go dev gateway validates it, a real fleet-agent binary (with the
#   license public key embedded, like a release build) enrolls and connects.
set -euo pipefail
cd "$(dirname "$0")/.."
WORK=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$WORK"' EXIT

read -r LICENSE PUBKEY INSTALL_HEX TOKEN < <(php -r '
  require "../license/php/License.php";
  use FleetConsole\License\License;
  $p  = sodium_crypto_sign_keypair();
  $sk = sodium_crypto_sign_secretkey($p);
  $pk = sodium_crypto_sign_publickey($p);
  $key = License::sign([
    "lid"=>"L-SMOKE","customer"=>"Smoke Test","tier"=>"pro","max_servers"=>5,
    "modules"=>["core"],"issued"=>"2026-11-26","expires"=>null,"updates_until"=>null,
  ], $sk);
  $install = random_bytes(32);
  $secret  = License::deriveSecret($install, License::verify($key, $pk)["signature"], "fleet-agent-enroll");
  // Panel-side token mint — same recipe as agent/internal/wire.MintToken.
  $payload = License::b64url(json_encode(["tid"=>bin2hex(random_bytes(8)),"exp"=>time()+600]));
  $mac     = License::b64url(hash_hmac("sha256", "fleet-enroll-token|".$payload, $secret, true));
  echo $key." ".License::b64url($pk)." ".bin2hex($install)." fe1.".$payload.".".$mac."\n";
')

make -s build devgateway LICENSE_PUBKEY="$PUBKEY" >/dev/null
./bin/devgateway -listen 127.0.0.1:17443 -heartbeat 1 \
  -license "$LICENSE" -pubkey "$PUBKEY" -install-hex "$INSTALL_HEX" >"$WORK/gw.log" 2>&1 &
sleep 1

FLEET_ENROLL_TOKEN="$TOKEN" ./bin/fleet-agent enroll --dev --insecure \
  --gateway 127.0.0.1:17443 --config "$WORK/agent.yaml" --state-dir "$WORK/state"
./bin/fleet-agent run --config "$WORK/agent.yaml" >"$WORK/agent.log" 2>&1 &
sleep 3

echo "--- gateway"; cat "$WORK/gw.log" | grep -v "enroll token\|FLEET_ENROLL\|fe1\." || true
echo "--- agent";   cat "$WORK/agent.log"
grep -q "agent connected" "$WORK/gw.log"
grep -q "connected to gateway" "$WORK/agent.log"
echo "SMOKE OK"
