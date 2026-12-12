#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $EUID -ne 0 || $# -ne 2 ]]; then
  echo 'Usage: sudo bash Setup-LinuxStudyClientS0.sh PEER_PUBLIC /tmp/wg-client-s0-ID.json' >&2
  exit 2
fi
peer_public=$1
out=$2
if [[ ! $peer_public =~ ^[A-Za-z0-9+/]{43}=$ ]]; then
  echo 'Peer public key must be a 32-byte base64 WireGuard key.' >&2
  exit 2
fi
if [[ ! $out =~ ^/tmp/wg-client-s0-[A-Za-z0-9_-]+[.]json$ || -e $out ]]; then
  echo 'Output must be a new /tmp/wg-client-s0-ID.json file.' >&2
  exit 2
fi
if command -v wg >/dev/null || [[ -e /etc/wireguard/wg0.conf ]] ||
   ip link show wg0 >/dev/null 2>&1; then
  echo 'Client does not match the pre-WireGuard baseline.' >&2
  exit 2
fi
# Use the v3 baseline's package indices. A live apt-get update made S0-02
# depend on a temporarily inconsistent Ubuntu mirror. The exact package
# version remains pinned; fail if it is no longer available from the baseline
# indices or its archive no longer matches the signed index hash.
DEBIAN_FRONTEND=noninteractive apt-get install -y wireguard-tools=1.0.20210914-1ubuntu4
install -d -m 700 /etc/wireguard
key=/etc/wireguard/client.key
public=/etc/wireguard/client.pub
config=/etc/wireguard/wg0.conf
if [[ -e $key || -e $public || -e $config ]]; then
  echo 'Client key or configuration already exists; not overwriting.' >&2
  exit 2
fi
wg genkey > "$key"
wg pubkey < "$key" > "$public"
private_value=$(cat "$key")
printf '[Interface]\nAddress = 10.239.0.1/32\nPrivateKey = %s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.239.0.2/32\nEndpoint = 192.168.56.20:51820\nPersistentKeepalive = 25\n' \
  "$private_value" "$peer_public" > "$config"
unset private_value
chmod 600 "$key" "$public" "$config"
if ip link show wg0 >/dev/null 2>&1 || [[ -n $(wg show interfaces) ]]; then
  echo 'S0 must remain inactive, but a WireGuard interface exists.' >&2
  exit 2
fi
python3 - "$out" <<'PY'
import datetime, json, pathlib, subprocess, sys

def command(*args):
    return subprocess.check_output(args, text=True).strip()

config = pathlib.Path('/etc/wireguard/wg0.conf')
public = pathlib.Path('/etc/wireguard/client.pub').read_text().strip()
peer = next(
    line.split('=', 1)[1].strip()
    for line in config.read_text().splitlines()
    if line.startswith('PublicKey =')
)
record = {
    'created_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'scenario_id': 'S0',
    'client_public_key': public,
    'peer_public_key': peer,
    'wireguard_package': command('dpkg-query', '-W', '-f=${Version}', 'wireguard-tools'),
    'package_index_mode': 'frozen_v3_baseline_indices_no_update',
    'wireguard_version': command('wg', '--version'),
    'client_wg_interface_present': False,
    'config_path': str(config),
    'config_mode': oct(config.stat().st_mode & 0o777),
    'note': 'Client private key and configuration are not exported in this ground-truth record.',
}
pathlib.Path(sys.argv[1]).write_text(json.dumps(record, indent=2) + '\n')
PY
chmod 644 "$out"
echo "S0 client configuration created: $out"
