#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $EUID -ne 0 || $# -ne 2 ]]; then
  echo 'Usage: sudo bash Activate-LinuxStudyPeer.sh CLIENT_PUBLIC /tmp/wg-peer-active-ID.json' >&2
  exit 2
fi
client_public=$1
out=$2
if [[ ! $client_public =~ ^[A-Za-z0-9+/]{43}=$ ]]; then
  echo 'Invalid client public key.' >&2
  exit 2
fi
if [[ ! $out =~ ^/tmp/wg-peer-active-[A-Za-z0-9_-]+[.]json$ || -e $out ]]; then
  echo 'Output must be a new /tmp/wg-peer-active-ID.json file.' >&2
  exit 2
fi
if ! ip -o -4 address show dev enp0s9 | grep -q '192[.]168[.]56[.]20/24'; then
  echo 'Peer host-only interface is not 192.168.56.20/24.' >&2
  exit 2
fi
if [[ ! -r /etc/wireguard/peer.key || ! -r /etc/wireguard/peer.pub ]]; then
  echo 'Prepared peer key pair is missing.' >&2
  exit 2
fi
if ip link show wg0 >/dev/null 2>&1; then
  wg-quick down wg0
fi
private_value=$(cat /etc/wireguard/peer.key)
printf '[Interface]\nAddress = 10.239.0.2/32\nListenPort = 51820\nPrivateKey = %s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.239.0.1/32\n' \
  "$private_value" "$client_public" > /etc/wireguard/wg0.conf
unset private_value
chmod 600 /etc/wireguard/wg0.conf
wg-quick up wg0
python3 - "$out" "$client_public" <<'PY'
import datetime, json, pathlib, subprocess, sys

def command(*args):
    return subprocess.check_output(args, text=True).strip()

public = pathlib.Path('/etc/wireguard/peer.pub').read_text().strip()
record = {
    'time_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'role': 'wireguard_peer',
    'peer_public_key': public,
    'client_public_key': sys.argv[2],
    'hostonly_ip': '192.168.56.20',
    'tunnel_ip': '10.239.0.2',
    'wg_interfaces': command('wg', 'show', 'interfaces'),
    'wg_endpoints': command('wg', 'show', 'wg0', 'endpoints'),
    'wg_latest_handshakes': command('wg', 'show', 'wg0', 'latest-handshakes'),
    'wg_transfer': command('wg', 'show', 'wg0', 'transfer'),
    'note': 'Public peer-side setup witness; private key remains on peer.',
}
pathlib.Path(sys.argv[1]).write_text(json.dumps(record, indent=2) + '\n')
PY
chmod 644 "$out"
echo "Peer wg0 active: $out"
