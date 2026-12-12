#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $EUID -ne 0 || $# -ne 1 ]]; then
  echo 'Usage: sudo bash Prepare-LinuxStudyPeer.sh /tmp/unique-peer-prep.json' >&2
  exit 2
fi
out=$1
if [[ ! $out =~ ^/tmp/wg-peer-prep-[A-Za-z0-9_-]+[.]json$ || -e $out ]]; then
  echo 'Output must be a new /tmp/wg-peer-prep-ID.json file.' >&2
  exit 2
fi
if [[ ! -d /sys/class/net/enp0s9 ]]; then
  echo 'Expected peer host-only interface enp0s9 is missing.' >&2
  exit 2
fi
if ! command -v nmcli >/dev/null; then
  echo 'NetworkManager nmcli is missing; configure the peer host-only address manually.' >&2
  exit 2
fi
if command -v wg >/dev/null && [[ -n $(wg show interfaces) ]]; then
  echo 'An existing WireGuard interface is active on the peer; inspect it before setup.' >&2
  exit 2
fi
if nmcli -t -f NAME connection show | grep -Fxq 'wg-lab-peer'; then
  configured=$(nmcli -g ipv4.addresses connection show wg-lab-peer)
  if [[ $configured != 192.168.56.20/24 ]]; then
    echo "Existing wg-lab-peer profile has unexpected address: $configured" >&2
    exit 2
  fi
else
  nmcli connection add type ethernet ifname enp0s9 con-name wg-lab-peer \
    ipv4.method manual ipv4.addresses 192.168.56.20/24 ipv6.method disabled
fi
nmcli connection up wg-lab-peer
ip -o -4 address show dev enp0s9 | grep -q '192[.]168[.]56[.]20/24'

if ! command -v wg >/dev/null || ! command -v wg-quick >/dev/null; then
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y wireguard-tools
fi
install -d -m 700 /etc/wireguard
key=/etc/wireguard/peer.key
public=/etc/wireguard/peer.pub
if [[ -e $key ]]; then
  expected=$(wg pubkey < "$key")
  if [[ -e $public ]]; then
    actual=$(cat "$public")
    [[ $actual == "$expected" ]] || { echo 'Peer key/public mismatch; not overwriting.' >&2; exit 2; }
  else
    printf '%s\n' "$expected" > "$public"
  fi
elif [[ -e $public ]]; then
  echo 'Peer public key exists without private key; not overwriting.' >&2
  exit 2
else
  wg genkey > "$key"
  wg pubkey < "$key" > "$public"
fi
chmod 600 "$key"
chmod 644 "$public"

python3 - "$out" <<'PY'
import datetime, hashlib, json, pathlib, platform, subprocess, sys

def command(*args):
    return subprocess.check_output(args, text=True).strip()

public = pathlib.Path('/etc/wireguard/peer.pub').read_text().strip()
record = {
    'created_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'role': 'wireguard_peer',
    'hostonly_interface': 'enp0s9',
    'hostonly_ip': '192.168.56.20/24',
    'peer_public_key': public,
    'peer_public_key_sha256': hashlib.sha256(public.encode()).hexdigest(),
    'wireguard_version': command('wg', '--version'),
    'kernel': platform.release(),
    'root_filesystem': command('findmnt', '-no', 'SOURCE,FSTYPE', '/'),
    'note': 'Private key remains root-owned at /etc/wireguard/peer.key and is not exported.',
}
pathlib.Path(sys.argv[1]).write_text(json.dumps(record, indent=2) + '\n')
PY
chmod 644 "$out"
echo "Peer prepared: $out"
