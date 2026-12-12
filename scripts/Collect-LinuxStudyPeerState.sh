#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $EUID -ne 0 || $# -ne 1 ]]; then
  echo 'Usage: sudo bash Collect-LinuxStudyPeerState.sh /tmp/wg-peer-state-ID.json' >&2
  exit 2
fi
out=$1
if [[ ! $out =~ ^/tmp/wg-peer-state-[A-Za-z0-9_-]+[.]json$ || -e $out ]]; then
  echo 'Output must be a new /tmp/wg-peer-state-ID.json file.' >&2
  exit 2
fi
if ! ip link show wg0 >/dev/null 2>&1; then
  echo 'Peer wg0 is not active.' >&2
  exit 2
fi
python3 - "$out" <<'PY'
import datetime, json, pathlib, subprocess, sys

def command(*args):
    return subprocess.check_output(args, text=True).strip()

record = {
    'time_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'role': 'wireguard_peer',
    'peer_public_key': command('wg', 'show', 'wg0', 'public-key'),
    'interfaces': command('wg', 'show', 'interfaces'),
    'endpoints': command('wg', 'show', 'wg0', 'endpoints'),
    'latest_handshakes': command('wg', 'show', 'wg0', 'latest-handshakes'),
    'transfer': command('wg', 'show', 'wg0', 'transfer'),
    'hostonly_interface': 'enp0s9',
    'hostonly_ip': '192.168.56.20',
    'tunnel_ip': '10.239.0.2',
}
pathlib.Path(sys.argv[1]).write_text(json.dumps(record, indent=2) + '\n')
PY
chmod 644 "$out"
echo "Peer state: $out"
