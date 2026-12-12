#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $EUID -ne 0 || $# -ne 1 ]]; then
  echo 'Usage: sudo bash Start-LinuxStudyClientS1.sh /tmp/wg-client-s1-ID.json' >&2
  exit 2
fi
out=$1
if [[ ! $out =~ ^/tmp/wg-client-s1-[A-Za-z0-9_-]+[.]json$ || -e $out ]]; then
  echo 'Output must be a new /tmp/wg-client-s1-ID.json file.' >&2
  exit 2
fi
if ip link show wg0 >/dev/null 2>&1; then
  echo 'Client wg0 is already up before S1 activation.' >&2
  exit 2
fi
wg-quick up wg0
handshake=0
for attempt in $(seq 1 60); do
  handshake=$(wg show wg0 latest-handshakes | awk 'NR==1 {print $2}')
  if [[ $handshake =~ ^[1-9][0-9]*$ ]]; then
    break
  fi
  sleep 1
done
if [[ ! $handshake =~ ^[1-9][0-9]*$ ]]; then
  echo 'No client handshake observed within 60 seconds.' >&2
  exit 1
fi
python3 - "$out" <<'PY'
import datetime, json, pathlib, subprocess, sys

def command(*args):
    return subprocess.check_output(args, text=True).strip()

record = {
    'time_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'scenario_stage': 'S1_handshake',
    'client_public_key': command('wg', 'show', 'wg0', 'public-key'),
    'interfaces': command('wg', 'show', 'interfaces'),
    'endpoints': command('wg', 'show', 'wg0', 'endpoints'),
    'latest_handshakes': command('wg', 'show', 'wg0', 'latest-handshakes'),
    'transfer': command('wg', 'show', 'wg0', 'transfer'),
    'hostonly_ip': '192.168.56.10',
    'tunnel_ip': '10.239.0.1',
    'application_workload_started': False,
}
pathlib.Path(sys.argv[1]).write_text(json.dumps(record, indent=2) + '\n')
PY
chmod 644 "$out"
echo "S1 client handshake: $out"
