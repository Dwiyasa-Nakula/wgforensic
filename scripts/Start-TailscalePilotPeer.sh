#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo 'Usage: Start-TailscalePilotPeer.sh PEER_TAILNET_IPV4 WINDOWS_TAILNET_IPV4 [DAEMON_UNIT]' >&2
  exit 2
fi
peer=$1
windows=$2
unit=${3:-tailscale-forensics-pilot-01.service}
case $unit in
  tailscaled.service|tailscale-forensics-pilot-01.service) ;;
  *) echo 'Unexpected daemon unit' >&2; exit 2 ;;
esac
python3 - "$peer" "$windows" <<'PY'
import ipaddress
import sys

network = ipaddress.ip_network("100.64.0.0/10")
addresses = [ipaddress.IPv4Address(ip) for ip in sys.argv[1:]]
if len(set(addresses)) != 2 or any(ip not in network for ip in addresses):
    raise SystemExit("Expected two distinct tailnet IPv4 addresses")
PY
ip -o -4 addr show dev tailscale0 | awk '{print $4}' | grep -Fx "$peer/32" >/dev/null

base=/tmp/tailscale-evidence-windows-pilot-01
witness=/tmp/tailscale-peer-windows-pilot-01
test ! -e "$witness"
mkdir -m 700 "$base"
pid=$(systemctl show -p MainPID --value "$unit")
[[ $pid =~ ^[1-9][0-9]*$ ]]
date -u +%FT%T.%NZ > "$base/capture-start-utc.txt"
sudo -n ss -Htnp state established '( dport = :443 )' | awk -v pid="pid=$pid," 'index($0,pid)' > "$base/daemon-https-sockets.txt"

# The daemon's established HTTPS sockets can contain coordination or relay traffic.
relay_hosts=$(python3 - "$base/daemon-https-sockets.txt" <<'PY'
import ipaddress
import sys
from pathlib import Path

addresses = set()
for line in Path(sys.argv[1]).read_text().splitlines():
    fields = line.split()
    endpoint = fields[3].rsplit(":", 1)[0].strip("[]")
    try:
        address = ipaddress.ip_address(endpoint)
    except ValueError:
        continue
    addresses.add(f"host {address.ipv4_mapped or address}" if address.version == 6 else f"host {address}")
print(" or ".join(sorted(addresses)))
PY
)
outer_filter='udp port 41641'
if [[ -n $relay_hosts ]]; then
  outer_filter="$outer_filter or (tcp port 443 and ($relay_hosts))"
fi
printf '%s\n' "$outer_filter" > "$base/outer-filter.txt"
sudo -n systemd-run --unit=windows-tailscale-pilot-01-outer --property=KillSignal=SIGINT --property=RuntimeMaxSec=25min \
  /usr/bin/tcpdump -i any -nn -s0 -U -Z "$USER" -w "$base/outer.pcap" "$outer_filter"
sudo -n systemd-run --unit=windows-tailscale-pilot-01-inner --property=KillSignal=SIGINT --property=RuntimeMaxSec=25min \
  /usr/bin/tcpdump -i tailscale0 -nn -s0 -U -Z "$USER" -w "$base/inner.pcap" \
  "host $peer and host $windows and (tcp port 18080 or udp port 15353)"
sudo -n systemd-run --unit=windows-tailscale-pilot-01-witness --uid="$USER" --gid="$(id -gn)" --property=RuntimeMaxSec=25min \
  /usr/bin/python3 /tmp/peer_windows_tailscale_workload.py "$witness" --bind-ip "$peer" --expect-client "$windows"
for attempt in {1..40}; do
  if [[ -s $base/outer.pcap && -s $base/inner.pcap && -f $witness/ready.json ]]; then
    cat "$witness/ready.json"
    exit 0
  fi
  sleep 0.2
done
echo 'Peer did not bring up both captures and the workload listener.' >&2
exit 1
