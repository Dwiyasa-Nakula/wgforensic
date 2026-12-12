#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $EUID -ne 0 || $# -ne 4 ]]; then
  echo 'Usage: sudo bash Prepare-WindowsWireGuardPilotPeer.sh UNDERLAY_IF UNDERLAY_IP CLIENT_PUBLIC OUTPUT_JSON' >&2
  exit 2
fi
underlay_if=$1
underlay_ip=$2
client_public=$3
output=$4
tunnel=wgwinpilot
config=/etc/wireguard/$tunnel.conf

if [[ ! $underlay_if =~ ^[A-Za-z0-9_.-]+$ || ! $underlay_ip =~ ^192[.]168[.]56[.][0-9]{1,3}$ ||
      ! $client_public =~ ^[A-Za-z0-9+/]{43}=$ ||
      ! $output =~ ^/tmp/wg-peer-windows-wireguard-pilot-[0-9]{2,}[.]json$ || -e $output ]]; then
  echo 'Unexpected lab network, client identity, or output path.' >&2
  exit 2
fi
if ! ip -o -4 addr show dev "$underlay_if" | awk '{print $4}' | grep -Fxq "$underlay_ip/24"; then
  echo 'The requested IPv4 address is absent from the peer lab interface.' >&2
  exit 2
fi
if [[ -e $config ]] || ip link show dev "$tunnel" >/dev/null 2>&1 ||
   [[ -n $(ss -H -lun 'sport = :51820') ]]; then
  echo 'The peer configuration, interface, or listen port is already in use.' >&2
  exit 2
fi

install -d -m 700 /etc/wireguard
private_key=$(wg genkey)
public_key=$(printf '%s\n' "$private_key" | wg pubkey)
printf '[Interface]\nAddress = 10.239.0.2/32\nListenPort = 51820\nPrivateKey = %s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.239.0.1/32\n' \
  "$private_key" "$client_public" > "$config"
unset private_key
wg-quick up "$config"

python3 - "$output" "$underlay_if" "$underlay_ip" "$public_key" "$client_public" <<'PY'
import json
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

output, interface, address, public_key, client_key = sys.argv[1:]
with open(output, "x", encoding="utf-8") as out:
    json.dump({
        "time_utc": datetime.now(timezone.utc).isoformat(),
        "hostname": platform.node(),
        "os_release": platform.freedesktop_os_release().get("PRETTY_NAME"),
        "kernel": platform.release(),
        "wireguard_tools": subprocess.check_output(["wg", "--version"], text=True).strip(),
        "interface": "wgwinpilot",
        "underlay_interface": interface,
        "underlay_address": address,
        "listen_port": 51820,
        "tunnel_address": "10.239.0.2",
        "peer_public_key": public_key,
        "client_public_key": client_key,
    }, out, indent=2)
    out.write("\n")
Path(output).chmod(0o644)
PY
