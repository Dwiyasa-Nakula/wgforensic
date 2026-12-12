#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $EUID -ne 0 || -z ${SUDO_USER:-} || $SUDO_USER == root ]]; then
  echo 'Run with sudo as the lab peer account.' >&2
  exit 2
fi

run_id=windows-openvpn-pilot-01
underlay_interface=enp0s8
underlay_ip=192.168.56.105
tunnel_interface=ovpnwinpilot
material=/var/lib/$run_id
server_config=/etc/openvpn/server/$run_id.conf
service=openvpn-server@$run_id.service
peer_home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
[[ -d $peer_home ]]
client_profile=$peer_home/$run_id.ovpn

if ! ip -o -4 addr show dev "$underlay_interface" | awk '{print $4}' | grep -Fx "$underlay_ip/24" >/dev/null; then
  echo 'The expected lab IP is absent from the host-only interface.' >&2
  exit 2
fi
if [[ -e $material || -e $server_config || -L $server_config || -e $client_profile || -L $client_profile ||
      -n $(ss -H -lun 'sport = :1194') ]] || ip link show dev "$tunnel_interface" >/dev/null 2>&1; then
  echo 'An existing pilot path, tunnel interface, or listener needs inspection.' >&2
  exit 2
fi
for program in openssl openvpn python3; do
  command -v "$program" >/dev/null
done

mkdir -m 700 "$material"
cd "$material"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -sha256 -days 14 \
  -subj "/CN=$run_id-ca" -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout ca.key -out ca.crt
for role in server client; do
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc -sha256 \
    -subj "/CN=$run_id-$role" -keyout "$role.key" -out "$role.csr"
  openssl x509 -req -in "$role.csr" -CA ca.crt -CAkey ca.key -CAcreateserial \
    -sha256 -days 14 -extfile <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%sAuth\n' "$role") \
    -out "$role.crt"
  openssl verify -purpose "ssl$role" -CAfile ca.crt "$role.crt"
done
openvpn --genkey tls-crypt tls-crypt.key

cat > "$server_config" <<EOF
local $underlay_ip
port 1194
proto udp4
dev $tunnel_interface
dev-type tun
topology subnet
server 10.240.0.0 255.255.255.0
ca $material/ca.crt
cert $material/server.crt
key $material/server.key
dh none
tls-crypt $material/tls-crypt.key
tls-version-min 1.2
remote-cert-tls client
data-ciphers AES-256-GCM
disable-dco
keepalive 10 60
verb 3
EOF

{
  cat <<EOF
client
dev tun
proto udp
remote $underlay_ip 1194
nobind
persist-key
persist-tun
remote-cert-tls server
verify-x509-name $run_id-server name
tls-version-min 1.2
cipher AES-256-GCM
verb 3
EOF
  for entry in 'ca ca.crt' 'cert client.crt' 'key client.key' 'tls-crypt tls-crypt.key'; do
    read -r tag file <<< "$entry"
    printf '<%s>\n' "$tag"
    cat "$file"
    printf '</%s>\n' "$tag"
  done
} > client.ovpn

systemctl daemon-reload
systemctl start "$service"
systemctl is-active --quiet "$service"
ss -H -lun 'sport = :1194' | grep -F "$underlay_ip:1194" >/dev/null
ip -o -4 addr show dev "$tunnel_interface" | awk '{print $4}' | grep -Fx '10.240.0.1/24' >/dev/null

# Create the profile under the SSH account for a direct transfer to the Windows lab VM.
sudo -u "$SUDO_USER" bash -c 'umask 077; set -o noclobber; cat > "$1"' bash "$client_profile" < client.ovpn
python3 - "$underlay_interface" "$underlay_ip" "$tunnel_interface" "$service" "$client_profile" <<'PY'
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import subprocess
import sys

interface, address, tunnel, service, profile = sys.argv[1:]
print(json.dumps({
    "verified_utc": datetime.now(timezone.utc).isoformat(),
    "server_package": subprocess.check_output(
        ["dpkg-query", "-W", "-f=${Version}", "openvpn"], text=True
    ).strip(),
    "underlay_interface": interface,
    "listen_address": address,
    "listen_port": 1194,
    "transport": "UDP",
    "tunnel_interface": tunnel,
    "tunnel_address": "10.240.0.1/24",
    "allowed_data_cipher": "AES-256-GCM",
    "control_channel_protection": "tls-crypt",
    "server_dco_enabled": False,
    "active_service": service,
    "client_profile_path_on_peer": profile,
    "client_profile_sha256": hashlib.sha256(Path(profile).read_bytes()).hexdigest(),
}, indent=2))
PY
