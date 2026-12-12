#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo 'Usage: sudo bash Collect-LinuxLive.sh OUTPUT_DIR [AVML_BINARY]' >&2
  exit 2
fi
if [[ $EUID -ne 0 ]]; then
  echo 'Run as root to collect live state and optional physical memory.' >&2
  exit 2
fi

out=$1
avml=${2:-}
if [[ -e $out ]]; then
  echo "Output already exists: $out" >&2
  exit 2
fi
if [[ -n $avml && ! -x $avml ]]; then
  echo "AVML binary is not executable: $avml" >&2
  exit 2
fi
if [[ -n $avml ]]; then
  ram_kib=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
  output_parent=$(dirname -- "$out")
  available_bytes=$(df -B1 --output=avail "$output_parent" | tail -n 1 | tr -d ' ')
  if (( available_bytes < ram_kib * 1024 + 1073741824 )); then
    echo 'Insufficient free space for RAM capture plus 1 GiB margin.' >&2
    exit 2
  fi
fi
mkdir -m 700 -p -- "$out"
out=$(realpath -- "$out")
printf '%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$out/acquisition-start-utc.txt"
uname -a > "$out/uname.txt"
date -u +%Y-%m-%dT%H:%M:%SZ > "$out/clock-utc.txt"
ip -details link show type wireguard > "$out/wireguard-links.txt" 2> "$out/ip-error.txt" || true
ip -j address show > "$out/interface-addresses.json" 2> "$out/ip-address-error.txt" || true
ip -j route show table all > "$out/routes.json" 2> "$out/ip-route-error.txt" || true
ss -uanp > "$out/udp-sockets.txt" 2> "$out/ss-error.txt" || true
wg show interfaces > "$out/wg-interfaces.txt" 2> "$out/wg-interfaces.error.txt" || true
for field in public-key latest-handshakes endpoints transfer; do
  wg show all "$field" > "$out/wg-$field.txt" 2> "$out/wg-$field.error.txt" || true
done
# The synthetic pilot keeps wg0 inside named network namespaces. Collect
# public runtime state there too, without requesting private keys or preshared keys.
ip netns list > "$out/network-namespaces.txt" 2> "$out/network-namespaces.error.txt" || true
while read -r namespace _; do
  [[ -n ${namespace:-} ]] || continue
  [[ $namespace =~ ^[A-Za-z0-9_.-]+$ ]] || continue
  interfaces=$(ip netns exec "$namespace" wg show interfaces 2>/dev/null) || continue
  [[ -n $interfaces ]] || continue
  ns_out="$out/netns-$namespace"
  mkdir -m 700 -- "$ns_out"
  printf '%s\n' "$interfaces" > "$ns_out/wg-interfaces.txt"
  ip netns exec "$namespace" ip -j address show > "$ns_out/interface-addresses.json" 2> "$ns_out/ip-address-error.txt" || true
  ip netns exec "$namespace" ip -j route show table all > "$ns_out/routes.json" 2> "$ns_out/ip-route-error.txt" || true
  ip netns exec "$namespace" ss -uanp > "$ns_out/udp-sockets.txt" 2> "$ns_out/ss-error.txt" || true
  for field in public-key latest-handshakes endpoints transfer; do
    ip netns exec "$namespace" wg show all "$field" > "$ns_out/wg-$field.txt" 2> "$ns_out/wg-$field.error.txt" || true
  done
done < "$out/network-namespaces.txt"
journalctl -b --no-pager -o short-iso-precise --grep='wireguard|wg-quick' > "$out/journal-wireguard.txt" 2> "$out/journal-error.txt" || true

memory_status=not_requested
if [[ -n $avml ]]; then
  memory_status=failed
  if "$avml" acquire --compress "$out/memory.lime.compressed" > "$out/avml.stdout.txt" 2> "$out/avml.stderr.txt"; then
    memory_status=complete
  fi
fi
printf '%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$out/acquisition-end-utc.txt"
python3 - "$out" "$memory_status" "${avml:-}" <<'PY'
import hashlib, json, pathlib, platform, sys
root = pathlib.Path(sys.argv[1])
records = []
for path in sorted(root.rglob('*')):
    if not path.is_file() or path.name == 'manifest.json':
        continue
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    records.append({'path': str(path.relative_to(root)), 'size': path.stat().st_size,
                    'sha256': digest.hexdigest()})
manifest = {'acquisition_type': 'linux_live', 'memory_status': sys.argv[2],
            'memory_tool': sys.argv[3] or None, 'kernel': platform.release(), 'files': records,
            'note': 'Live commands and RAM capture alter target state; memory may contain secrets.'}
(root / 'manifest.json').write_text(json.dumps(manifest, indent=2), encoding='utf-8')
PY
echo "Live evidence: $out (memory: $memory_status)"
[[ $memory_status != failed ]]
