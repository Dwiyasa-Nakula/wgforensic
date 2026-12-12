#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $EUID -eq 0 || $# -ne 1 ]]; then
  echo 'Usage: bash Run-LinuxStudyClientS2.sh /tmp/wg-client-s2-ID.json (as the client user)' >&2
  exit 2
fi
out=$1
if [[ ! $out =~ ^/tmp/wg-client-s2-[A-Za-z0-9_-]+[.]json$ || -e $out ]]; then
  echo 'Output must be a new /tmp/wg-client-s2-ID.json file.' >&2
  exit 2
fi
if ! ip link show wg0 >/dev/null 2>&1; then
  echo 'Client wg0 is not active.' >&2
  exit 2
fi
download="/tmp/wg-client-s2-download-$(basename "$out")"
start=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
curl --noproxy '*' --fail --show-error --silent --connect-timeout 5 --max-time 20 \
  --output "$download" http://10.239.0.2:18080/workload.bin
response=$(dig @10.239.0.2 -p 15353 pilot.test A +short +noedns +time=3 +tries=1)
end=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
if [[ $response != 10.239.0.2 ]]; then
  echo "Unexpected DNS answer: $response" >&2
  exit 1
fi
python3 - "$out" "$download" "$start" "$end" "$response" <<'PY'
import hashlib, json, pathlib, sys

download = pathlib.Path(sys.argv[2])
data = download.read_bytes()
record = {
    'started_utc': sys.argv[3],
    'ended_utc': sys.argv[4],
    'scenario_stage': 'S2_application_workload',
    'http_url': 'http://10.239.0.2:18080/workload.bin',
    'http_response_bytes': len(data),
    'http_payload_sha256': hashlib.sha256(data).hexdigest(),
    'dns_query': 'pilot.test',
    'dns_answer': sys.argv[5],
    'note': 'Client-side observation; compare with independent peer ground truth.',
}
pathlib.Path(sys.argv[1]).write_text(json.dumps(record, indent=2) + '\n')
PY
echo "S2 client workload complete: $out"
