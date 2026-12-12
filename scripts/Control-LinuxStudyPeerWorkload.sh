#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo 'Usage: bash Control-LinuxStudyPeerWorkload.sh start|stop RUN_ID [SERVER_SCRIPT]' >&2
  exit 2
fi
action=$1
run_id=$2
if [[ ! $run_id =~ ^(rehearsal-S2|linux-(S2|S3|S4a|S4b|S5a|S5b)|windows-wireguard-pilot)-[0-9]{2,}$ ]]; then
  echo 'Invalid study run ID.' >&2
  exit 2
fi
root="/tmp/wg-peer-$run_id"
log="/tmp/wg-peer-$run_id.stdout.log"
if [[ $action == start ]]; then
  if [[ $# -ne 3 || ! $3 =~ ^/tmp/[A-Za-z0-9_.-]+[.]py$ || ! -f $3 ]]; then
    echo 'A copied /tmp Python server script is required for start.' >&2
    exit 2
  fi
  if [[ -e $root || -e $log ]]; then
    echo 'Peer workload output already exists; not overwriting.' >&2
    exit 2
  fi
  nohup python3 "$3" "$root" > "$log" 2>&1 < /dev/null &
  pid=$!
  for attempt in $(seq 1 100); do
    if [[ -f $root/ready.json ]]; then
      printf '%s\n' "$pid" > "$root/worker.pid"
      echo "Peer workload ready: $root"
      exit 0
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      echo 'Peer workload process exited before readiness:' >&2
      cat "$log" >&2
      exit 1
    fi
    sleep 0.1
  done
  echo 'Peer workload did not become ready within 10 seconds.' >&2
  cat "$log" >&2
  exit 1
elif [[ $action == stop ]]; then
  if [[ $# -ne 2 || ! -f $root/ready.json || -e $root/stop ]]; then
    echo 'Peer workload is not ready or is already stopping.' >&2
    exit 2
  fi
  touch "$root/stop"
  for attempt in $(seq 1 100); do
    if [[ -f $root/summary.json ]]; then
      cp "$log" "$root/stdout.log"
      (cd "$root" && sha256sum workload.bin ready.json events.jsonl summary.json stdout.log worker.pid stop > manifest.sha256)
      echo "Peer workload complete: $root"
      exit 0
    fi
    sleep 0.1
  done
  echo 'Peer workload did not close within 10 seconds; preserve its directory.' >&2
  exit 1
else
  echo 'Action must be start or stop.' >&2
  exit 2
fi
