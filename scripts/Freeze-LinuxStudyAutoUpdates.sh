#!/usr/bin/env bash
# Run only inside the disposable WGCleanENV client after restoring v2.
set -euo pipefail
umask 077

if [[ $EUID -ne 0 || $# -ne 3 || ! $1 =~ ^(prepare|verify)$ ||
      ! $2 =~ ^/tmp/wg-study-v3-[A-Za-z0-9_-]+[.]json$ ||
      ! $3 =~ ^[A-Za-z0-9_-]+$ || -e $2 ]]; then
  echo 'Usage: sudo bash Freeze-LinuxStudyAutoUpdates.sh prepare|verify /tmp/wg-study-v3-ID.json ID' >&2
  exit 2
fi
phase=$1
out=$2
run_id=$3
if command -v wg >/dev/null || [[ -e /etc/wireguard ]] || ip link show wg0 >/dev/null 2>&1; then
  echo 'WireGuard is present; this is not the clean v2 client.' >&2
  exit 2
fi

freeze=/etc/apt/apt.conf.d/99-wg-study-freeze
if [[ $phase == prepare ]]; then
  if [[ -e $freeze ]]; then
    echo 'The study APT freeze already exists; restore v2 before retrying.' >&2
    exit 2
  fi
  # Ubuntu documents these periodic values as disabling background update
  # and unattended upgrade actions. Disable their timers as a second control.
  systemctl disable --now apt-daily.timer apt-daily-upgrade.timer
  printf 'APT::Periodic::Update-Package-Lists "0";\nAPT::Periodic::Unattended-Upgrade "0";\n' > "$freeze"
  chmod 644 "$freeze"
  # An APT service already launched before SSH became ready must finish. Do
  # not terminate dpkg or snapshot an in-flight package transaction.
  for attempt in $(seq 1 360); do
    daily=$(systemctl show --property=ActiveState --value apt-daily.service)
    upgrade=$(systemctl show --property=ActiveState --value apt-daily-upgrade.service)
    if [[ $daily == inactive && $upgrade == inactive ]]; then break; fi
    if (( attempt % 6 == 1 )); then
      echo "Waiting for APT services to finish: apt-daily=$daily apt-daily-upgrade=$upgrade"
    fi
    sleep 5
  done
fi

daily=$(systemctl show --property=ActiveState --value apt-daily.service)
upgrade=$(systemctl show --property=ActiveState --value apt-daily-upgrade.service)
if [[ $daily != inactive || $upgrade != inactive ]]; then
  echo "APT services are still active or failed: apt-daily=$daily apt-daily-upgrade=$upgrade" >&2
  exit 1
fi
for unit in apt-daily.timer apt-daily-upgrade.timer; do
  if [[ $(systemctl show --property=ActiveState --value "$unit") != inactive ]]; then
    echo "Timer is still active: $unit" >&2
    exit 1
  fi
  if [[ $(systemctl is-enabled "$unit" 2>/dev/null || true) == enabled ]]; then
    echo "Timer is still enabled: $unit" >&2
    exit 1
  fi
done
periodic=$(apt-config dump)
if [[ $periodic != *'APT::Periodic::Update-Package-Lists "0";'* ||
      $periodic != *'APT::Periodic::Unattended-Upgrade "0";'* ]]; then
  echo 'Effective APT periodic settings are not both zero.' >&2
  exit 1
fi
audit=$(dpkg --audit)
if [[ -n $audit ]]; then
  echo "dpkg audit is not clean: $audit" >&2
  exit 1
fi

python3 - "$phase" "$out" "$run_id" "$freeze" <<'PY'
import datetime
import hashlib
import json
import pathlib
import subprocess
import sys

phase, path, run_id, freeze = sys.argv[1:]

def run(*args):
    proc = subprocess.run(args, capture_output=True, text=True, check=False)
    return {'exit_code': proc.returncode, 'stdout': proc.stdout.strip(), 'stderr': proc.stderr.strip()}

def digest(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()

apt_lines = [line for line in run('apt-config', 'dump')['stdout'].splitlines()
             if line.startswith('APT::Periodic::')]
journal_dir = pathlib.Path('/var/log/journal')
record = {
    'created_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'phase': phase,
    'run_id': run_id,
    'boot_id': pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
    'kernel': run('uname', '-r')['stdout'],
    'os_release_sha256': digest('/etc/os-release'),
    'dpkg_status_sha256': digest('/var/lib/dpkg/status'),
    'apt_freeze_path': freeze,
    'apt_freeze_sha256': digest(freeze),
    'apt_periodic_effective': apt_lines,
    'apt_timer_states': run('systemctl', 'show', 'apt-daily.timer', 'apt-daily-upgrade.timer',
                            '-p', 'Id', '-p', 'ActiveState', '-p', 'UnitFileState')['stdout'],
    'apt_service_states': run('systemctl', 'show', 'apt-daily.service', 'apt-daily-upgrade.service',
                              '-p', 'Id', '-p', 'ActiveState')['stdout'],
    'dpkg_audit': run('dpkg', '--audit'),
    'wireguard_tools_installed': run('dpkg-query', '-W', '-f=${Version}', 'wireguard-tools')['exit_code'] == 0,
    'journald_cat_config': run('systemd-analyze', 'cat-config', 'systemd/journald.conf'),
    'persistent_journal_dir_exists': journal_dir.is_dir(),
    'persistent_journal_file_count': sum(1 for item in journal_dir.glob('*/*.journal*') if item.is_file())
        if journal_dir.is_dir() else 0,
    'discard_capabilities': run('lsblk', '-D'),
    'note': 'Disposable client baseline. Automatic updates disabled for the controlled study; restore v2 to undo.'
}
pathlib.Path(path).write_text(json.dumps(record, indent=2) + '\n')
PY
chmod 644 "$out"
sync
echo "Study APT freeze $phase complete: $out"
