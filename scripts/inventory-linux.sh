#!/usr/bin/env bash
# Read-only lab inventory. Do not print WireGuard private or preshared keys.
set -u

section() { printf '\n### %s\n' "$1"; }
attempt() {
  printf '$'
  printf ' %q' "$@"
  printf '\n'
  "$@" 2>&1 || printf '[command unavailable or permission denied]\n'
}

section 'Clock and system'
attempt date -u '+%Y-%m-%dT%H:%M:%SZ'
attempt uname -a
attempt cat /etc/os-release
attempt id
attempt date '+%Z %z'

section 'Installed tools'
for name in wg wg-quick python3 journalctl tcpdump tshark sha256sum lsblk findmnt; do
  command -v "$name" || true
done
if command -v wg >/dev/null 2>&1; then attempt wg --version; fi
if command -v tshark >/dev/null 2>&1; then attempt tshark --version; fi
if command -v python3 >/dev/null 2>&1; then attempt python3 --version; fi

section 'WireGuard runtime identifiers (no secret keys)'
if command -v wg >/dev/null 2>&1; then
  attempt wg show interfaces
  attempt wg show all latest-handshakes
fi

section 'Package and filesystem metadata'
if command -v dpkg-query >/dev/null 2>&1; then
  attempt dpkg-query -W -f='${binary:Package}\t${Version}\t${Status}\n' 'wireguard*'
fi
if command -v findmnt >/dev/null 2>&1; then attempt findmnt -no SOURCE,FSTYPE,OPTIONS /; fi
if command -v lsblk >/dev/null 2>&1; then attempt lsblk -o NAME,TYPE,FSTYPE,SIZE,MOUNTPOINTS; fi
if command -v stat >/dev/null 2>&1; then
  attempt stat -c '%n %F %s bytes %y' /etc/wireguard /var/log/journal /run/log/journal
fi

section 'Journal and tunnel service metadata'
if command -v journalctl >/dev/null 2>&1; then attempt journalctl --list-boots --no-pager; fi
if command -v systemctl >/dev/null 2>&1; then
  attempt systemctl list-unit-files 'wg-quick@*' --no-pager
fi
