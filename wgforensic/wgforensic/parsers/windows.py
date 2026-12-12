"""Conservative analysis of Collect-WindowsWireGuard.ps1 bundles."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import PurePosixPath

from ..evidence import EvidenceFS, sha256_bytes
from ..model import ACTIVATION, CONFIGURATION, CONFIRMED, CONTEXT, PRESENCE, PROBABLE, Case, Finding
from .logs import LogRecord, ingest_records


def collect_windows(case: Case, fs: EvidenceFS) -> dict[str, str]:
    hashes: dict[str, str] = {}
    listed: dict[str, tuple[str, int, str]] = {}
    manifest_verified = False

    def read(path: str) -> bytes | None:
        if path != '/manifest.json' and manifest_verified:
            key = '/'.join(part for part in path.replace('\\', '/').strip('/').split('/') if part).casefold()
            if key not in listed:
                case.warn(f'Windows artifact is not listed in the acquisition manifest: {path}')
                return None
        try:
            data = fs.read_bytes(path)
        except (OSError, ValueError):
            return None
        hashes[path] = sha256_bytes(data)
        return data

    manifest_bytes = read('/manifest.json')
    manifest: dict = {}
    if manifest_bytes:
        try:
            manifest = json.loads(manifest_bytes)
        except (ValueError, UnicodeDecodeError):
            case.warn('Windows acquisition manifest is invalid JSON')
            return hashes
    else:
        case.warn('Windows acquisition manifest is absent')
        return hashes

    entries = manifest.get('files') if isinstance(manifest, dict) else None
    if not isinstance(entries, list):
        case.warn('Windows acquisition manifest has no valid files list; analysis stopped')
        return hashes

    malformed = False
    for entry in entries:
        if not isinstance(entry, dict):
            malformed = True
            break
        raw_path = entry.get('path')
        size = entry.get('size')
        digest = entry.get('sha256')
        if not isinstance(raw_path, str) or not raw_path.strip():
            malformed = True
            break
        relative = raw_path.replace('\\', '/')
        parts = PurePosixPath(relative).parts
        if (relative.startswith('/') or not parts or any(p in ('', '.', '..') for p in parts)
                or ':' in parts[0]):
            malformed = True
            break
        key = '/'.join(parts).casefold()
        if (key in listed or isinstance(size, bool) or not isinstance(size, int) or size < 0
                or not isinstance(digest, str) or re.fullmatch(r'[0-9a-fA-F]{64}', digest) is None):
            malformed = True
            break
        listed[key] = ('/' + '/'.join(parts), size, digest.lower())
    if malformed:
        case.warn('Windows acquisition manifest contains an invalid or duplicate file entry; analysis stopped')
        return hashes

    mismatches: list[str] = []
    for path, expected_size, expected_digest in listed.values():
        try:
            meta = fs.stat(path)
            if meta is None:
                mismatches.append(f'{path} (missing)')
                continue
            actual_digest = fs.hash_file(path)
            if meta.size != expected_size or actual_digest != expected_digest:
                mismatches.append(f'{path} (size/hash mismatch)')
        except (OSError, ValueError, RuntimeError):
            mismatches.append(f'{path} (could not verify)')
    if mismatches:
        case.warn('Windows acquisition manifest integrity check failed; analysis stopped: ' + ', '.join(mismatches))
        return hashes
    manifest_verified = True
    case.warn(f'Windows acquisition manifest verified: {len(listed)} file hash/size entries')

    def is_manifested(path: str) -> bool:
        key = '/'.join(part for part in path.replace('\\', '/').strip('/').split('/') if part).casefold()
        if key not in listed:
            case.warn(f'Windows artifact is not listed in the acquisition manifest: {path}')
            return False
        return True

    when = None
    try:
        when = datetime.fromisoformat(manifest['completed_utc'].replace('Z', '+00:00'))
    except (KeyError, ValueError, TypeError):
        pass

    services_bytes = read('/services.json')
    if services_bytes:
        try:
            services = json.loads(services_bytes)
            if isinstance(services, dict):
                services = [services]
            for service in services if isinstance(services, list) else []:
                name = str(service.get('Name', ''))
                if not name.lower().startswith(('wireguard', 'wireguardtunnel$')):
                    continue
                case.add(Finding('windows-service', f'Windows service {name}: {service.get("State", "unknown")}',
                                 PRESENCE, CONFIRMED, '/services.json', 'Windows service inventory',
                                 data={'name': name, 'state': service.get('State'), 'start_mode': service.get('StartMode')},
                                 source_sha256=hashes['/services.json']))
                if name.lower().startswith('wireguardtunnel$') and str(service.get('State', '')).lower() == 'running':
                    case.add(Finding('windows-service', f'Tunnel service {name} running at collection',
                                     ACTIVATION, PROBABLE, '/services.json', 'Windows service inventory',
                                     timestamp=when, timestamp_note='collection completion time',
                                     description='Service state is a live snapshot, not a historical session record.',
                                     source_sha256=hashes['/services.json']))
        except (ValueError, UnicodeDecodeError):
            case.warn('Windows service inventory is invalid JSON')

    addresses_bytes = read('/interface-addresses.json')
    if addresses_bytes:
        try:
            addresses = json.loads(addresses_bytes)
            if isinstance(addresses, dict):
                addresses = [addresses]
            for item in addresses if isinstance(addresses, list) else []:
                address = str(item.get('IPAddress', ''))
                alias = str(item.get('InterfaceAlias', 'unknown interface'))
                if address and address not in ('127.0.0.1', '::1'):
                    case.add(Finding('network-address', f'Host interface {alias}: {address}', CONTEXT, CONFIRMED,
                                     '/interface-addresses.json', 'Get-NetIPAddress inventory',
                                     timestamp=when, timestamp_note='collection completion time',
                                     data={'interface': alias, 'address': address,
                                           'possibly_tunnel': 'wireguard' in alias.lower()},
                                     description='Local interface address. NAT may change the outer source IP seen by a remote collector.',
                                     source_sha256=hashes['/interface-addresses.json']))
        except (ValueError, UnicodeDecodeError):
            case.warn('Windows interface address inventory is invalid JSON')

    configs = fs.glob('/configurations/*.conf.dpapi') + fs.glob('/Program Files/WireGuard/Data/Configurations/*.conf.dpapi')
    for meta in configs:
        if not is_manifested(meta.path):
            continue
        case.add(Finding('windows-config', f'Encrypted WireGuard configuration: {meta.path.rsplit("/", 1)[-1]}',
                         CONFIGURATION, CONFIRMED, meta.path, 'DPAPI file presence',
                         timestamp=meta.mtime, timestamp_note='copied file mtime',
                         description='Encrypted configuration is present; contents and peer keys were not decoded.',
                         data={'encrypted': True, 'size': meta.size}))

    log_bytes = read('/diagnostic-log.txt')
    if log_bytes:
        records = [LogRecord(None, line, '/diagnostic-log.txt', locator=f'line {number}',
                             identifier='wireguard-windows')
                   for number, line in enumerate(log_bytes.decode('utf-8-sig', 'replace').splitlines(), 1)]
        ingest_records(case, records, 'wireguard /dumplog', sha_by_source={'/diagnostic-log.txt': hashes['/diagnostic-log.txt']})
    for path in ('/eventlogs/System.evtx', '/eventlogs/Application.evtx', '/physical-memory.raw',
                 '/Windows/System32/winevt/Logs/System.evtx',
                 '/Windows/System32/winevt/Logs/Application.evtx',
                 '/Program Files/WireGuard/Data/log.bin'):
        meta = fs.stat(path)
        if meta and is_manifested(path):
            case.add(Finding('windows-evidence', f'Collected {path.rsplit("/", 1)[-1]}', CONTEXT, CONFIRMED,
                             path, 'acquisition inventory', data={'size': meta.size},
                             description='Presence only; binary contents are not decoded by this parser.'))
    if manifest.get('memory_status') == 'failed':
        case.warn('Windows physical memory acquisition failed; inspect the acquisition manifest')
    return hashes
