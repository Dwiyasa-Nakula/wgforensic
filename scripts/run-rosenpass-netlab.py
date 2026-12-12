#!/usr/bin/env python3
"""Isolated Rosenpass v0.2.3 + WireGuard development pilot (Linux/root).

Uses the pinned native Rosenpass outfile+WireGuard integration. Secret keys and
PSKs stay in a temporary private directory; only equality/install booleans are
exported. An initial WG handshake is allowed only after both PSKs are installed.
"""
import argparse
import base64
import binascii
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

spec = importlib.util.spec_from_file_location('wireguard_lab', Path(__file__).with_name('run-ubuntu-netlab.py'))
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
PIN = '512fe426be9281366d92a910d391fe8ddd72bd10'


def decoded_key(path):
    try:
        value = base64.b64decode(path.read_bytes().strip(), validate=True)
        return value if len(value) == 32 and any(value) else None
    except (OSError, ValueError, binascii.Error):
        return None


def installed_key(namespace, peer):
    # Sensitive query: keep its result transient; never print it or put it in logs.
    for line in lab.in_ns(namespace, 'wg', 'show', 'wg0', 'preshared-keys').splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == peer:
            try:
                value = base64.b64decode(parts[1], validate=True)
                return value if len(value) == 32 else None
            except (ValueError, binascii.Error):
                return None
    return None


def notification(path):
    state = None
    for line in path.read_text(encoding='utf-8', errors='replace').splitlines():
        if line.startswith('output-key ') and line.endswith(' exchanged'):
            state = 'exchanged'
        elif line.startswith('output-key ') and line.endswith(' stale'):
            state = 'stale'
    return state


def matched_psk(roles):
    for item in roles.values():
        if item['process'].poll() is not None:
            raise RuntimeError('A Rosenpass process exited; inspect its diagnostic log.')
    left, right = decoded_key(roles['client']['psk']), decoded_key(roles['server']['psk'])
    if left is None or left != right:
        return None
    for item in roles.values():
        if notification(item['stdout']) != 'exchanged' or installed_key(item['namespace'], item['wg_peer']) != left:
            return None
    return left


def main(a):
    if os.geteuid() != 0:
        raise RuntimeError('Run this isolated network experiment with sudo.')
    for command in ('ip', 'wg'):
        if not shutil.which(command):
            raise RuntimeError(f'Missing required command: {command}')
    binary = a.rosenpass.resolve()
    provenance = json.loads(a.provenance.read_text())
    binary_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
    version = lab.run(str(binary), '--version')
    if provenance.get('commit') != PIN or provenance.get('binary_sha256') != binary_hash or not re.search(r'\b0\.2\.3\b', version):
        raise RuntimeError('Expected matching v0.2.3 binary provenance and pinned commit.')
    out = a.output.resolve()
    if out.exists():
        raise RuntimeError('Output already exists; choose a fresh run directory.')
    os.umask(0o077)
    out.mkdir(parents=True, mode=0o700)
    (out / 'tool-provenance.json').write_text(json.dumps(provenance, indent=2) + '\n')
    release_record = a.provenance.parent / 'official-release.json'
    if release_record.is_file():
        shutil.copyfile(release_record, out / 'official-release.json')
    token = secrets.token_hex(4)
    c_ns, s_ns = 'wr-c-' + token, 'wr-s-' + token
    c_eth, s_eth = 'wrc' + token, 'wrs' + token
    namespaces, processes, handles = [], [], []
    veth_created = False
    truth = {'run_id': token, 'scenario': 'S7-development-pilot', 'status': 'running',
             'created_utc': lab.utc(), 'rosenpass_version': version, 'events': [],
             'topology': {'client_namespace': c_ns, 'server_namespace': s_ns,
                          'outer_client': lab.OUTER_CLIENT, 'outer_server': lab.OUTER_SERVER,
                          'inner_client': lab.INNER_CLIENT, 'inner_server': lab.INNER_SERVER,
                          'rosenpass_udp_port': 9999, 'wg_client_port': 51821, 'wg_server_port': 51820},
             'psk_integration': 'native Rosenpass wireguard output plus transient outfile/runtime comparison',
             'limitations': ['Development run, not a held-out lifecycle experiment.',
                             'Same-VM namespaces and guest-generated ground truth, not an independent collector.',
                             'Later PSK installation does not prove every existing WG session used that later PSK.',
                             'No memory-key recovery or cryptographic security proof.']}

    def event(kind, **fields):
        truth['events'].append({'event': kind, 'time_utc': lab.utc(), **fields})

    def worker(ns, mode, *args):
        log = (out / (mode + '.log')).open('w')
        handles.append(log)
        process = subprocess.Popen(['ip', 'netns', 'exec', ns, sys.executable, str(Path(lab.__file__).resolve()),
                                    mode, *map(str, args)], stdout=log, stderr=subprocess.STDOUT)
        processes.append(process)
        return process

    temporary = tempfile.TemporaryDirectory(prefix='wgforensic-rosenpass-', dir='/run')
    try:
        with contextlib.nullcontext(temporary.name) as folder:
            temp = Path(folder)
            c_key, s_key, c_pub, s_pub = lab.put_keys(temp)
            truth.update(client_public_key=c_pub, server_public_key=s_pub)
            lab.write_public_config(out, c_pub, s_pub)
            for ns in (c_ns, s_ns):
                lab.run('ip', 'netns', 'add', ns)
                namespaces.append(ns)
            lab.run('ip', 'link', 'add', c_eth, 'type', 'veth', 'peer', 'name', s_eth)
            veth_created = True
            for ns, iface, ip in ((c_ns, c_eth, lab.OUTER_CLIENT), (s_ns, s_eth, lab.OUTER_SERVER)):
                lab.run('ip', 'link', 'set', iface, 'netns', ns)
                lab.in_ns(ns, 'ip', 'link', 'set', 'lo', 'up')
                lab.in_ns(ns, 'ip', 'addr', 'add', ip + '/30', 'dev', iface)
                lab.in_ns(ns, 'ip', 'link', 'set', iface, 'up')
                lab.in_ns(ns, 'ip', 'link', 'add', 'wg0', 'type', 'wireguard')
            for ns, key, port, peer, endpoint, allowed in (
                    (c_ns, c_key, '51821', s_pub, lab.OUTER_SERVER + ':51820', lab.INNER_SERVER),
                    (s_ns, s_key, '51820', c_pub, lab.OUTER_CLIENT + ':51821', lab.INNER_CLIENT)):
                lab.in_ns(ns, 'wg', 'set', 'wg0', 'private-key', str(key), 'listen-port', port,
                          'peer', peer, 'endpoint', endpoint, 'allowed-ips', allowed + '/32')
            cap_ready, cap_stop = temp / 'capture.ready', temp / 'capture.stop'
            capture = out / 'traffic.pcap'
            cap_process = worker(c_ns, '_capture', c_eth, capture, cap_ready, cap_stop)
            lab.wait_ready(cap_ready, cap_process)
            roles = {}
            for role in ('client', 'server'):
                public, secret = temp / (role + '.rp.public'), temp / (role + '.rp.secret')
                lab.run(str(binary), 'gen-keys', '--secret-key', str(secret), '--public-key', str(public), timeout=180)
                shutil.copyfile(public, out / (role + '.rosenpass.public'))
                roles[role] = {'public': public, 'secret': secret, 'psk': temp / (role + '.rp.psk')}
            for role, ns, local, remote, peer in (
                    ('server', s_ns, lab.OUTER_SERVER, lab.OUTER_CLIENT, c_pub),
                    ('client', c_ns, lab.OUTER_CLIENT, lab.OUTER_SERVER, s_pub)):
                own = roles[role]
                other = roles['server' if role == 'client' else 'client']
                stdout = out / (role + '.rosenpass.stdout.log')
                stdout_handle = stdout.open('w')
                stderr_handle = (out / (role + '.rosenpass.stderr.log')).open('w')
                handles.extend((stdout_handle, stderr_handle))
                command = ['ip', 'netns', 'exec', ns, str(binary), 'exchange', 'public-key', str(own['public']),
                           'secret-key', str(own['secret']), 'listen', local + ':9999', 'peer',
                           'public-key', str(other['public'])]
                if role == 'client':
                    command += ['endpoint', remote + ':9999']
                command += ['outfile', str(own['psk']), 'wireguard', 'wg0', peer]
                env = dict(os.environ, RUST_LOG='warn')
                process = subprocess.Popen(command, stdout=stdout_handle, stderr=stderr_handle, env=env)
                processes.append(process)
                own.update(process=process, stdout=stdout, namespace=ns, wg_peer=peer)
                event('rosenpass_process_started', role=role, pid=process.pid, command=command)

            def matched_key():
                return matched_psk(roles)

            deadline = time.monotonic() + 90
            first = None
            while time.monotonic() < deadline:
                first = matched_key()
                if first:
                    break
                time.sleep(0.2)
            if first is None:
                raise RuntimeError('No equal exchanged keys installed at both WG endpoints within 90 seconds.')
            if lab.latest_handshake(c_ns) or lab.latest_handshake(s_ns):
                raise RuntimeError('Unexpected WG handshake before hybrid PSK gate; run is confounded.')
            event('hybrid_psk_gate_passed', epoch=1, output_keys_equal=True, both_native_wg_psks_match=True,
                  no_prior_wg_handshake=True)
            for ns, inner, peer in ((s_ns, lab.INNER_SERVER, lab.INNER_CLIENT), (c_ns, lab.INNER_CLIENT, lab.INNER_SERVER)):
                lab.in_ns(ns, 'ip', 'addr', 'add', inner + '/32', 'dev', 'wg0')
                lab.in_ns(ns, 'ip', 'link', 'set', 'wg0', 'up')
                lab.in_ns(ns, 'ip', 'route', 'add', peer + '/32', 'dev', 'wg0')
            lab.in_ns(c_ns, 'wg', 'set', 'wg0', 'peer', s_pub, 'persistent-keepalive', '1')
            deadline = time.monotonic() + 15
            while not (lab.latest_handshake(c_ns) and lab.latest_handshake(s_ns)):
                if time.monotonic() >= deadline:
                    raise RuntimeError('Hybrid WG handshake did not complete at both endpoints.')
                time.sleep(0.1)
            event('hybrid_wg_handshake_confirmed', client_unix_seconds=lab.latest_handshake(c_ns),
                  server_unix_seconds=lab.latest_handshake(s_ns))
            lab.in_ns(c_ns, 'wg', 'set', 'wg0', 'peer', s_pub, 'persistent-keepalive', '0')
            payload = bytes(range(256)) * 4
            (out / 'workload.bin').write_bytes(payload)
            http_ready, dns_ready, dns_stop = temp / 'http.ready', temp / 'dns.ready', temp / 'dns.stop'
            http = worker(s_ns, '_http', out, http_ready)
            dns = worker(s_ns, '_dns', dns_ready, out / 'dns-events.jsonl', dns_stop)
            lab.wait_ready(http_ready, http)
            lab.wait_ready(dns_ready, dns)
            http_result = json.loads(lab.in_ns(c_ns, sys.executable, str(Path(lab.__file__).resolve()), '_http_client'))
            if http_result != {'bytes': len(payload), 'sha256': hashlib.sha256(payload).hexdigest()}:
                raise RuntimeError('Hybrid HTTP workload verification failed.')
            event('hybrid_http_transfer_verified', **http_result)
            event('hybrid_dns_response_received', **json.loads(lab.in_ns(
                c_ns, sys.executable, str(Path(lab.__file__).resolve()), '_dns_client')))
            dns_stop.touch()
            dns.wait(timeout=5)
            seen = {first}
            event('memory_capture_window_open', observe_seconds=a.observe_seconds)
            print(f'MEMORY_CAPTURE_WINDOW_OPEN {a.observe_seconds} seconds; Rosenpass pilot active', flush=True)
            deadline = time.monotonic() + a.observe_seconds
            while time.monotonic() < deadline:
                key = matched_key()
                if key is not None and key not in seen:
                    seen.add(key)
                    event('rosenpass_psk_epoch_installed', epoch=len(seen), output_keys_equal=True,
                          both_native_wg_psks_match=True)
                time.sleep(0.2)
            event('memory_capture_window_closed')
            truth['matched_psk_epochs'] = len(seen)
            if len(seen) < a.min_epochs:
                raise RuntimeError(f'Observed {len(seen)} matched PSK epochs; required {a.min_epochs}.')
            for role, item in roles.items():
                truth[role + '_runtime'] = {field: lab.in_ns(item['namespace'], 'wg', 'show', 'wg0', field)
                                           for field in ('public-key', 'endpoints', 'latest-handshakes', 'transfer')}
            cap_stop.touch()
            cap_process.wait(timeout=5)
            truth.update(capture_sha256=hashlib.sha256(capture.read_bytes()).hexdigest(),
                         capture_size=capture.stat().st_size, status='complete')
    except Exception as error:
        truth.update(status='failed', error=str(error))
        raise
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        for handle in handles:
            handle.close()
        for ns in reversed(namespaces):
            subprocess.run(['ip', 'netns', 'del', ns], capture_output=True)
        if veth_created:
            for iface in (c_eth, s_eth):
                subprocess.run(['ip', 'link', 'del', 'dev', iface], capture_output=True)
        temporary.cleanup()
        (out / 'ground-truth.json').write_text(json.dumps(truth, indent=2) + '\n')
        records = [{'path': str(path.relative_to(out)), 'size': path.stat().st_size,
                    'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
                   for path in sorted(out.rglob('*')) if path.is_file() and path.name != 'manifest.json']
        (out / 'manifest.json').write_text(json.dumps({'acquisition_type': 'rosenpass_namespace_pilot',
            'status': truth['status'], 'files': records, 'private_keys_exported': False,
            'psk_files_exported': False, 'note': 'Transient outfile and WG runtime PSKs compared only in memory. Public keys, process notifications and controlled ground truth retained.'}, indent=2) + '\n')
        lab.chown_output(out)
    print(f'Rosenpass pilot complete: {out}')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('output', type=Path)
    p.add_argument('--rosenpass', type=Path, required=True)
    p.add_argument('--provenance', type=Path, required=True)
    p.add_argument('--observe-seconds', type=int, default=180)
    p.add_argument('--min-epochs', type=int, default=2)
    a = p.parse_args()
    if not 10 <= a.observe_seconds <= 600 or not 1 <= a.min_epochs <= 5:
        p.error('Observation window must be 10-600 seconds; minimum epochs must be 1-5.')
    try:
        main(a)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f'Rosenpass pilot failed: {error}', file=sys.stderr)
        raise SystemExit(2)
