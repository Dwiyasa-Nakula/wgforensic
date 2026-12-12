"""Compare a saved wgforensic case with an independent TShark dissection."""
import argparse
import collections
import csv
from datetime import datetime
import hashlib
import io
import json
from pathlib import Path
import subprocess


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--tshark', default=r'C:\Program Files\Wireshark\tshark.exe')
    p.add_argument('--pcap', type=Path, required=True)
    p.add_argument('--case', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    case = json.loads(a.case.read_text(encoding='utf-8'))
    digest = hashlib.sha256(a.pcap.read_bytes()).hexdigest()
    findings = [f for f in case['findings'] if f['category'] == 'network']
    if not findings or any(f['source_sha256'] != digest for f in findings):
        p.error('Case network findings must refer to this exact capture hash.')
    a.output.mkdir(parents=True, exist_ok=False)
    fields = ['frame.number', 'frame.time_epoch', 'ip.src', 'udp.srcport',
              'ip.dst', 'udp.dstport', 'udp.length', 'wg.type', 'wg.sender', 'wg.receiver', 'wg.mac1']
    command = [a.tshark, '-n', '-2', '-r', str(a.pcap), '-d', 'udp.port==51820,wg',
               '-d', 'udp.port==51821,wg', '-Y', 'wg', '-T', 'fields', '-E', 'header=y']
    for field in fields:
        command += ['-e', field]
    result = subprocess.run(command, capture_output=True, text=True, check=True)
    (a.output / 'tshark-packets.tsv').write_text(result.stdout, encoding='utf-8')
    (a.output / 'tshark-stderr.txt').write_text(result.stderr, encoding='utf-8')
    rows = list(csv.DictReader(io.StringIO(result.stdout), delimiter='\t'))
    by_frame = {int(r['frame.number']): r for r in rows}
    counts = collections.Counter()
    observed_flows = collections.Counter()
    for row in rows:
        kind = int(row['wg.type'], 0)
        name = {1: 'initiation', 2: 'response', 3: 'cookie', 4: 'transport'}.get(kind, 'unknown')
        if kind == 4 and int(row['udp.length']) == 40:
            name = 'keepalive'
        counts[name] += 1
        if kind == 4:
            observed_flows[(row['ip.src'], int(row['udp.srcport']), row['ip.dst'],
                            int(row['udp.dstport']), name, int(row['wg.receiver'], 0))] += 1
    comparisons = []
    expected_flows = collections.Counter()
    for f in findings:
        data = f['data']
        if f['level'] == 'handshake':
            frame = int(f['locator'].split()[-1])
            row = by_frame.get(frame)
            checks = {'frame_present': row is not None}
            if row:
                checks['direction_and_ports'] = all(str(data[k]) == row[field] for k, field in (
                    ('source_ip', 'ip.src'), ('destination_ip', 'ip.dst'),
                    ('source_port', 'udp.srcport'), ('destination_port', 'udp.dstport')))
                checks['message_type'] = int(row['wg.type'], 0) == (2 if 'receiver_index' in data else 1)
                checks['sender_index'] = int(row['wg.sender'], 0) == data['sender_index']
                if 'receiver_index' in data:
                    checks['receiver_index'] = int(row['wg.receiver'], 0) == data['receiver_index']
                error = abs(datetime.fromisoformat(f['timestamp'].replace('Z', '+00:00')).timestamp()
                            - float(row['frame.time_epoch']))
                checks['timestamp_within_1_microsecond'] = error <= 0.000001
            comparisons.append({'case_finding': f['id'], 'frame': frame, 'checks': checks})
        elif 'count' in data:
            kind = 'transport' if f['level'] == 'activity' else 'keepalive'
            expected_flows[(data['source_ip'], data['source_port'], data['destination_ip'],
                            data['destination_port'], kind, data['receiver_index'])] += data['count']
    expected_handshakes = sum(f['level'] == 'handshake' for f in findings)
    checks = {
        'all_handshake_fields_match': all(all(c['checks'].values()) for c in comparisons),
        'same_handshake_count': counts['initiation'] + counts['response'] == expected_handshakes,
        'same_transport_and_keepalive_flows': observed_flows == expected_flows,
        'capture_hash_unchanged': hashlib.sha256(a.pcap.read_bytes()).hexdigest() == digest,
    }
    report = {'tshark_version': subprocess.run([a.tshark, '--version'], capture_output=True, text=True,
                                              check=True).stdout.splitlines()[0],
              'command': command, 'pcap_sha256': digest, 'counts': dict(counts), 'checks': checks,
              'handshake_comparisons': comparisons,
              'scope': 'Lab UDP ports 51820/51821 are explicitly decoded as WireGuard. Dissector agreement does not prove authentication or validate MAC1 computation.'}
    (a.output / 'comparison.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'counts': dict(counts), 'checks': checks, 'output': str(a.output)}, indent=2))
    return 0 if all(checks.values()) else 1


if __name__ == '__main__':
    raise SystemExit(main())
