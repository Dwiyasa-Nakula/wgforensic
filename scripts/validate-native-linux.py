"""Run native journalctl and optional e2fsprogs checks on saved lab copies.

Run with Python inside WSL/Linux. Does not mount, repair or modify the inputs.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess


def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def logged(command, path):
    with path.open('w', encoding='utf-8') as f:
        result = subprocess.run(command, stdout=f, stderr=subprocess.STDOUT, check=False)
    return {'command': command, 'exit_code': result.returncode, 'log': path.name}


def journals(project, output):
    evidence = project / 'vm-data/disk-extract/ubuntu-offline-20261030-155319'
    paths = sorted(p for p in (evidence / 'var/log/journal').rglob('*')
                   if p.is_file() and p.name.endswith(('.journal', '.journal~')))
    if not paths:
        raise ValueError('No extracted journal files found.')
    case = json.loads((project / 'results/ubuntu-offline-disk-20261030-155319/case.json').read_text())
    expected = {f['timestamp'] for f in case['findings']
                if f['title'].startswith('WireGuard kernel module')}
    observed = set()
    records = []
    for number, path in enumerate(paths):
        before = sha(path)
        verify = logged(['journalctl', '--file=' + str(path), '--verify', '--no-pager'],
                        output / f'journal-{number:02d}-verify.txt')
        command = ['journalctl', '--file=' + str(path), '--no-pager', '--all', '--output=json']
        count = invalid = 0
        modules = []
        with (output / f'journal-{number:02d}-stderr.txt').open('w', encoding='utf-8') as err:
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=err,
                                       text=True, encoding='utf-8', errors='replace')
            for line in process.stdout:
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    invalid += 1
                    continue
                count += 1
                message = entry.get('MESSAGE', '')
                if isinstance(message, str) and entry.get('SYSLOG_IDENTIFIER') == 'kernel' and re.search(
                        r'wireguard.*loaded', message, re.I):
                    stamp = datetime.fromtimestamp(int(entry['__REALTIME_TIMESTAMP']) / 1_000_000,
                                                   timezone.utc).isoformat().replace('+00:00', 'Z')
                    observed.add(stamp)
                    modules.append({'timestamp': stamp, 'message': message})
            export_code = process.wait()
        records.append({'file': str(path.relative_to(evidence)), 'sha256': before,
                        'hash_unchanged': sha(path) == before, 'verify': verify,
                        'export_command': command, 'export_exit_code': export_code,
                        'native_entries': count, 'non_json_lines': invalid, 'module_events': modules})
        print(f'Journal {number + 1}/{len(paths)}: verify={verify["exit_code"]}, entries={count}', flush=True)
    return {'version': subprocess.run(['journalctl', '--version'], capture_output=True, text=True,
                                      check=True).stdout.splitlines()[0],
            'files': records, 'native_entry_total': sum(r['native_entries'] for r in records),
            'custom_entry_total': next(f['data']['entries'] for f in case['findings']
                                       if f['title'].startswith('systemd journal parsed')),
            'module_timestamps_match': expected == observed,
            'missing_module_times': sorted(expected - observed),
            'additional_module_times': sorted(observed - expected),
            'note': 'Native indexed iteration and custom linear scanning may differ for damaged or orphaned entries; count agreement alone is insufficient validation.'}


def root_lv_image(project, image_override=None):
    image = (project / image_override).resolve() if image_override else (
        project / 'vm-data/disk-images/ubuntu-offline-20261030-155319-root-lv.img').resolve()
    if not image.is_relative_to(project):
        raise ValueError('The filesystem image must be inside the project workspace.')
    if not image.is_file():
        raise ValueError('Rebuild the expected regular sparse LV image first; do not pass a device.')
    manifest = json.loads(image.with_suffix('.img.manifest.json').read_text())
    if not image.is_file() or image.stat().st_size != manifest['root_lv_logical_size_bytes']:
        raise ValueError('Rebuild the expected regular sparse LV image first; do not pass a device.')
    with image.open('rb') as f:
        f.seek(1080)
        if f.read(2) != b'\x53\xef':
            raise ValueError('Expected ext filesystem superblock.')
    if not shutil.which('losetup'):
        raise ValueError('losetup is required to check for an existing loop association.')
    loop = subprocess.run(['losetup', '-j', str(image)], capture_output=True, text=True, check=False)
    if loop.returncode or loop.stdout.strip() or loop.stderr.strip():
        raise ValueError('Cannot establish absence of a loop association; keep this image unmounted.')
    return image


def filesystem(project, output, image_override=None):
    image = root_lv_image(project, image_override)
    return {'image': str(image), 'input_size': image.stat().st_size,
            'header': logged(['dumpe2fs', '-h', str(image)], output / 'dumpe2fs-header.txt'),
            'check': logged(['e2fsck', '-f', '-n', str(image)], output / 'e2fsck-read-only.txt'),
            'version': logged(['e2fsck', '-V'], output / 'e2fsck-version.txt'),
            'note': '-n opens the image read-only and declines repairs. Journal replay is skipped; reported inconsistencies can reflect pending journal transactions. This is a derived image, not the VDI.'}


def inode_review(project, output):
    image = root_lv_image(project)
    targets = [657894, 2621504, 2621508, 2621510, 2621593, 2621604]
    paths = logged(['debugfs', '-R', 'ncheck ' + ' '.join(map(str, targets)), str(image)],
                   output / 'inode-paths.txt')
    records = []
    for inode in targets:
        records.append({'inode': inode,
                        'stat': logged(['debugfs', '-R', f'stat <{inode}>', str(image)],
                                       output / f'inode-{inode}-stat.txt')})
    return {'image': str(image), 'path_lookup': paths, 'inodes': records,
            'version': logged(['debugfs', '-V'], output / 'debugfs-version.txt'),
            'note': 'debugfs opens read-only without -w. Only ncheck/stat metadata requests are issued. Command exit codes alone do not establish that each inode was resolved; inspect logs. No repair or journal replay was requested.'}


def review_issues(report):
    issues = []
    if 'error' in report:
        issues.append(report['error'])
    if 'journals' in report:
        j = report['journals']
        failed = sum(f['verify']['exit_code'] != 0 for f in j['files'])
        if failed:
            issues.append(f'{failed} journal file(s) failed native verification.')
        if any(f['export_exit_code'] or f['non_json_lines'] for f in j['files']):
            issues.append('Some native journal exports failed or contained non-JSON output.')
        if any(not f['hash_unchanged'] for f in j['files']):
            issues.append('Journal input hash changed during validation.')
        if j['native_entry_total'] != j['custom_entry_total'] or not j['module_timestamps_match']:
            issues.append('Native and custom journal observations disagree.')
    if 'filesystem' in report:
        fs = report['filesystem']
        if fs['header']['exit_code'] or fs['check']['exit_code']:
            issues.append(f'Filesystem check needs review (e2fsck exit {fs["check"]["exit_code"]}).')
    return issues


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--project', type=Path, default=Path.cwd())
    p.add_argument('--journals', action='store_true')
    p.add_argument('--filesystem', action='store_true')
    p.add_argument('--filesystem-image', type=Path, help='Derived root LV image inside the project; requires --filesystem')
    p.add_argument('--inodes', action='store_true', help='Read-only debugfs follow-up for fsck-reported inodes')
    a = p.parse_args()
    if os.name == 'nt':
        p.error('Run this helper inside WSL/Linux, not Windows Python.')
    if not (a.journals or a.filesystem or a.inodes):
        p.error('Choose --journals, --filesystem and/or --inodes.')
    if a.filesystem_image and not a.filesystem:
        p.error('--filesystem-image requires --filesystem.')
    required = ((['journalctl'] if a.journals else [])
                + (['e2fsck', 'dumpe2fs', 'losetup'] if a.filesystem else [])
                + (['debugfs', 'losetup'] if a.inodes else []))
    for tool in required:
        if not shutil.which(tool):
            p.error(f'Missing native tool: {tool}')
    project = a.project.resolve()
    output = project / 'results' / ('native-validation-' + datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S'))
    output.mkdir(parents=True, exist_ok=False)
    report = {'started_utc': datetime.now(timezone.utc).isoformat(), 'project': str(project),
              'note': 'Native validation must be reviewed; nonzero verification/fsck statuses are preserved, not treated as proof of a repair or automatically ignored.'}
    try:
        if a.journals:
            report['journals'] = journals(project, output)
        if a.filesystem:
            report['filesystem'] = filesystem(project, output, a.filesystem_image)
        if a.inodes:
            report['inode_review'] = inode_review(project, output)
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        report['error'] = str(e)
        print(f'Validation stopped: {e}')
    report['review_issues'] = review_issues(report)
    report['status'] = ('review_required' if report['review_issues'] else
                        'diagnostics_collected' if a.inodes and not (a.journals or a.filesystem) else 'checks_agree')
    report['completed_utc'] = datetime.now(timezone.utc).isoformat()
    (output / 'native-comparison.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(f'Validation status: {report["status"]}')
    for issue in report['review_issues']:
        print(f'  {issue}')
    print(f'Native validation logs: {output}')
    return 1 if report['review_issues'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
