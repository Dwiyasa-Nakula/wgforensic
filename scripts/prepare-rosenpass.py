"""Fetch the pinned official Linux release, recording download provenance."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tarfile
import urllib.request

TAG = 'v0.2.3'
COMMIT = '512fe426be9281366d92a910d391fe8ddd72bd10'
API = 'https://api.github.com/repos/rosenpass/rosenpass'


def request(url):
    return urllib.request.urlopen(urllib.request.Request(url, headers={
        'User-Agent': 'wgforensic-research-lab', 'Accept': 'application/vnd.github+json'}), timeout=60)


def metadata(url):
    with request(url) as response:
        return json.load(response)


def select_asset(assets):
    # The pinned release also has an x86_64 Linux OCI image. It is not the
    # native executable archive, despite sharing the same architecture string.
    expected = 'rosenpass-x86_64-linux-' + TAG.removeprefix('v') + '.tar'
    candidates = [asset for asset in assets if asset['name'] == expected]
    if len(candidates) != 1:
        raise ValueError('Expected exactly one native archive ' + expected + '. Official asset names: '
                         + ', '.join(asset['name'] for asset in assets))
    return candidates[0]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output', type=Path, required=True, help='New directory, outside evidence originals')
    p.add_argument('--expected-sha256', help='Optional independently obtained archive checksum')
    a = p.parse_args()
    if platform.system() != 'Linux' or platform.machine().lower() not in ('x86_64', 'amd64'):
        p.error('This preparer targets Linux x86_64 (the Ubuntu lab).')
    if a.expected_sha256 and not re.fullmatch('[a-fA-F0-9]{64}', a.expected_sha256):
        p.error('Expected SHA-256 must be 64 hexadecimal characters.')
    if a.output.exists():
        p.error('Output already exists; use a new tool directory.')
    release = metadata(API + '/releases/tags/' + TAG)
    if release.get('tag_name') != TAG or release.get('draft') or release.get('prerelease'):
        raise ValueError('Expected the pinned non-prerelease release.')
    ref = metadata(API + '/git/ref/tags/' + TAG)['object']
    for _ in range(3):
        if ref['type'] != 'tag':
            break
        ref = metadata(API + '/git/tags/' + ref['sha'])['object']
    if ref['type'] != 'commit' or ref['sha'] != COMMIT:
        raise ValueError('Official tag no longer resolves to the pinned commit.')
    asset = select_asset(release['assets'])
    url = asset['browser_download_url']
    if not url.startswith('https://github.com/rosenpass/rosenpass/releases/download/' + TAG + '/'):
        raise ValueError('Unexpected release asset URL.')
    a.output.mkdir(parents=True, exist_ok=False)
    os.chmod(a.output, 0o700)
    (a.output / 'official-release.json').write_text(json.dumps(release, indent=2) + '\n')
    archive = a.output / 'official-release.tar'
    digest = hashlib.sha256()
    count = 0
    with request(url) as response, archive.open('xb') as out:
        while block := response.read(1024 * 1024):
            count += len(block)
            if count > 256 * 1024 * 1024:
                raise ValueError('Release archive exceeds this preparer\'s 256 MiB limit.')
            digest.update(block)
            out.write(block)
    checksum = digest.hexdigest()
    official = asset.get('digest') or ''
    published = official[7:] if re.fullmatch('sha256:[a-fA-F0-9]{64}', official) else None
    for expected in (a.expected_sha256, published):
        if expected and checksum != expected.lower():
            raise ValueError('Downloaded archive SHA-256 does not match its expected digest.')
    if count != asset['size']:
        raise ValueError('Downloaded asset size differs from official metadata.')
    binary = a.output / 'rosenpass'
    with tarfile.open(archive, 'r:*') as tar:
        candidates = [m for m in tar.getmembers() if m.isfile() and Path(m.name).name == 'rosenpass']
        if len(candidates) != 1 or candidates[0].size > 256 * 1024 * 1024:
            raise ValueError('Expected exactly one regular rosenpass executable in archive.')
        # Read one known file; never extract arbitrary paths, links or archive metadata.
        with tar.extractfile(candidates[0]) as stream:
            content = stream.read()
        if not content.startswith(b'\x7fELF'):
            raise ValueError('Release member is not an ELF executable.')
        binary.write_bytes(content)
    binary.chmod(0o755)
    version = subprocess.run([str(binary.resolve()), '--version'], check=True, capture_output=True, text=True).stdout.strip()
    if not re.search(r'\b0\.2\.3\b', version):
        raise ValueError('Executable version differs from the pinned release.')
    record = {'tag': TAG, 'commit': COMMIT, 'tag_commit_verified': True, 'asset_name': asset['name'],
              'asset_url': url, 'archive_sha256': checksum, 'archive_bytes': count,
              'github_digest': published, 'independent_expected_sha256': a.expected_sha256,
              'archive_expected_digest_verified': bool(published or a.expected_sha256),
              'binary_sha256': hashlib.sha256(content).hexdigest(), 'version': version,
              'note': 'Official HTTPS release and exact tag/commit checked. If no expected digest is available, SHA-256 is observed provenance, not independent publisher-signature verification.'}
    (a.output / 'tool-provenance.json').write_text(json.dumps(record, indent=2) + '\n')
    print(json.dumps(record, indent=2))
    print(f'Rosenpass executable: {binary.resolve()}')


if __name__ == '__main__':
    main()
