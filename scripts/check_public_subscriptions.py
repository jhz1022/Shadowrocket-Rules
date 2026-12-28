"""Verify the two public client URLs against the checked-out, audited release."""
import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
HOST = 'raw.githubusercontent.com'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def expected(dist):
    main = json.loads((dist / 'manifest.json').read_bytes())
    other = (dist / 'mihomo/manifest.json').read_bytes()
    if digest(other) != main['mihomo_manifest_sha256']:
        raise ValueError('Mihomo manifest mismatch')
    mihomo = json.loads(other)
    if mihomo['source_config_sha256'] != main['config_sha256']:
        raise ValueError('Different policy releases')
    yaml = mihomo['files']['Mihomo.yaml']
    files = {}
    for path, sha in [('Shadowrocket.conf', main['config_sha256']), ('mihomo/Mihomo.yaml', yaml['sha256'])]:
        data = (dist / path).read_bytes()
        if not data or digest(data) != sha or (path.endswith('.yaml') and len(data) != yaml['bytes']):
            raise ValueError('Invalid local release: ' + path)
        files[path] = (len(data), sha)
    return files


def download(path, size):
    # No GitHub token, redirects, API substitute or cache-busting query.
    conn = http.client.HTTPSConnection(HOST, timeout=15)
    try:
        conn.request('GET', path, headers={'User-Agent': 'Shadowrocket-public-health/1'})
        with conn.getresponse() as response:
            if response.status != 200:
                return response.status, b''
            return response.status, response.read(size + 1)
    finally:
        conn.close()


def verify(repository, branch, dist, delays=(10, 30)):
    if (not re.fullmatch(r'[\w.-]+/[\w.-]+', repository, re.ASCII)
            or not re.fullmatch(r'[\w.-]+', branch, re.ASCII)
            or any(p in {'.', '..'} for p in [*repository.split('/'), branch])):
        raise ValueError('Invalid repository or branch')
    pending = expected(dist)
    checks = {key: [] for key in pending}
    for pause in (0, *delays):
        if not pending:
            break
        if pause:
            time.sleep(pause)
        for name, (size, sha) in list(pending.items()):
            try:
                status, data = download(f'/{repository}/{branch}/dist/{name}', size)
                if status != 200:
                    result = f'HTTP {status}'
                elif len(data) != size or digest(data) != sha:
                    result = 'release mismatch'
                else:
                    result = 'OK'
                    del pending[name]
            except (OSError, http.client.HTTPException) as exc:
                result = type(exc).__name__
            checks[name].append(result)
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', default=os.environ.get('GITHUB_REPOSITORY', 'jhz1022/Shadowrocket-Rules'))
    parser.add_argument('--branch', default='main')
    args = parser.parse_args()
    try:
        checks = verify(args.repository, args.branch, ROOT / 'dist')
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print('Cannot verify local release:', type(exc).__name__, file=sys.stderr)
        return 1
    for name, attempts in checks.items():
        annotation = '::error::' if attempts[-1] != 'OK' else '::warning::' if len(attempts) > 1 else ''
        print(annotation + name + ' — ' + ' → '.join(attempts))
    return int(any(v[-1] != 'OK' for v in checks.values()))


if __name__ == '__main__':
    sys.exit(main())
