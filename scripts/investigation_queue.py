"""FIFO public evidence work. This state is never read by the rule compiler."""
import argparse
import hashlib
import io
import json
import re
import subprocess
import time
import urllib.parse
import zipfile
from pathlib import Path

import build

MAX_ARCHIVE = 16 * 1024 * 1024
MAX_STATE = 4 * 1024 * 1024
MEMBER = 'update-review/queue.json'


def validate(state):
    if (not isinstance(state, dict) or set(state) != {'schema', 'pending', 'changes'}
            or type(state['schema']) is not int or state['schema'] != 1):
        raise ValueError('Invalid investigation queue schema')
    seen = set()
    for key in ('pending', 'changes'):
        if not isinstance(state[key], list):
            raise ValueError('Invalid queue entries')
        for host in state[key]:
            if not isinstance(host, str) or build.domain(host) != host or host in seen:
                raise ValueError('Invalid or duplicate queue host')
            seen.add(host)
    return state


def prepare(decisions, state=None):
    pending = {r['host'] for r in decisions['quarantine']}
    changes = {r['host'] for r in decisions['changes']} - pending
    state = validate(state) if state is not None else {'pending': [], 'changes': []}
    # Keep position across changes to the set. A resolved hold stops recurring.
    held = [h for h in state['pending'] if h in pending]
    waiting = [h for h in state['changes'] if h not in pending]
    held.extend(sorted(pending - set(held)))
    waiting.extend(sorted(changes - set(waiting)))
    return validate({'schema': 1, 'pending': held, 'changes': waiting})


def select(queue, active, limit):
    if not 1 <= limit <= 128 or len(active) > limit:
        raise ValueError('Invalid investigation batch size')
    held = [h for h in queue['pending'] if h not in active]
    waiting = [h for h in queue['changes'] if h not in active]
    free = limit - len(active)
    # When the pending queue fits, finish the round before filling spare slots.
    reserve = min(len(waiting), free // 4) if len(held) > free else 0
    slots = min(len(held), free - reserve)
    return sorted(active) + held[:slots] + waiting[:free - slots]


def advance(queue, results):
    attempted = {h for h, row in results.items() if row.get('status') != 'deferred'}
    remaining = [h for h in queue['pending'] if h not in attempted]
    remaining.extend(h for h in queue['pending'] if h in attempted)
    changes = [h for h in queue['changes'] if h not in attempted]
    changes.extend(h for h in queue['changes'] if h in attempted and 'error' in results[h])
    return validate({'schema': 1, 'pending': remaining, 'changes': changes})


def unpack(data, artifact):
    if (len(data) != artifact['size_in_bytes'] or len(data) > MAX_ARCHIVE or
            'sha256:' + hashlib.sha256(data).hexdigest() != artifact['digest']):
        raise ValueError('Audit archive integrity check failed')
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        # Never extract archive paths or execute content from a previous run.
        if MEMBER not in archive.namelist():
            # Migrate the last pre-queue observations in their recorded order.
            name = 'update-review/observations.json'
            if archive.getinfo(name).file_size > MAX_STATE:
                raise ValueError('Oversized observations')
            old = json.loads(archive.read(name))
            pending = {row['host'] for row in old['review']}
            waiting = set(old['deferred'])
            return validate({'schema': 1, 'pending': sorted(pending & waiting) + sorted(pending - waiting),
                             'changes': sorted(waiting - pending)})
        if archive.namelist().count(MEMBER) != 1 or archive.getinfo(MEMBER).file_size > MAX_STATE:
            raise ValueError('Invalid queue member')
        return validate(json.loads(archive.read(MEMBER)))


def api(endpoint):
    # Retry only the read. A malformed archive must never be treated as an empty queue.
    for attempt in range(3):
        try:
            return subprocess.check_output(['gh', 'api', endpoint], timeout=20)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def restore(repository, branch):
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repository):
        raise ValueError('Invalid repository')
    root = f'repos/{repository}/actions'
    query = urllib.parse.urlencode({'branch': branch, 'status': 'success', 'exclude_pull_requests': 'true',
                                    'per_page': 20})
    runs = json.loads(api(f'{root}/workflows/update.yml/runs?{query}'))['workflow_runs']
    trusted = [r for r in runs if r['head_branch'] == branch and r['conclusion'] == 'success'
               and r['event'] in {'schedule', 'push', 'workflow_dispatch'}
               and (r.get('head_repository') or {}).get('full_name') == repository]
    if not trusted:
        print('::warning::No previous successful default-branch update. Starting queue from current review.')
        return None
    run = max(trusted, key=lambda r: r['updated_at'])
    run_id = int(run['id'])
    items = json.loads(api(f'{root}/runs/{run_id}/artifacts?name=updated-policy-audit'))['artifacts']
    if not items or all(a['expired'] for a in items):
        print('::warning::Audit unavailable or expired. Starting queue from current review.')
        return None
    if len(items) != 1:
        raise ValueError('Ambiguous previous audit')
    artifact = items[0]
    if (artifact['name'] != 'updated-policy-audit' or artifact['workflow_run']['id'] != run_id
            or not 0 < artifact['size_in_bytes'] <= MAX_ARCHIVE):
        raise ValueError('Unexpected previous audit')
    queue = unpack(api(f"{root}/artifacts/{int(artifact['id'])}/zip"), artifact)
    print(f"Restored investigation queue from run {run_id}, {len(queue['pending'])} pending scopes")
    return queue


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', required=True)
    parser.add_argument('--branch', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    state = restore(args.repository, args.branch)
    if state is not None:
        build.atomic_write(args.output, build.json_bytes(state))
