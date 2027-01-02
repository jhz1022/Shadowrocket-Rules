"""FIFO public evidence work. This state is never read by the rule compiler."""
import argparse
import datetime as dt
import hashlib
import io
import itertools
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
    if (not isinstance(state, dict) or set(state) - {'turn'} != {'schema', 'pending', 'changes'}
            or state.get('turn', 'pending') not in ('pending', 'changes')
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
    return validate({'schema': 1, 'pending': held, 'changes': waiting,
                     'turn': state.get('turn', 'pending')})


def select(queue, active, limit):
    if not 1 <= limit <= 128 or len(active) > limit:
        raise ValueError('Invalid investigation batch size')
    held = [h for h in queue['pending'] if h not in active]
    waiting = [h for h in queue['changes'] if h not in active]
    free = limit - len(active)
    changes_first = queue.get('turn') == 'changes'
    reserve = min(len(waiting), max(1, free // 4)) if free > 1 or changes_first else 0
    if len(held) <= free and not changes_first:
        reserve = 0
    slots = min(len(held), free - reserve)
    first, second = held[:slots], waiting[:free - slots]
    return sorted(active) + (second + first if changes_first else first + second)


def batches(work, decisions, limit, size):
    """Mix both classes early. Never repeat a host within one run."""
    if not 1 <= size <= limit <= 128:
        raise ValueError('Invalid passive batch limits')
    if limit == 1:
        yield select(work, set(), 1)
        return
    preferred = {row['host'] for row in decisions['quarantine']
                 if row.get('action') == 'proxy' or row.get('reason') == 'new-direct'}
    held = work['pending']
    # Reserve half the hold slots for strict rotation even during continuous additions.
    urgent = [h for h in held if h in preferred]
    waiting = work['changes']
    # Use half the capacity for changes, lending idle slots to the other class.
    slots = min(len(held), max(limit // 2, limit - len(waiting)))
    priority = urgent[:slots // 2]
    chosen = set(priority)
    rotation = [h for h in held if h not in chosen]
    pending = interleave(priority, rotation[:slots - len(priority)])
    changes = waiting[:limit - slots]
    first, second = (changes, pending) if work['turn'] == 'changes' else (pending, changes)
    order = interleave(first, second)
    for start in range(0, len(order), size):
        yield order[start:start + size]


def interleave(first, second):
    order = []
    for index in range(max(len(first), len(second))):
        if index < len(first):
            order.append(first[index])
        if index < len(second):
            order.append(second[index])
    return order


def retryable(row):
    if 'error' in row:
        return True
    if row.get('status') != 'unresolved':
        return False
    answers = [a for resolver in row.get('dns', {}).values() for a in resolver.values()]
    return not answers or any(a.get('rcode') not in (0, 3) for a in answers)


def advance(queue, results):
    attempted = {h for h, row in results.items() if row.get('status') != 'deferred'}
    remaining = [h for h in queue['pending'] if h not in attempted]
    remaining.extend(h for h in queue['pending'] if h in attempted)
    changes = [h for h in queue['changes'] if h not in attempted]
    changes.extend(h for h in queue['changes'] if h in attempted and retryable(results[h]))
    # A timed-out batch may have started only the leading class.
    turn = queue.get('turn', 'pending')
    if attempted and remaining and changes:
        if not attempted.intersection(queue['changes']):
            turn = 'changes'
        else:
            turn = 'pending'
    return validate({'schema': 1, 'pending': remaining, 'changes': changes, 'turn': turn})


def archive_json(archive, name):
    if archive.namelist().count(name) != 1 or archive.getinfo(name).file_size > MAX_STATE:
        raise ValueError('Missing, ambiguous or oversized audit member: ' + name)
    return json.loads(archive.read(name))


def verified_archive(data, artifact):
    if (len(data) != artifact['size_in_bytes'] or len(data) > MAX_ARCHIVE or
            'sha256:' + hashlib.sha256(data).hexdigest() != artifact['digest']):
        raise ValueError('Audit archive integrity check failed')
    return zipfile.ZipFile(io.BytesIO(data))


def previous_queue(archive):
    if MEMBER in archive.namelist():
        return validate(archive_json(archive, MEMBER))
    old = archive_json(archive, 'update-review/observations.json')
    pending = {row['host'] for row in old['review']}
    waiting = set(old['deferred'])
    return validate({'schema': 1, 'pending': sorted(pending & waiting) + sorted(pending - waiting),
                     'changes': sorted(waiting - pending)})


def unpack(data, artifact):
    with verified_archive(data, artifact) as archive:
        return previous_queue(archive)


def api(endpoint):
    # Retry only the read. A malformed archive must never be treated as an empty queue.
    for attempt in range(3):
        try:
            return subprocess.check_output(['gh', 'api', endpoint], timeout=20)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def history(repository, branch, workflow, completed=False):
    if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', repository):
        raise ValueError('Invalid repository')
    root = f'repos/{repository}/actions'
    query = urllib.parse.urlencode({'branch': branch, 'status': 'completed' if completed else 'success', 'exclude_pull_requests': 'true',
                                    'per_page': 100})
    events = {'workflow_dispatch', 'workflow_run'} if workflow == 'investigate' else {
        'schedule', 'push', 'workflow_dispatch'}
    seen = set()
    for page in range(1, 11):
        data = json.loads(api(f'{root}/workflows/{workflow}.yml/runs?{query}&page={page}'))
        runs = data['workflow_runs']
        trusted = []
        for run in runs:
            if (run['head_branch'] != branch or run['event'] not in events
                    or (run.get('head_repository') or {}).get('full_name') != repository
                    or (not completed and run['conclusion'] != 'success')):
                continue
            if run['id'] in seen:
                raise ValueError('Overlapping workflow pages. Retry recovery.')
            seen.add(run['id'])
            trusted.append(run)
        yield from sorted(trusted, key=lambda r: (r['updated_at'], r['id']), reverse=True)
        total = data.get('total_count')
        if len(runs) < 100:
            if total is not None and page * 100 - 100 + len(runs) < total:
                raise ValueError('Incomplete workflow history')
            return
        if total is not None and page * 100 >= total:
            return
    raise ValueError('Workflow history exceeds searchable window')


def successful_runs(repository, branch, workflow):
    return history(repository, branch, workflow)


def download(repository, run, name):
    root = f'repos/{repository}/actions'
    run_id = int(run['id'])
    items = json.loads(api(f'{root}/runs/{run_id}/artifacts?name={name}'))['artifacts']
    if not items and name == 'investigation-evidence' and run['event'] == 'workflow_run':
        # A failed update triggers a successful workflow with just one skipped job.
        jobs = json.loads(api(f'{root}/runs/{run_id}/jobs'))['jobs']
        if jobs and all(job['conclusion'] == 'skipped' for job in jobs):
            return None
    if len(items) != 1:
        raise ValueError('Missing or ambiguous audit')
    artifact = items[0]
    if (artifact['expired'] or artifact['name'] != name or artifact['workflow_run']['id'] != run_id
            or not 0 < artifact['size_in_bytes'] <= MAX_ARCHIVE):
        raise ValueError('Unexpected or expired audit')
    return verified_archive(api(f"{root}/artifacts/{int(artifact['id'])}/zip"), artifact)


def update_key(run):
    return [int(run['id']), int(run['run_attempt'])]


def recover(repository, branch, manifest, output):
    updates = iter(successful_runs(repository, branch, 'update'))
    newest = next(updates, None)
    if newest is None:
        raise ValueError('No trusted successful update')
    prior = successful_runs(repository, branch, 'investigate')
    state, held_since, checkpoint = None, {}, None
    waiting_since = {}
    for previous in prior:
        evidence = download(repository, previous, 'investigation-evidence')
        if evidence is None:
            continue
        with evidence as archive:
            state = validate(archive_json(archive, 'queue.json'))
            saved = archive_json(archive, 'checkpoint.json')
            waiting_since = saved.get('waiting_since', {})
            if 'waiting_since' in saved and (not isinstance(waiting_since, dict)
                    or set(waiting_since) != set(state['changes'])):
                raise ValueError('Invalid investigation change timestamps')
            checkpoint, held_since = saved['update'], saved['held_since']
            for host in state['changes']:
                waiting_since.setdefault(host, previous['updated_at'])
            if (not isinstance(checkpoint, list) or len(checkpoint) != 2
                    or not all(type(k) is int and k > 0 for k in checkpoint)):
                raise ValueError('Invalid investigation checkpoint')
        break
    missed = []
    runs = [newest]
    if checkpoint is not None and update_key(newest) != checkpoint:
        for older in updates:
            runs.append(older)
            if update_key(older) == checkpoint:
                break
        else:
            raise ValueError('Investigation checkpoint outside available history')
    elif checkpoint is None:
        # Legacy bootstrap is lazy so it stops at the first verified queue.
        runs = itertools.chain(runs, updates)
    for run in runs:
        reached = update_key(run) == checkpoint
        if reached and missed:
            break
        with download(repository, run, 'updated-policy-audit') as archive:
            if checkpoint is None and MEMBER in archive.namelist():
                state = previous_queue(archive)
                if missed:
                    break
            plan = archive_json(archive, 'update-review/decisions.json')
            if not missed:
                audit = archive_json(archive, 'policy-audit.json')
                if (audit['config_sha256'] != manifest['config_sha256']
                        or plan['quarantine'] != manifest['quarantine']):
                    raise ValueError('Latest update does not match checkout')
                latest = dict(plan)
                if plan['held_ip']:
                    isolation = archive_json(archive, 'update-review/ip-isolation.json')
                    build.atomic_write(output / 'ip-isolation.json', build.json_bytes(isolation))
            if reached or (checkpoint is None and state is not None):
                # A manual repeat rotates outstanding work without re-enqueuing completed changes.
                latest['changes'] = []
                break
            missed.append((run['updated_at'], plan))
    if state is None:
        raise ValueError('No verified prior queue. Restore the last evidence archive before continuing.')
    for timestamp, plan in reversed(missed):
        if not set(plan['held_ip']) <= {'china4', 'china6'}:
            raise ValueError('Invalid IP isolation family')
        held_since = {key: held_since.get(key, timestamp) for key in plan['held_ip']}
        state = prepare(plan, state)
        waiting_since = {h: waiting_since.get(h, timestamp) for h in state['changes']}
    for family, start in held_since.items():
        age = dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(start.replace('Z', '+00:00'))
        level = 'warning' if age >= dt.timedelta(hours=72) else 'notice'
        print(f'::{level}::{family} retained the previous snapshot since {start}')
    saved = {'update': update_key(newest), 'held_since': held_since, 'waiting_since': waiting_since}
    if len(build.json_bytes(saved)) > MAX_STATE:
        raise ValueError('Checkpoint exceeds storage limit')
    for filename, data in [('queue', state), ('decisions', latest), ('checkpoint', saved)]:
        build.atomic_write(output / (filename + '.json'), build.json_bytes(data))
    print(f"Recovered {len(missed)} updates, {len(state['pending'])} held, {len(state['changes'])} changes")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', required=True)
    parser.add_argument('--branch', required=True)
    parser.add_argument('--report-dir', type=Path, required=True)
    args = parser.parse_args()
    recover(args.repository, args.branch, json.loads((build.ROOT / 'dist/manifest.json').read_bytes()),
            args.report_dir)
