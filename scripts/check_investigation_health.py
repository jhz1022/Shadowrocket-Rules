"""Read-only evidence health. Run independently from publication and subscription checks."""
import argparse
import datetime as dt
import json
import os

import investigation_queue as queue


def hours(now, value):
    when = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
    if when.tzinfo is None or when > now:
        raise ValueError('Invalid investigation time')
    return (now - when).total_seconds() / 3600


def assess(repository, branch, now):
    failures = 0
    for run in queue.history(repository, branch, 'investigate', completed=True):
        if run['conclusion'] == 'skipped':
            continue
        if run['conclusion'] != 'success':
            failures += 1
            continue
        evidence = queue.download(repository, run, 'investigation-evidence')
        if evidence is None:
            continue
        with evidence as archive:
            state = queue.validate(queue.archive_json(archive, 'queue.json'))
            checkpoint = queue.archive_json(archive, 'checkpoint.json')
        waiting = checkpoint.get('waiting_since')
        if waiting is None:
            print('::warning::Legacy checkpoint. Waiting age starts at migration.')
            waiting = dict.fromkeys(state['changes'], run['updated_at'])
        if set(waiting) != set(state['changes']):
            raise ValueError('Queue timestamps do not match outstanding changes')
        oldest = max((hours(now, start) for start in waiting.values()), default=0)
        age = hours(now, run['updated_at'])
        return {'saved_at': run['updated_at'], 'age_hours': age, 'consecutive_failures': failures,
                'pending': len(state['pending']), 'changes': len(waiting), 'oldest_hours': oldest}
    raise ValueError('No verified investigation checkpoint')


def alerts(report):
    reasons = []
    if report['age_hours'] >= 36:
        reasons.append('No investigation saved in 36 hours')
    if report['consecutive_failures'] >= 2:
        reasons.append('Repeated investigation failures')
    if report['oldest_hours'] >= 168:
        reasons.append('Outstanding changes waiting at least seven days')
    return reasons


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--branch', required=True)
    args = parser.parse_args()
    report = assess(os.environ['GITHUB_REPOSITORY'], args.branch, dt.datetime.now(dt.timezone.utc))
    print(json.dumps(report))
    for reason in alerts(report):
        print('::warning::' + reason)
    if report['oldest_hours'] >= 72:
        print('::warning::Review oldest queued changes and recent throughput')
    if alerts(report):
        raise SystemExit(1)
