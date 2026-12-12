"""Deterministic, restrictive decisions. Network observations never authorize DIRECT."""
import hashlib
import json

DIRECT = ('direct', 'enhanced', 'regional', 'apple_cn')


def checksum(rows):
    return hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def read(manifest):
    if manifest is None or ('quarantine' not in manifest and 'quarantine_sha256' not in manifest):
        return []
    rows = manifest['quarantine']
    if not isinstance(rows, list) or checksum(rows) != manifest['quarantine_sha256']:
        raise ValueError('Invalid quarantine checksum')
    seen = set()
    for row in rows:
        if (set(row) != {'action', 'kind', 'host', 'reason', 'source'}
                or row['kind'] not in ('DOMAIN', 'DOMAIN-SUFFIX')
                or row['action'] not in ('omit', 'proxy')
                or row['source'] not in (*DIRECT, 'proxy')
                or row['reason'] not in ('new-direct', 'removed-but-still-direct', 'new-direct-conflict')):
            raise ValueError('Invalid quarantine record')
        key = row['action'], row['kind'], row['host']
        if key in seen:
            raise ValueError('Duplicate quarantine record')
        seen.add(key)
    return rows


def intersection(one, other):
    """Both rules match the same witness. Return only their overlapping scope."""
    if one[0] == 'DOMAIN':
        return one
    if other[0] == 'DOMAIN':
        return other
    return max(one, other, key=lambda row: len(row[1]))


def direct_scope(policy, kind, host):
    if kind == 'DOMAIN':
        return policy.decide(host, lambda _: [])['policy'] == 'DIRECT'
    # Evaluate suffix coverage directly. A synthetic child may itself be listed.
    labels = host.split('.')
    matches = [policy.suffix[name] for i in range(len(labels))
               if (name := '.'.join(labels[i:])) in policy.suffix]
    return bool(matches) and min(matches)[1][2] == 'DIRECT'


def plan(previous, report, policy, old_policy, overrides):
    pending = {}
    decisions = []
    local_direct = {(group['type'], host) for group in overrides['direct_exceptions']
                    for host in group['domains']}
    local_proxy = {('DOMAIN', h) for h in overrides.get('proxy_exact', [])}
    local_proxy.update(('DOMAIN-SUFFIX', h) for h in overrides['proxy_suffix'])
    excluded = set(overrides.get('omit_ordinary_direct_suffixes', []))
    exact_only = set(overrides.get('exact_only_direct_hosts', []))

    def hold(action, scope, reason, source):
        kind, host = scope
        pending.setdefault((action, kind, host), dict(action=action, kind=kind, host=host,
                                                      reason=reason, source=source))

    for row in previous:
        scope = row['kind'], row['host']
        # An explicit reviewed rule can replace a hold. Unrelated revisions cannot.
        if scope in local_proxy or (row['action'] == 'omit' and scope in local_direct):
            continue
        hold(row['action'], scope, row['reason'], row['source'])

    for source, changes in report['source_changes'].items():
        for direction, rows in changes.items():
            for kind, host in rows:
                scope = kind, host
                action = 'follow-source'
                if direction == 'added' and source in DIRECT:
                    # Exact coverage of the root does not authorize a new suffix.
                    excluded_suffix = kind == 'DOMAIN-SUFFIX' and (
                        host in exact_only or (source in ('direct', 'enhanced') and host in excluded))
                    if scope in local_direct or excluded_suffix or not direct_scope(policy, kind, host):
                        action = 'existing-policy'
                    elif (direct_scope(old_policy, kind, host) and
                          (kind == 'DOMAIN' or direct_scope(old_policy, 'DOMAIN', host))):
                        action = 'already-direct'
                    else:
                        hold('omit', scope, 'new-direct', source)
                        action = 'omit'
                decisions.append(dict(source=source, change=direction, kind=kind, host=host, action=action))

    for finding in report['review_queue']:
        if finding['reviewed']:
            continue
        reason = finding['type']
        if reason == 'new-direct-conflict':
            for rows in finding['direct_evidence'].values():
                for direct in rows:
                    for proxy in finding['proxy_evidence']:
                        # An inherited overlap at a parent is not a new finding on that parent.
                        scope = intersection(direct, proxy)
                        if scope[1] == finding['host']:
                            hold('proxy', scope, reason, 'proxy')
        elif reason == 'removed-but-still-direct':
            for sample in finding['retained_samples']:
                for rows in sample['remaining_sources'].values():
                    for direct in rows:
                        scope = intersection(finding['removed'], direct)
                        # A broader surviving parent cannot be suppressed for its other children.
                        action = 'omit' if tuple(scope) == tuple(direct) else 'proxy'
                        hold(action, scope, reason, finding['source'])
        else:
            raise ValueError('Unknown source conflict')
    # A forced proxy already suppresses the same DIRECT scope in both source groups.
    for action, kind, host in list(pending):
        if action == 'proxy':
            pending.pop(('omit', kind, host), None)
    return [pending[key] for key in sorted(pending)], decisions
