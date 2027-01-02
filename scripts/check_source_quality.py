#!/usr/bin/env python3
"""Review cross-source changes and explicit conversion gaps, without changing routes.

Source agreement is not independent corroboration. Decisions below are domain-only
with no DNS answers; representative regex examples do not establish equivalence.
"""
import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
import datetime
import hashlib
import json
import os
from pathlib import Path
import sys

import audit_sources
import build
from check_routing_contract import Policy, check_policy
import quarantine
from quarantine import DIRECT


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


class Index:
    def __init__(self, rows):
        self.exact = {h for k, h in rows if k == 'DOMAIN'}
        self.suffix = {h for k, h in rows if k == 'DOMAIN-SUFFIX'}

    def hits(self, host):
        labels = host.split('.')
        found = [('DOMAIN', host)] if host in self.exact else []
        found += [('DOMAIN-SUFFIX', h) for i in range(len(labels))
                  if (h := '.'.join(labels[i:])) in self.suffix]
        return sorted(found)

    def covers(self, row):
        kind, host = row
        return any(k == 'DOMAIN-SUFFIX' or kind == 'DOMAIN' for k, _ in self.hits(host))


def evidence(indexes, host):
    return {name: hits for name, index in indexes.items() if (hits := index.hits(host))}


def decision(policy, host):
    return policy.decide(host, lambda _: [])


def conflicts(raw, policy):
    direct = {name: Index(raw[name]) for name in DIRECT}
    proxy = Index(raw['proxy'])
    # Checking every rule boundary finds exact/suffix and parent/child overlaps.
    hosts = {h for name in (*DIRECT, 'proxy') for _, h in raw[name]}
    result = []
    for host in sorted(hosts):
        p = proxy.hits(host)
        d = evidence(direct, host) if p else {}
        if d:
            result.append({'host': host, 'direct_evidence': d, 'proxy_evidence': p,
                           **decision(policy, host)})
    return result


def filtered_suffix_additions(row, changes, exact_only, policy, old_policy):
    """Prove that only already excluded suffixes changed at a reviewed exact host."""
    host = row['host']
    if host not in exact_only or row['rule'] != f'DOMAIN,{host},DIRECT':
        return {}
    if decision(old_policy, host)['rule'] != row['rule']:
        return {}
    # A newly listed child can be absent from old_conflicts even though an
    # inherited proxy suffix already matched it. Compare the actual deltas.
    if Index(changes['proxy']['added'] + changes['proxy']['removed']).hits(host):
        return {}
    filtered = {}
    for name in DIRECT:
        if Index(changes[name]['removed']).hits(host):
            return {}
        additions = Index(changes[name]['added']).hits(host)
        for kind, suffix in additions:
            if kind != 'DOMAIN-SUFFIX' or suffix not in exact_only:
                return {}
            if quarantine.direct_scope(policy, kind, suffix) or quarantine.direct_scope(old_policy, kind, suffix):
                return {}
        if additions:
            filtered[name] = additions
    return filtered


def transition_review(raw, old, policy, old_policy, exact_only=frozenset()):
    current_conflicts = conflicts(raw, policy)
    old_conflicts = {r['host']: r for r in conflicts(old, old_policy)}
    findings, changes = [], {}
    indexes = {name: Index(raw[name]) for name in DIRECT}
    known_hosts = {h for name in DIRECT for _, h in raw[name]} | set(policy.exact) | set(policy.suffix)
    reversed_hosts = sorted('.'.join(reversed(h.split('.'))) for h in known_hosts)
    for name in (*DIRECT, 'proxy'):
        added, removed = raw[name] - old[name], old[name] - raw[name]
        changes[name] = {'added': sorted(added), 'removed': sorted(removed)}
        if name not in DIRECT:
            continue
        for row in sorted(removed):
            # Suffix compression / equivalent representation is not a withdrawal.
            if indexes[name].covers(row):
                continue
            host = row[1]
            probes = [host] + (['sr-review-subdomain.' + host] if row[0] == 'DOMAIN-SUFFIX' else [])
            if row[0] == 'DOMAIN-SUFFIX':
                prefix = '.'.join(reversed(host.split('.'))) + '.'
                probes += ['.'.join(reversed(h.split('.'))) for h in
                           reversed_hosts[bisect_left(reversed_hosts, prefix):bisect_left(reversed_hosts, prefix + '~')]]
            retained = [{'host': h, 'remaining_sources': evidence(indexes, h), **decision(policy, h)}
                        for h in probes if decision(policy, h)['policy'] == 'DIRECT']
            if retained:
                findings.append({'type': 'removed-but-still-direct', 'source': name,
                                 'removed': row, 'retained_samples': retained,
                                 'interpretation': 'Removal intent unknown; review reclassification, refactoring or cross-source lag.'})
    for row in current_conflicts:
        previous = old_conflicts.get(row['host'])
        if row['policy'] == 'DIRECT' and (previous is None or previous['policy'] != 'DIRECT'
                or digest(row['direct_evidence']) != digest(previous['direct_evidence'])
                or digest(row['proxy_evidence']) != digest(previous['proxy_evidence'])):
            filtered = filtered_suffix_additions(row, changes, exact_only, policy, old_policy)
            if filtered:
                row['filtered_suffix_additions'] = filtered
                continue
            findings.append({'type': 'new-direct-conflict', **row})
    return current_conflicts, changes, findings


def mirror_review(reviews, previous, candidate, today):
    for review in reviews:
        if (review.get('reason') and review.get('evidence')
                and datetime.date.fromisoformat(review['expires']) >= today
                and review['previous_sources_sha256'] == digest(previous['sources'])
                and review['candidate_sources_sha256'] == digest(candidate['sources'])):
            return review
    return None


def reconcile_mirror_transition(old, raw, old_policy, changes, findings, local_exact, review):
    """Match a recorded exporter transition without changing either input or routing."""
    mirrors = (old['enhanced'] - raw['enhanced']) & old['regional'] & raw['regional']
    shared_proxy = Index(old['proxy'] & raw['proxy'])
    redundant = {r for r in old['proxy'] - raw['proxy'] if shared_proxy.covers(r)}
    proof = digest({'mirrors': sorted(mirrors), 'redundant': sorted(redundant)})
    if proof != review['redundancy_sha256']:
        return findings, []

    # Removing a mirrored parent from the flattened list can expose previously
    # compressed child rows. The original parent must still cover each child.
    parents = Index(mirrors)
    children = {r for r in changes['enhanced']['added'] if parents.covers(r)}
    # A regional exact addition can only corroborate a separately reviewed
    # local exact rule. It cannot establish a new DIRECT route.
    confirmed = {r for r in changes['regional']['added']
                 if r[0] == 'DOMAIN' and r[1] in local_exact and r[1] in review['confirmed_regional_hosts']}
    eligible = {('enhanced', 'removed'): mirrors, ('enhanced', 'added'): children,
                ('proxy', 'removed'): redundant, ('regional', 'added'): confirmed}
    verified = Index(mirrors | children | redundant | confirmed)
    other_changes = Index({row for name, delta in changes.items() for direction, rows in delta.items()
                           for row in rows if row not in eligible.get((name, direction), ())})

    def unchanged(sample):
        host = sample['host']
        return (bool(verified.hits(host)) and not other_changes.hits(host)
                and decision(old_policy, host)['rule'] == sample['rule'])

    remaining, equivalent = [], []
    for finding in findings:
        if finding['type'] == 'removed-but-still-direct':
            matches = (finding['source'] == 'enhanced' and finding['removed'] in mirrors
                       and all(unchanged(s) for s in finding['retained_samples']))
        elif finding['type'] == 'new-direct-conflict':
            matches = unchanged(finding)
        else:
            matches = False
        if matches:
            equivalent.append(finding)
        else:
            remaining.append(finding)
    return remaining, equivalent


# Only these reviewed, anchored patterns imply the stated suffix. Never
# evaluate regexes obtained from an upstream source.
REVIEWED_TAILS = {
    r'regexp:^cdn\d-epicgames-\d+\.file\.myqcloud\.com$': 'file.myqcloud.com',
    r'regexp:^epicgames-download\d-\d+\.file\.myqcloud\.com$': 'file.myqcloud.com',
    r'regexp:^.+-mihayo\.akamaized\.net$': 'akamaized.net',
    r'regexp:^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.googlevideo\.com$': 'googlevideo.com',
    r'regexp:^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.xn--ngstr-lra8j\.com$': 'xn--ngstr-lra8j.com',
}


def suffix_decision(policy, host):
    """Inherited action for descendants, independently of exact apex matches."""
    labels = host.split('.')
    matches = [policy.suffix[suffix] for i in range(len(labels))
               if (suffix := '.'.join(labels[i:])) in policy.suffix]
    return min(matches) if matches else None


def private_entries(data):
    """Inventory PRIVATE hosting boundaries. Exact apex rules cannot authorize tenants."""
    lines = data.decode('utf-8-sig').splitlines()
    markers = ('// ===BEGIN PRIVATE DOMAINS===', '// ===END PRIVATE DOMAINS===')
    if any(lines.count(marker) != 1 for marker in markers):
        raise ValueError('Invalid PRIVATE suffix section')
    start, end = map(lines.index, markers)
    entries = set()
    for line in lines[start + 1:end]:
        token = line.partition('//')[0].strip()
        if not token:
            continue
        prefix = next((p for p in ('!', '*.') if token.startswith(p)), '')
        host = audit_sources.hostname(token[len(prefix):])
        key = prefix + host
        if key in entries:
            raise ValueError('Duplicate PRIVATE suffix')
        entries.add(key)
    if not entries:
        raise ValueError('Empty or reversed PRIVATE suffix section')
    return entries


def tenant_boundary(host, entries):
    """Find the nearest PRIVATE boundary, including the label consumed by a wildcard."""
    current = host
    while current:
        if current in entries:
            return current
        parent = current.partition('.')[2]
        wildcard = '*.' + parent
        if wildcard in entries and '!' + current not in entries:
            return wildcard
        current = parent
    return None


def shared_inventory(data, policy, previous=None):
    entries = private_entries(data)
    # Probe every inherited scope in either version. Dropping a PROXY child
    # under an unchanged DIRECT parent can reopen that child without adding a rule.
    scopes = {key: key.removeprefix('*.') for key in entries if not key.startswith('!')}
    boundaries = {}
    for host in policy.suffix.keys() | (previous.suffix.keys() if previous else set()):
        if host in scopes:
            continue
        boundary = tenant_boundary(host, entries)
        if boundary:
            scopes[host] = host
            boundaries[host] = boundary
    coverage, tenants, increased = {}, {}, {}
    for key, host in scopes.items():
        winner = suffix_decision(policy, host)
        if not winner or winner[1][2] != 'DIRECT':
            continue
        grant = winner[1][1]
        if key in boundaries:
            if grant == host:
                tenants[key] = boundaries[key]
        else:
            coverage[key] = grant
        if previous is not None:
            prior = suffix_decision(previous, host)
            if not prior or prior[1][2] != 'DIRECT':
                increased[key] = grant
    return tuple(dict(sorted(rows.items())) for rows in (coverage, tenants, increased))


def shared_direct(data, policy):
    coverage, tenants, _ = shared_inventory(data, policy)
    return {**coverage, **{h: h for h in tenants}}


def gap_scope(pattern, policy):
    tail = REVIEWED_TAILS.get(pattern)
    if tail is None:
        return {'status':'unproven'}
    winner = suffix_decision(policy, tail)
    if not winner:
        return {'status':'unproven', 'tail':tail}
    index, rule = winner
    # Require uniform coverage of the entire subtree. Even one earlier
    # opposite exception prevents a proof, regardless of sample results.
    for row in policy.rows[:index]:
        if (row[0] in ('DOMAIN', 'DOMAIN-SUFFIX') and row[2] != rule[2]
                and row[1].endswith('.' + tail)):
            return {'status':'mixed-subtree', 'tail':tail, 'exception':','.join(row)}
    return {'status':'covered-direct' if rule[2] == 'DIRECT' else 'proxy-subtree',
            'tail':tail, 'rule':','.join(rule)}


def domain_scope(policy, host):
    result = decision(policy, host)
    return 'IP_STAGE' if result['routing_dns_requested'] else result['policy']


def quarantine_scopes(policy, pending):
    rows = []
    for item in pending:
        host = item['host']
        winner = suffix_decision(policy, host)
        rows.append({**item, 'apex':domain_scope(policy, host),
                     'inherited':winner[1][2] if winner else 'IP_STAGE'})
    return rows


def gap_review(specs, inputs, manifest, reviews, policy):
    actual = defaultdict(list)
    for spec in specs['sources']:
        if spec['id'] not in DIRECT:
            continue
        _, stats = build.parse_source(inputs[spec['id']], spec)
        omitted = stats['omitted_direct_regex']
        if omitted != manifest['sources'][spec['id']]['omitted_direct_regex']:
            raise ValueError('Gap manifest differs from verified source: ' + spec['id'])
        for pattern in omitted:
            actual[pattern].append(spec['id'])
    if reviews.get('schema') != 1:
        raise ValueError('Invalid gap review schema')
    reviewed = {}
    for entry in reviews['entries']:
        pattern = entry['pattern']
        if pattern in reviewed or not entry.get('reason') or not entry.get('evidence') or not entry.get('samples'):
            raise ValueError('Missing or duplicate gap review evidence')
        if entry.get('disposition') != 'omit-with-visible-gap':
            raise ValueError('Unsupported gap disposition')
        reviewed[pattern] = entry
    rows, blockers = [], []
    for pattern, sources in sorted(actual.items()):
        entry = reviewed.get(pattern)
        row = {'pattern': pattern, 'sources': sorted(sources), 'reviewed': entry is not None,
               'coverage': 'UNKNOWN: samples are not a proof of regex-language coverage', 'samples': []}
        row['subtree'] = gap_scope(pattern, policy)
        if row['subtree']['status'] == 'covered-direct':
            row['coverage'] = 'DIRECT: every member is under a uniformly direct domain suffix'
        elif row['subtree']['status'] == 'proxy-subtree':
            row['coverage'] = 'PROXY: every member is under a uniformly proxied domain suffix'
        if entry:
            row.update(reason=entry['reason'], evidence=entry['evidence'])
            for sample in entry['samples']:
                result = decision(policy, sample['host'])
                passed = result['policy'] == sample['policy']
                row['samples'].append({**sample, 'actual': result, 'passed': passed})
                if not passed:
                    blockers.append({'type': 'gap-sample-regression', 'pattern': pattern, 'host': sample['host']})
        else:
            blockers.append({'type': 'unreviewed-conversion-gap', 'pattern': pattern})
        rows.append(row)
    return rows, blockers, sorted(set(reviewed) - set(actual))


def incident_review(root, text, policy=None):
    policy = policy or Policy(text)
    entries = json.loads((root / 'tests/incidents.json').read_text())
    cases = json.loads((root / 'tests/routing_cases.json').read_text())
    by_id = {c['id']: c for c in cases}
    if len(by_id) != len(cases):
        raise ValueError('Duplicate routing case ID')
    seen, rows = set(), []
    for incident in entries:
        if incident['id'] in seen or any(not incident.get(k) for k in ('problem', 'evidence', 'case_ids', 'validation_scope')):
            raise ValueError('Incomplete incident record')
        seen.add(incident['id'])
        for link in incident['evidence']:
            path = (root / link).resolve()
            if not path.is_relative_to(root.resolve()) or not path.is_file():
                raise ValueError('Missing local incident evidence')
        result = check_policy(policy, [by_id[i] for i in incident['case_ids']])
        rows.append({**incident, 'failures': result['failures'], 'results': result['results']})
    if not rows:
        raise ValueError('Empty incident registry')
    return rows


def apply_approvals(findings, approval_file, baseline, candidate, today=None):
    if approval_file.get('schema') != 1:
        raise ValueError('Invalid source review schema')
    today = today or datetime.datetime.now(datetime.timezone.utc).date()
    approvals, seen = {}, set()
    for item in approval_file['approvals']:
        ident = item['id']
        if ident in seen or not item.get('reason') or not item.get('evidence'):
            raise ValueError('Invalid review approval')
        seen.add(ident)
        expires = datetime.date.fromisoformat(item['expires'])
        if expires >= today:
            approvals[ident] = item
    blockers = []
    for finding in findings:
        finding['id'] = digest({'finding': finding, 'previous': baseline, 'candidate': candidate})
        finding['reviewed'] = finding['id'] in approvals
        if finding['reviewed']:
            finding['review'] = approvals[finding['id']]
        else:
            blockers.append({'type': finding['type'], 'id': finding['id']})
    return blockers


def verify_source_migration(old, new, approvals):
    if old == new:
        return
    for review in approvals.get('source_migrations', []):
        if (review.get('previous_spec_sha256') == digest(old)
                and review.get('candidate_spec_sha256') == digest(new)
                and review.get('reason') and review.get('evidence')):
            return
    raise ValueError('Source specification changed: review migration separately')


def assess(root, previous=None):
    root = Path(root)
    specs = json.loads((root / 'sources/sources.json').read_text())
    text = (root / 'dist/Shadowrocket.conf').read_text()
    manifest = json.loads((root / 'dist/manifest.json').read_text())
    pending = quarantine.read(manifest)
    if build.sha(text.encode()) != manifest['config_sha256']:
        raise ValueError('Candidate configuration checksum mismatch')
    inputs, _ = build.offline_inputs(root / 'dist', specs)
    raw, policy = audit_sources.read_sources(root, specs), Policy(text)
    gaps, blockers, stale_gaps = gap_review(specs, inputs, manifest,
        json.loads((root / 'config/coverage-review.json').read_text()), policy)
    incidents = incident_review(root, text, policy)
    blockers += [{'type': 'incident-regression', 'id': r['id']} for r in incidents if r['failures']]
    approval_file = json.loads((root / 'config/source-reviews.json').read_text())
    old_policy = None
    equivalent = []
    findings, changes, baseline = [], {}, None
    if previous is not None:
        previous = Path(previous)
        old_specs = json.loads((previous / 'sources/sources.json').read_text())
        verify_source_migration(old_specs, specs, approval_file)
        old_text = (previous / 'dist/Shadowrocket.conf').read_text()
        old_manifest = json.loads((previous / 'dist/manifest.json').read_text())
        if build.sha(old_text.encode()) != old_manifest['config_sha256']:
            raise ValueError('Previous configuration checksum mismatch')
        baseline = digest(old_manifest)
        overrides = json.loads((root / 'config/overrides.json').read_text())
        exact_only = set()
        same_policy = (old_manifest['overrides_sha256'] == manifest['overrides_sha256']
                       == build.sha(build.json_bytes(overrides)))
        if same_policy:
            reviewed, _ = build.reviewed_rules(overrides)
            exact_only.update(overrides.get('exact_only_direct_hosts', []))
        old = audit_sources.read_sources(previous, old_specs)
        old_policy = Policy(old_text)
        rows, changes, findings = transition_review(raw, old, policy, old_policy, exact_only)
        if same_policy and old_specs == specs:
            review = mirror_review(approval_file.get('mirror_transitions', []), old_manifest, manifest,
                                   datetime.datetime.now(datetime.timezone.utc).date())
            if review:
                local_exact = {r.value for r in reviewed['direct_exceptions'] if r.kind == 'DOMAIN'}
                findings, equivalent = reconcile_mirror_transition(
                    old, raw, old_policy, changes, findings, local_exact, review)
    else:
        rows = conflicts(raw, policy)
    shared, tenants, increased = shared_inventory(inputs['registry'], policy, old_policy)
    blockers.extend({'type': 'new-shared-hosting-direct', 'host': k, 'suffix': v}
                    for k, v in increased.items())
    blockers += apply_approvals(findings, approval_file, baseline, digest(manifest))
    scopes = quarantine_scopes(policy, pending)
    for row in rows:
        row['domain_stage'] = 'IP_STAGE' if row['routing_dns_requested'] else row['policy']
    overrides = json.loads((root / 'config/overrides.json').read_text())
    for host in overrides.get('exact_only_direct_hosts', []):
        winner = suffix_decision(policy, host)
        if winner and winner[1][2] == 'DIRECT':
            blockers.append({'type':'exact-only-scope-widened', 'host':host,
                             'rule':','.join(winner[1])})
    return {'schema': 1, 'passed': not blockers, 'baseline_present': previous is not None,
            'config_sha256': manifest['config_sha256'], 'source_provenance': manifest['sources'],
            'source_relationship': 'direct/regional derive from v2fly; Loyalsoldier also builds on v2fly. Source count is NOT independent votes.',
            'shared_hosting_direct': shared, 'shared_hosting_tenant_suffixes': tenants,
            'new_shared_hosting_direct': increased,
            'current_conflicts': rows, 'source_changes': changes, 'review_queue': findings,
            'equivalent_source_changes': equivalent,
            'quarantine': pending, 'quarantine_scopes': scopes,
            'overlap_outcomes': dict(sorted(Counter(x['domain_stage'] for x in rows).items())),
            'quarantine_outcomes': dict(sorted(Counter(
                x['apex'] + ' / ' + x['inherited'] for x in scopes).items())),
            'regex_subtrees': dict(sorted(Counter(x['subtree']['status'] for x in gaps).items())),
            'conversion_gaps': gaps, 'inactive_gap_reviews': stale_gaps,
            'incidents': incidents, 'blockers': blockers,
            'scope': __doc__}


def summary(report):
    lines = ['## Source collection quality', '',
             '**PASS**' if report['passed'] else '**BLOCKED — publication must keep the previous release.**', '']
    if 'error' in report:
        lines.append('Evidence validation failed; inspect source-quality.json for the error.')
    else:
        lines += ['| Check | Result |', '| --- | --- |',
                  f"| Previous snapshots compared | {report['baseline_present']} |",
                  f"| Current overlapping domain boundaries (inventory, not confirmed errors) | {len(report['current_conflicts'])} |",
                  f"| PRIVATE boundaries / tenant suffixes / newly direct scopes | {len(report['shared_hosting_direct'])} / {len(report['shared_hosting_tenant_suffixes'])} / {len(report['new_shared_hosting_direct'])} |",
                  f"| Overlap outcomes | {report['overlap_outcomes']} |",
                  f"| Holds by apex / inherited decision | {report['quarantine_outcomes']} |",
                  f"| Regex subtree analysis | {report['regex_subtrees']} |",
                  f"| Changes requiring review | {len(report['review_queue'])} |",
                  f"| Verified exporter transition findings | {len(report['equivalent_source_changes'])} |",
                  f"| Quarantined rules awaiting review | {len(report['quarantine'])} |",
                  f"| Untranslated patterns (see subtree analysis) | {len(report['conversion_gaps'])} |",
                  f"| Tracked real-world regressions | {len(report['incidents'])} |",
                  f"| Blocking findings | {len(report['blockers'])} |", '',
                  'Related upstream projects are not independent votes. Domain decisions here use no DNS answers.', '',
                  'Complete source additions/removals, matching rules, review IDs and gap samples are in source-quality.json.']
    return '\n'.join(lines) + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=build.ROOT)
    parser.add_argument('--previous-root', type=Path)
    parser.add_argument('--require-baseline', action='store_true')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.require_baseline and not args.previous_root:
            raise ValueError('Automatic publication requires previous source snapshots')
        report = assess(args.root, args.previous_root)
    except (ValueError, KeyError, TypeError, OSError, build.BuildError) as exc:
        report = {'passed': False, 'error': str(exc)}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    markdown = summary(report)
    args.output.with_suffix('.md').write_text(markdown)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as stream:
            stream.write(markdown)
    print(json.dumps({k: report[k] for k in ('passed', 'baseline_present', 'blockers', 'error') if k in report}))
    return int(not report['passed'])


if __name__ == '__main__':
    sys.exit(main())
