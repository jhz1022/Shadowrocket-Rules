"""Check the unfiltered upstream delta and effective candidate before changing dist."""
import ipaddress
import json
import os
from pathlib import Path
import shutil
import tempfile

import audit
import build
import check_source_quality as quality
from check_routing_contract import Policy, check
import quarantine
import update_guard


def blocked_families(guard, stage):
    if guard['passed']:
        return []
    allowed = {f'{family}_{direction}_ratio': family for family in ('china4', 'china6')
               for direction in ('added', 'removed')}
    violations = guard['violations']
    if stage == 'raw' and violations and all(v['metric'] in allowed for v in violations):
        return sorted({allowed[v['metric']] for v in violations})
    details = ', '.join(f"{v['metric']}={v['value']:.6g} (limit {v['limit']:.6g})"
                        for v in violations)
    raise ValueError(f'{stage}: routing change budget exceeded: {details}. '
                     f'See {stage}-audit.json in updated-policy-audit')


def prefix_changes(before, after, delta):
    """Sweep disjoint interval endpoints. Ignore mere splits and merges."""
    edges = {}
    for mask, data in ((1, before), (2, after)):
        networks = (ipaddress.ip_network(s) for s in data.decode('utf-8-sig').splitlines()
                    if s.strip() and not s.startswith('#'))
        for net in ipaddress.collapse_addresses(networks):
            for point in (int(net.network_address), int(net.broadcast_address) + 1):
                edges[point] = edges.get(point, 0) ^ mask
    result = {'added': [], 'removed': []}
    start = state = 0
    for end, mask in sorted(edges.items()):
        if not mask:
            continue
        if state in (1, 2):
            key = 'added' if state == 2 else 'removed'
            result[key].extend(ipaddress.summarize_address_range(
                ipaddress.ip_address(start), ipaddress.ip_address(end - 1)))
        start, state = end, state ^ mask
    for key, nets in result.items():
        if sum(n.num_addresses for n in nets) != delta[key + '_addresses']:
            raise ValueError('IP snapshot difference disagrees with policy audit')
        result[key] = [str(n) for n in sorted(nets, key=lambda n: n.prefixlen)]
    return result


def verify_isolation(held, baseline, files, raw, effective):
    sources = json.loads(files['manifest.json'])['sources']
    for family in ('china4', 'china6'):
        change = effective['ip_policy_changes'][family]
        if family in held:
            if (sources[family] != baseline['sources'][family] or
                    change['added_addresses'] or change['removed_addresses']):
                raise ValueError(f'{family}: isolated family differs from published snapshot')
        elif change != raw['ip_policy_changes'][family]:
            raise ValueError(f'{family}: unrelated IP delta changed during isolation')


def review(root, previous_dist, files, regenerate, report_dir):
    def record(name, data):
        if report_dir:
            build.atomic_write(report_dir / name, build.json_bytes(data))

    with tempfile.TemporaryDirectory() as work:
        candidate = Path(work)
        previous = candidate / 'previous'
        shutil.copytree(previous_dist, previous / 'dist')
        for folder in ('sources', 'config', 'docs', 'tests'):
            shutil.copytree(root / folder, candidate / folder)
        shutil.copytree(root / 'sources', previous / 'sources')
        old = (previous / 'dist/Shadowrocket.conf').read_text()
        baseline = json.loads((previous / 'dist/manifest.json').read_text())
        config = json.loads((root / 'sources/sources.json').read_text())
        if baseline['sources_spec_sha256'] != build.sha(build.json_bytes(config)):
            raise ValueError('Automatic update requires a reviewed source migration first')
        limits = json.loads((root / 'config/update-policy.json').read_text())
        reviews = json.loads((root / 'config/source-reviews.json').read_text())
        overrides = json.loads((root / 'config/overrides.json').read_text())

        def evaluate(snapshot, stage):
            for name, data in snapshot.items():
                build.atomic_write(candidate / 'dist' / name, data)
            report = quality.assess(candidate, previous)
            record(stage + '-sources.json', report)
            result = audit.audit(candidate, previous=old)
            result['update_guard'] = update_guard.assess(result, limits, reviews)
            record(stage + '-audit.json', result)
            return report, result, blocked_families(result['update_guard'], stage)

        raw, original, held = evaluate(files, 'raw')
        if any(b['type'] not in ('removed-but-still-direct', 'new-direct-conflict',
                                  'new-shared-hosting-direct')
               for b in raw['blockers']):
            raise ValueError('Source integrity, conversion gap or incident check failed')
        current = quarantine.read(baseline)
        if held:
            isolation = {}
            for family in held:
                name = f'inputs/{family}.txt'
                delta = original['ip_policy_changes'][family]
                isolation[family] = {'published': baseline['sources'][family],
                                     'rejected': raw['source_provenance'][family],
                                     'delta': delta, 'prefixes': prefix_changes(
                                         (previous_dist / name).read_bytes(), files[name], delta)}
            record('ip-isolation.json', isolation)
            for v in original['update_guard']['violations']:
                message = (f"IP snapshot held: {v['metric']}={v['value']:.6g} "
                           f"(limit {v['limit']:.6g}). Review ip-isolation.json.")
                print('::warning::' + message)
                if os.environ.get('GITHUB_STEP_SUMMARY'):
                    with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as summary:
                        summary.write('- ' + message + '\n')
        pending, decisions = quarantine.plan(current, raw, Policy(files['Shadowrocket.conf'].decode()),
                                             Policy(old), overrides)
        record('decisions.json', {'changes': decisions, 'quarantine': pending, 'held_ip': held,
                                  'previous': baseline['config_sha256'], 'raw': raw['config_sha256']})
        if pending != current or held:
            files = regenerate(pending, held)
            final, effective, _ = evaluate(files, 'effective')
            verify_isolation(held, baseline, files, original, effective)
        else:
            final = raw
        if not final['passed']:
            raise ValueError('Unresolved source conflicts after isolation: ' + str(final['blockers'][:5]))
        routes = check(files['Shadowrocket.conf'].decode(), json.loads((root / 'tests/routing_cases.json').read_text()))
        if routes['failures']:
            record('failed-routes.json', routes)
            raise ValueError('Effective routing contract failed')
        changed = any(delta['added'] or delta['removed'] for delta in raw['source_changes'].values())
        print(f"REVIEW: {len(decisions)} source changes, {len(pending)} quarantined, no remaining blockers")
        return files, changed
