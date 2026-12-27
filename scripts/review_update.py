"""Check the unfiltered upstream delta and effective candidate before changing dist."""
import json
from pathlib import Path
import shutil
import tempfile

import audit
import build
import check_source_quality as quality
from check_routing_contract import Policy, check
import quarantine
import update_guard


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
            if not result['update_guard']['passed']:
                details = ', '.join(
                    f"{v['metric']}={v['value']:.6g} (limit {v['limit']:.6g})"
                    for v in result['update_guard']['violations'])
                raise ValueError(f'{stage}: routing change budget exceeded: {details}. '
                                 f'See {stage}-audit.json in updated-policy-audit')
            return report

        raw = evaluate(files, 'raw')
        if any(b['type'] not in ('removed-but-still-direct', 'new-direct-conflict')
               for b in raw['blockers']):
            raise ValueError('Source integrity, conversion gap or incident check failed')
        current = quarantine.read(baseline)
        pending, decisions = quarantine.plan(current, raw, Policy(files['Shadowrocket.conf'].decode()),
                                             Policy(old), overrides)
        record('decisions.json', {'changes': decisions, 'quarantine': pending,
                                  'previous': baseline['config_sha256'], 'raw': raw['config_sha256']})
        if pending != current:
            files = regenerate(pending)
            final = evaluate(files, 'effective')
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
