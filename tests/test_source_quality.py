import datetime
import json
from pathlib import Path
import subprocess
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_source_quality as q
from check_routing_contract import Policy


def raw(**values):
    return {k: set(values.get(k, [])) for k in (*q.DIRECT, 'proxy')}


def policy(*rules):
    return Policy('[Rule]\n' + '\n'.join(rules) + '\nFINAL,PROXY\n')


class SourceQualityTests(unittest.TestCase):
    def test_source_migration_requires_both_exact_specifications(self):
        old, new = {'path': 'china.txt'}, {'path': 'china-rir.txt'}
        review = {'source_migrations': [{
            'previous_spec_sha256': q.digest(old),
            'candidate_spec_sha256': q.digest(new),
            'reason': 'Preserve the deployed RIR fallback',
            'evidence': ['upstream migration record']
        }]}
        q.verify_source_migration(old, new, review)
        q.verify_source_migration(old, old, {})
        for before, after, approvals in [
                (old, new, {}), (new, old, review),
                (old, {'path': 'other.txt'}, review),
                ({'path': 'unexpected.txt'}, new, review)]:
            with self.assertRaisesRegex(ValueError, 'review migration'):
                q.verify_source_migration(before, after, approvals)

    def test_removed_parent_cannot_hide_surviving_exact_child(self):
        before = raw(direct=[('DOMAIN-SUFFIX', 'example.org')],
                     enhanced=[('DOMAIN', 'cdn.example.org')])
        after = raw(enhanced=[('DOMAIN', 'cdn.example.org')])
        rows, changes, findings = q.transition_review(after, before,
            policy('DOMAIN,cdn.example.org,DIRECT'), policy('DOMAIN-SUFFIX,example.org,DIRECT'))
        self.assertEqual(changes['direct']['removed'], [('DOMAIN-SUFFIX', 'example.org')])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]['type'], 'removed-but-still-direct')
        retained = findings[0]['retained_samples']
        self.assertEqual([r['host'] for r in retained], ['cdn.example.org'])
        self.assertIn('enhanced', retained[0]['remaining_sources'])

    def test_removal_reclassified_proxy_needs_no_direct_exception_review(self):
        before = raw(direct=[('DOMAIN', 'example.org')])
        after = raw(proxy=[('DOMAIN-SUFFIX', 'example.org')])
        self.assertEqual(q.transition_review(after, before, policy(), policy())[2], [])

    def test_equivalent_suffix_consolidation_is_not_a_withdrawal(self):
        before = raw(direct=[('DOMAIN', 'a.example.org')])
        after = raw(direct=[('DOMAIN-SUFFIX', 'example.org')])
        self.assertEqual(q.transition_review(after, before,
            policy('DOMAIN-SUFFIX,example.org,DIRECT'), policy())[2], [])

    def test_new_overlap_detects_both_parent_directions_and_protected_routes(self):
        for direct, proxy, host in [
            (('DOMAIN', 'cn.example.org'), ('DOMAIN-SUFFIX', 'example.org'), 'cn.example.org'),
            (('DOMAIN-SUFFIX', 'example.org'), ('DOMAIN', 'cn.example.org'), 'cn.example.org')]:
            with self.subTest(direct=direct):
                after = raw(direct=[direct], proxy=[proxy])
                p = policy(','.join((*direct, 'DIRECT')))
                findings = q.transition_review(after, raw(), p, policy())[2]
                self.assertEqual(findings[0]['host'], host)
                self.assertEqual(findings[0]['type'], 'new-direct-conflict')
                self.assertEqual(q.transition_review(after, after, p, p)[2], [])
                self.assertEqual(q.transition_review(after, raw(), policy(), policy())[2], [])

    def test_review_is_bound_to_both_snapshots_and_expires(self):
        finding = {'type': 'new-direct-conflict', 'host': 'example.org'}
        empty = {'schema': 1, 'approvals': []}
        first = q.apply_approvals([dict(finding)], empty, 'old', 'new')
        approvals = {'schema': 1, 'approvals': [{'id': first[0]['id'], 'reason': 'confirmed regional service',
            'evidence': ['https://example.org/docs'], 'expires': '2026-11-03'}]}
        today = datetime.date(2026, 11, 2)
        self.assertEqual(q.apply_approvals([dict(finding)], approvals, 'old', 'new', today), [])
        for old, new, date in [('other', 'new', today), ('old', 'other', today),
                               ('old', 'new', datetime.date(2026, 11, 4))]:
            self.assertTrue(q.apply_approvals([dict(finding)], approvals, old, new, date))

    def test_filtered_regional_suffix_keeps_reviewed_exact_hosts_and_raw_evidence(self):
        parent = ('DOMAIN-SUFFIX', 'vendor.example')
        suffix = ('DOMAIN-SUFFIX', 'zh.vendor.example')
        cdn = ('DOMAIN', 'cdn.zh.vendor.example')
        before = raw(enhanced=[parent, cdn], proxy=[parent])
        after = raw(enhanced=[parent, cdn], regional=[suffix], proxy=[parent])
        rules = policy('DOMAIN,zh.vendor.example,DIRECT', 'DOMAIN,cdn.zh.vendor.example,DIRECT',
                       'DOMAIN-SUFFIX,vendor.example,PROXY')
        exact_only = {suffix[1], cdn[1]}
        rows, changes, findings = q.transition_review(after, before, rules, rules, exact_only)
        self.assertEqual(findings, [])
        self.assertEqual(changes['regional']['added'], [suffix])
        filtered = {r['host']: r['filtered_suffix_additions'] for r in rows if 'filtered_suffix_additions' in r}
        self.assertEqual(filtered, {host: {'regional': [suffix]} for host in exact_only})
        self.assertEqual(q.decision(rules, 'other.zh.vendor.example')['policy'], 'PROXY')
        self.assertEqual(q.transition_review(after, after, rules, rules, exact_only)[2], [])

    def test_exact_exception_cannot_mask_real_changes(self):
        host = 'zh.vendor.example'
        parent = ('DOMAIN-SUFFIX', 'vendor.example')
        added = ('DOMAIN-SUFFIX', host)
        before = raw(enhanced=[parent], proxy=[parent])
        after = raw(enhanced=[parent], regional=[added], proxy=[parent])
        exact = policy('DOMAIN,zh.vendor.example,DIRECT', 'DOMAIN-SUFFIX,vendor.example,PROXY')
        widened = policy('DOMAIN,zh.vendor.example,DIRECT', 'DOMAIN-SUFFIX,zh.vendor.example,DIRECT',
                         'DOMAIN-SUFFIX,vendor.example,PROXY')
        for label, old, new, candidate, previous, approved in [
                ('no exact-only restriction', before, after, exact, exact, set()),
                ('new proxy', before, dict(after, proxy={parent, ('DOMAIN', host)}), exact, exact, {host}),
                ('changed direct evidence', before, dict(after, direct={('DOMAIN', host)}), exact, exact, {host}),
                ('withdrawal', dict(before, direct={('DOMAIN', host)}), after, exact, exact, {host}),
                ('newly direct', before, after, exact, policy(), {host}),
                ('suffix actually emitted', before, after, widened, exact, {host})]:
            with self.subTest(label=label):
                findings = q.transition_review(new, old, candidate, previous, approved)[2]
                self.assertIn('new-direct-conflict', [r['type'] for r in findings])
                if label == 'withdrawal':
                    self.assertIn('removed-but-still-direct', [r['type'] for r in findings])

    def test_unknown_regex_and_changed_sample_block_instead_of_silent_omission(self):
        specs = {'sources': [{'id': 'direct'}]}
        manifest = {'sources': {'direct': {'omitted_direct_regex': ['regexp:example']}}}
        with patch.object(q.build, 'parse_source', return_value=(set(), {'omitted_direct_regex': ['regexp:example']})):
            _, blockers, _ = q.gap_review(specs, {'direct': b''}, manifest,
                                        {'schema': 1, 'entries': []}, policy())
            self.assertEqual(blockers[0]['type'], 'unreviewed-conversion-gap')
            review = {'schema': 1, 'entries': [{'pattern': 'regexp:example', 'reason': 'test',
                'evidence': ['test'], 'disposition': 'omit-with-visible-gap',
                'samples': [{'host': 'example.org', 'policy': 'PROXY'}]}]}
            _, blockers, _ = q.gap_review(specs, {'direct': b''}, manifest, review,
                                        policy('DOMAIN,example.org,DIRECT'))
            self.assertEqual(blockers[0]['type'], 'gap-sample-regression')

    def test_tenant_suffix_under_shared_platform_is_visible(self):
        for prefix in ('', '*.'):
            data = ('// ===BEGIN PRIVATE DOMAINS===\n' + prefix +
                    'hosting.example\n// ===END PRIVATE DOMAINS===\n').encode()
            grant = policy('DOMAIN-SUFFIX,user.hosting.example,DIRECT')
            self.assertEqual(q.shared_direct(data, grant),
                             {'user.hosting.example': 'user.hosting.example'})

    def test_private_scope_changes_use_both_orders_and_retired_subrules(self):
        data = (b'// ===BEGIN PRIVATE DOMAINS===\nhosting.example\n*.pool.example\n'
                b'!reserved.pool.example\n// ===END PRIVATE DOMAINS===\n')
        grant = 'DOMAIN-SUFFIX,hosting.example,DIRECT'
        child = 'DOMAIN-SUFFIX,user.hosting.example,DIRECT'
        deny = 'DOMAIN-SUFFIX,user.hosting.example,PROXY'
        self.assertEqual(q.shared_inventory(data, policy(child), policy())[2],
                         {'user.hosting.example':'user.hosting.example'})
        self.assertEqual(q.shared_inventory(data, policy(child), policy(grant))[2], {})
        self.assertEqual(q.shared_inventory(data, policy(grant), policy(deny, grant))[2],
                         {'user.hosting.example':'hosting.example'})
        self.assertEqual(q.shared_direct(data, policy(deny, child)), {})
        self.assertIn('user.hosting.example', q.shared_direct(data, policy(child, deny)))
        self.assertEqual(q.shared_direct(data, policy('DOMAIN-SUFFIX,otherhosting.example,DIRECT',
                            'DOMAIN-SUFFIX,x.reserved.pool.example,DIRECT',
                            'DOMAIN,user.hosting.example,DIRECT')), {})
        self.assertEqual(q.shared_inventory(data, policy('DOMAIN-SUFFIX,a.b.pool.example,DIRECT'))[1],
                         {'a.b.pool.example':'*.pool.example'})
        self.assertEqual(q.shared_inventory(data, policy(grant), policy(grant))[2], {})
        self.assertEqual(q.shared_inventory(data, policy(child), policy(child))[2], {})

    def test_shared_hosting_checks_inherited_rules_and_proxy_priority(self):
        data = b'// ===BEGIN PRIVATE DOMAINS===\n*.tenant.example\nother.example\n// ===END PRIVATE DOMAINS===\n'
        self.assertEqual(q.shared_direct(data, policy('DOMAIN,tenant.example,DIRECT')), {})
        self.assertEqual(q.shared_direct(data, policy('DOMAIN-SUFFIX,other.example,PROXY',
                         'DOMAIN-SUFFIX,example,DIRECT')), {'*.tenant.example':'example'})
        with self.assertRaises(ValueError):
            q.shared_direct(data + data, policy())

    def test_real_snapshot_report_is_complete_and_does_not_claim_full_regex_coverage(self):
        report = q.assess(ROOT, ROOT)
        self.assertTrue(report['passed'], report['blockers'])
        self.assertTrue(report['baseline_present'])
        self.assertEqual(report['review_queue'], [])
        manifest = json.loads((ROOT / 'dist/manifest.json').read_text())
        expected = {p for s in manifest['sources'].values() for p in s.get('omitted_direct_regex', [])}
        self.assertEqual({r['pattern'] for r in report['conversion_gaps']}, expected)
        for row in report['conversion_gaps']:
            self.assertTrue(row['reviewed'])
            state = row['subtree']['status']
            expected = {'covered-direct':'DIRECT:', 'proxy-subtree':'PROXY:'}.get(state, 'UNKNOWN:')
            self.assertTrue(row['coverage'].startswith(expected))
        self.assertEqual(sum(report['overlap_outcomes'].values()), len(report['current_conflicts']))
        self.assertEqual(sum(report['quarantine_outcomes'].values()), len(report['quarantine']))
        self.assertGreater(len(report['current_conflicts']), 0)
        self.assertGreaterEqual(len(report['incidents']), 3)

    def test_cli_missing_baseline_fails_with_saved_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'quality.json'
            result = subprocess.run([sys.executable, str(ROOT / 'scripts/check_source_quality.py'),
                '--require-baseline', '--output', str(output)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            report = json.loads(output.read_text())
            self.assertFalse(report['passed'])
            self.assertIn('previous source snapshots', report['error'])

    def test_new_tenant_suffix_blocks_actual_comparison_without_rewriting_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for folder in ('dist','sources','config','tests','docs'):
                shutil.copytree(ROOT / folder, root / folder)
            path = root/'dist/Shadowrocket.conf'
            original = path.read_bytes()
            host = 'scoped-tenant.github.io'
            config = original.decode().replace('[Rule]\n', '[Rule]\nDOMAIN-SUFFIX,' + host + ',DIRECT\n')
            path.write_bytes(config.encode())
            file = root/'dist/manifest.json'
            candidate = json.loads(file.read_bytes())
            candidate['config_sha256'] = q.build.sha(config.encode())
            file.write_text(json.dumps(candidate))
            report = q.assess(root, ROOT)
            self.assertFalse(report['passed'])
            self.assertEqual(report['new_shared_hosting_direct'], {host:host})
            self.assertEqual(report['shared_hosting_tenant_suffixes'][host], 'github.io')
            self.assertIn({'type':'new-shared-hosting-direct','host':host,'suffix':host},report['blockers'])
            self.assertEqual((ROOT/'dist/Shadowrocket.conf').read_bytes(), original)
            self.assertEqual(path.read_bytes(), config.encode())

    def test_real_incident_detects_ai_route_regression(self):
        text = (ROOT / 'dist/Shadowrocket.conf').read_text()
        text = text.replace('[Rule]\n', '[Rule]\nDOMAIN,ios.chat.openai.com,DIRECT\n')
        rows = q.incident_review(ROOT, text)
        self.assertEqual(next(r for r in rows if r['id'] == 'iphone-ai-proxy')['failures'], 1)

    def test_cli_unknown_gap_blocks_and_keeps_candidate_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ('dist', 'config', 'sources', 'tests', 'docs'):
                shutil.copytree(ROOT / name, root / name)
            reviews = json.loads((root / 'config/coverage-review.json').read_text())
            reviews['entries'].pop()
            (root / 'config/coverage-review.json').write_text(json.dumps(reviews))
            original = (root / 'dist/Shadowrocket.conf').read_bytes()
            output = root / 'report.json'
            result = subprocess.run([sys.executable, str(ROOT / 'scripts/check_source_quality.py'),
                '--root', str(root), '--previous-root', str(root), '--require-baseline',
                '--output', str(output)], capture_output=True, text=True, timeout=120)
            self.assertEqual(result.returncode, 1, result.stderr)
            report = json.loads(output.read_text())
            self.assertFalse(report['passed'])
            self.assertIn('unreviewed-conversion-gap', [b['type'] for b in report['blockers']])
            self.assertEqual((root / 'dist/Shadowrocket.conf').read_bytes(), original)


class MirrorTransitionTests(unittest.TestCase):
    parent = ('DOMAIN-SUFFIX', 'example.org')
    host = ('DOMAIN', 'api.example.org')

    def reconcile(self, before, after, previous, candidate, *, mirrors=(), redundant=(), local=()):
        _, changes, findings = q.transition_review(after, before, candidate, previous)
        proof = q.digest({'mirrors': sorted(mirrors), 'redundant': sorted(redundant)})
        review = {'redundancy_sha256': proof, 'confirmed_regional_hosts': ['api.example.org']}
        return q.reconcile_mirror_transition(before, after, previous, changes, findings, local, review)

    def test_review_is_limited_to_both_pinned_inputs_and_expiry(self):
        old, new = {'sources': {'revision': 'old'}}, {'sources': {'revision': 'new'}}
        review = {'previous_sources_sha256': q.digest(old['sources']),
                  'candidate_sources_sha256': q.digest(new['sources']),
                  'reason': 'exporter change', 'evidence': ['upstream'], 'expires': '2026-12-20'}
        today = datetime.date(2026, 12, 18)
        self.assertEqual(q.mirror_review([review], old, new, today), review)
        for left, right in [(new, new), (old, old), (new, old)]:
            self.assertIsNone(q.mirror_review([review], left, right, today))
        self.assertIsNone(q.mirror_review([review], old, new, datetime.date(2026, 12, 21)))
        self.assertIsNone(q.mirror_review([dict(review, evidence=[])], old, new, today))

    def test_mirrored_host_and_covered_proxy_removal_keep_both_raw_findings(self):
        before = raw(enhanced=[self.host], regional=[self.host], proxy=[self.host, self.parent])
        after = raw(regional=[self.host], proxy=[self.parent])
        rules = policy('DOMAIN,api.example.org,DIRECT', 'DOMAIN-SUFFIX,example.org,PROXY')
        remaining, matched = self.reconcile(before, after, rules, rules, mirrors=[self.host], redundant=[self.host])
        self.assertEqual(remaining, [])
        self.assertEqual({m['type'] for m in matched}, {'removed-but-still-direct', 'new-direct-conflict'})
        # A valid proof cannot be reused for a different set of duplicate rows.
        self.assertEqual(self.reconcile(before, after, rules, rules, mirrors=[self.host]), (matched, []))

    def test_expanded_child_only_under_same_regional_parent(self):
        before = raw(enhanced=[self.parent], regional=[self.parent])
        child = ('DOMAIN-SUFFIX', 'cdn.example.org')
        after = raw(enhanced=[child], regional=[self.parent])
        rules = policy('DOMAIN-SUFFIX,example.org,DIRECT')
        remaining, matched = self.reconcile(before, after, rules, rules, mirrors=[self.parent])
        self.assertEqual(remaining, [])
        self.assertEqual(len(matched), 1)
        changed = policy('DOMAIN-SUFFIX,cdn.example.org,DIRECT', 'DOMAIN-SUFFIX,example.org,DIRECT')
        self.assertEqual(len(self.reconcile(before, after, rules, changed, mirrors=[self.parent])[0]), 1)

    def test_actual_withdrawal_and_new_proxy_still_block(self):
        rules = policy('DOMAIN,api.example.org,DIRECT')
        for old, new, mirrors in [
                (raw(enhanced=[self.host]), raw(regional=[self.host]), []),
                (raw(enhanced=[self.host], regional=[self.host]), raw(regional=[self.host], proxy=[self.parent]), [self.host]),
                (raw(enhanced=[self.parent], regional=[self.host]), raw(regional=[self.host]), [])]:
            remaining, matched = self.reconcile(old, new, rules, rules, mirrors=mirrors)
            self.assertTrue(remaining)
            self.assertEqual(matched, [])

    def test_corroboration_requires_existing_local_exact_and_same_route(self):
        before = raw(proxy=[self.parent])
        after = raw(regional=[self.host], proxy=[self.parent])
        direct = policy('DOMAIN,api.example.org,DIRECT')
        for previous, local, count in [(direct, ['api.example.org'], 1), (direct, [], 0),
                                       (policy(), ['api.example.org'], 0)]:
            remaining, matched = self.reconcile(before, after, previous, direct, local=local)
            self.assertEqual(len(matched), count)
            self.assertEqual(len(remaining), 1 - count)


if __name__ == '__main__':
    unittest.main()
