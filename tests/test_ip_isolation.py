import copy
import ipaddress
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import build
import review_update as review
import update_guard


class IsolationTests(unittest.TestCase):
    def test_expansion_and_reaggregation_are_measured_by_membership(self):
        old = b'2408:8000::/20\n'
        new = b'2408:8000::/17\n'
        delta = {'added_addresses': (1 << 111) - (1 << 108), 'removed_addresses': 0}
        result = review.prefix_changes(old, new, delta)
        self.assertEqual(result, {'added':['2408:c000::/18','2408:a000::/19','2408:9000::/20'],
                                  'removed':[]})
        before = b'10.0.0.0/24\n'
        after = b'10.0.0.0/25\n10.0.0.128/25\n'
        self.assertEqual(review.prefix_changes(before, after, dict(added_addresses=0, removed_addresses=0)),
                         {'added':[], 'removed':[]})
        with self.assertRaisesRegex(ValueError, 'disagrees'):
            review.prefix_changes(old, new, dict(delta, removed_addresses=1))

    def test_only_ip_only_raw_violations_can_be_isolated(self):
        limits = json.loads((ROOT / 'config/update-policy.json').read_bytes())
        self.assertEqual((limits['max_ip_added_ratio'], limits['max_ip_removed_ratio']), (.05, .05))
        report = {'previous_config_sha256': 'a' * 64, 'domain_boundary_cases': 600000,
                  'boundary_policy_changes': {}, 'ip_policy_changes': {
                      k: dict(previous_addresses=10000, added_addresses=500, removed_addresses=500)
                      for k in ('china4','china6')}}
        self.assertEqual(review.blocked_families(update_guard.assess(report, limits), 'raw'), [])
        report['ip_policy_changes']['china4']['removed_addresses'] += 1
        self.assertEqual(review.blocked_families(update_guard.assess(report, limits), 'raw'), ['china4'])
        report['ip_policy_changes']['china6']['added_addresses'] += 1
        guard = update_guard.assess(report, limits)
        self.assertFalse(guard['passed'])
        self.assertEqual(review.blocked_families(guard, 'raw'), ['china4','china6'])
        with self.assertRaisesRegex(ValueError, 'effective: routing change budget exceeded'):
            review.blocked_families(guard, 'effective')
        for change in ({'DIRECT -> IP_STAGE': 2001}, {'PROXY -> IP_STAGE': 501}):
            report['boundary_policy_changes'] = change
            with self.assertRaisesRegex(ValueError, 'raw: routing change budget exceeded'):
                review.blocked_families(update_guard.assess(report, limits), 'raw')

    def test_pinned_source_and_other_family_must_match(self):
        base = {'sources': {'china4': {'revision': 'stable'}}}
        raw = {'ip_policy_changes': {'china6': {'added_addresses': 7, 'removed_addresses': 0}}}
        final = copy.deepcopy(raw)
        final['ip_policy_changes']['china4'] = dict(added_addresses=0, removed_addresses=0)
        files = {'manifest.json': build.json_bytes(base)}
        review.verify_isolation(['china4'], base, files, raw, final)
        with self.assertRaisesRegex(ValueError, 'isolated family'):
            review.verify_isolation(['china4'], base, {'manifest.json': build.json_bytes(
                {'sources': {'china4': {'revision':'replaced'}}})}, raw, final)
        for family in ('china4','china6'):
            bad = copy.deepcopy(final)
            bad['ip_policy_changes'][family]['removed_addresses'] = 1
            with self.assertRaises(ValueError):
                review.verify_isolation(['china4'], base, files, raw, bad)

    def test_two_family_removals_leave_published_snapshot_untouched(self):
        specs = json.loads((ROOT / 'sources/sources.json').read_bytes())
        inputs, meta = build.offline_inputs(ROOT / 'dist', specs)
        # Drop a little over 6% in each family, below the separate hard size gates.
        for name in ('china4','china6'):
            original = inputs[name].decode().splitlines()
            nets = [ipaddress.ip_network(x) for x in original if x and not x.startswith('#')]
            total = sum(n.num_addresses for n in nets)
            drop, size = set(), 0
            for net in sorted(nets, key=lambda n: n.prefixlen):
                if net.num_addresses > total * .1:
                    continue
                drop.add(str(net))
                size += net.num_addresses
                if size > total * .06:
                    break
            inputs[name] = ('\n'.join(x for x in original if x not in drop)+'\n').encode()
            meta[name]['revision'] = 'a' * 40
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'dist'
            reports = Path(tmp) / 'reports'
            shutil.copytree(ROOT / 'dist', out)
            before = {x:x.read_bytes() for x in out.rglob('*') if x.is_file()}
            with patch.object(build, 'fetch_inputs', return_value=(inputs,meta)), \
                    patch.dict(os.environ, GITHUB_STEP_SUMMARY=''), patch('builtins.print'):
                self.assertFalse(build.run(output=out, report_dir=reports))
            self.assertEqual(before, {x:x.read_bytes() for x in out.rglob('*') if x.is_file()})
            read = lambda name: json.loads((reports / (name + '.json')).read_bytes())
            self.assertEqual(sorted(read('ip-isolation')), ['china4','china6'])
            self.assertEqual(read('decisions')['held_ip'], ['china4','china6'])
            self.assertFalse(read('raw-audit')['update_guard']['passed'])
            final = read('effective-audit')
            self.assertTrue(final['update_guard']['passed'])
            for delta in final['ip_policy_changes'].values():
                self.assertEqual((delta['added_addresses'],delta['removed_addresses']), (0,0))
