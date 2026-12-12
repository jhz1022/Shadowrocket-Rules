import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import build
import check_source_quality as quality
from check_routing_contract import Policy
import investigate
import quarantine


def policy(*rules):
    return Policy('[Rule]\n' + '\n'.join(rules) + '\nFINAL,PROXY\n')


def decision(before, after, old, new, existing=()):
    sources = (*quarantine.DIRECT, 'proxy')
    _, changes, findings = quality.transition_review(
        {k: set(after.get(k, ())) for k in sources}, {k: set(before.get(k, ())) for k in sources}, new, old)
    for row in findings:
        row['reviewed'] = False
    report = {'review_queue': findings, 'source_changes': changes}
    return quarantine.plan(existing, report, new, old, {'direct_exceptions': [], 'proxy_suffix': []})[0]


class IsolationTests(unittest.TestCase):
    def test_only_new_direct_is_held_and_stays_held(self):
        host = 'new.example.org'
        added = {'enhanced': [('DOMAIN-SUFFIX', host)], 'proxy': [('DOMAIN', 'other.example.org')]}
        candidate = policy('DOMAIN-SUFFIX,new.example.org,DIRECT', 'DOMAIN,other.example.org,PROXY')
        pending = decision({}, added, policy(), candidate)
        self.assertEqual(pending, [dict(host=host, kind='DOMAIN-SUFFIX', action='omit',
                                        source='enhanced', reason='new-direct')])
        self.assertEqual(decision(added, added, policy(), policy(), pending), pending)

    def test_removal_is_independent_of_unrelated_changes(self):
        row = ('DOMAIN-SUFFIX', 'vendor.example.org')
        before = {'enhanced': [row], 'direct': [row]}
        current = policy('DOMAIN-SUFFIX,vendor.example.org,DIRECT')
        for proxy in [[], [('DOMAIN', 'other.example.org')]]:
            pending = decision(before, {'enhanced': [row], 'proxy': proxy}, current, current)
            self.assertEqual(pending, [dict(host=row[1], kind=row[0], action='omit',
                                            source='direct', reason='removed-but-still-direct')])

    def test_new_exact_proxy_inside_direct_parent_does_not_cover_siblings(self):
        sources = {'direct': [('DOMAIN-SUFFIX', 'vendor.example.org')]}
        current = policy('DOMAIN-SUFFIX,vendor.example.org,DIRECT')
        changed = dict(sources, proxy=[('DOMAIN', 'time.vendor.example.org')])
        pending = decision(sources, changed, current, current)
        self.assertEqual(pending, [dict(host='time.vendor.example.org', kind='DOMAIN', action='proxy',
                                        source='proxy', reason='new-direct-conflict')])

    def test_existing_parent_conflict_is_not_reopened_by_one_new_child(self):
        parent = ('DOMAIN-SUFFIX', 'vendor.example.org')
        old = {'direct': [parent], 'proxy': [parent]}
        changed = dict(old, enhanced=[('DOMAIN', 'x.vendor.example.org')])
        current = policy('DOMAIN-SUFFIX,vendor.example.org,DIRECT')
        holds = decision(old, changed, current, current)
        self.assertEqual([(r['kind'], r['host']) for r in holds], [('DOMAIN', 'x.vendor.example.org')])

    def test_listed_probe_label_cannot_hide_a_new_direct_suffix(self):
        new = policy('DOMAIN,sr-review-subdomain.example.org,PROXY', 'DOMAIN-SUFFIX,example.org,DIRECT')
        pending = decision({}, {'direct': [('DOMAIN-SUFFIX', 'example.org')]}, policy(), new)
        self.assertEqual([(r['action'], r['kind']) for r in pending], [('omit', 'DOMAIN-SUFFIX')])

    def test_removed_covered_child_cannot_suppress_parent(self):
        current = policy('DOMAIN-SUFFIX,vendor.example.org,DIRECT')
        kept = {'enhanced': [('DOMAIN-SUFFIX', 'vendor.example.org')]}
        before = dict(kept, direct=[('DOMAIN', 'a.vendor.example.org')])
        self.assertEqual(decision(before, kept, current, current), [
            dict(host='a.vendor.example.org', kind='DOMAIN', action='proxy', source='direct',
                 reason='removed-but-still-direct')])

    def test_known_exact_does_not_authorize_new_suffix(self):
        old = policy('DOMAIN,example.org,DIRECT')
        new = policy('DOMAIN-SUFFIX,example.org,DIRECT')
        pending = decision({'direct': [('DOMAIN', 'example.org')]},
                           {'direct': [('DOMAIN', 'example.org'), ('DOMAIN-SUFFIX', 'example.org')]}, old, new)
        self.assertEqual([(r['action'], r['kind']) for r in pending], [('omit', 'DOMAIN-SUFFIX')])

    def test_queue_cannot_change_explicit_policy_or_registration_boundaries(self):
        reviewed, _ = build.reviewed_rules(json.loads((ROOT / 'config/overrides.json').read_text()))
        for host in ['cn', 'com.cn', 'asusrouter.com', 'www.sztbkj.com']:
            with self.subTest(host=host), self.assertRaises(build.BuildError):
                build.quarantine_rules([dict(action='proxy', kind='DOMAIN', host=host)], reviewed,
                                       build.default_registry())

    def test_corrupt_or_permissive_hold_is_rejected(self):
        with self.assertRaises(ValueError):
            quarantine.read({'quarantine': [], 'quarantine_sha256': 'bad'})
        bad = [dict(host='example.org', kind='DOMAIN', action='direct', reason='new-direct', source='direct')]
        with self.assertRaises(ValueError):
            quarantine.read({'quarantine': bad, 'quarantine_sha256': quarantine.checksum(bad)})


class InvestigationTests(unittest.TestCase):
    def test_guest_unavailable_or_private_never_uses_host_network_as_substitute(self):
        for guest in [{'error': 'OSError'}, {'addresses': ['10.0.0.1'], 'adapter': 4}]:
            with patch.object(investigate.windows_probe, 'resolve', return_value=guest), \
                 patch.object(investigate.windows_probe, 'measure') as measure, \
                 patch.object(investigate, 'resolve', return_value={'rcode': 3, 'addresses': []}), \
                 patch.object(investigate, 'registration', return_value={}), \
                 patch.object(investigate, 'https') as local:
                result = investigate.investigate('www.example.org', frozenset({'org'}), {}, 'win11')
                self.assertEqual(result['status'], 'unresolved')
                measure.assert_not_called()
                local.assert_not_called()

    def test_guest_active_measurement_is_pinned_to_verified_answer(self):
        guest = {'adapter': 4, 'addresses': ['8.8.8.8']}
        with patch.object(investigate.windows_probe, 'resolve', return_value=guest), \
             patch.object(investigate.windows_probe, 'measure', return_value={'route': 'bridged-win11'}) as measure, \
             patch.object(investigate, 'resolve', return_value={'rcode': 3, 'addresses': []}), \
             patch.object(investigate, 'registration', return_value={}), \
             patch.object(investigate, 'routing', return_value={}):
            result = investigate.investigate('www.example.org', frozenset({'org'}), {4: []}, 'win11')
            measure.assert_called_once_with('www.example.org', '8.8.8.8', 4)
            self.assertEqual(result['active']['route'], 'bridged-win11')

    def test_tunnel_and_incomplete_route_do_not_imply_local_service(self):
        result = {'status': 'observed', 'dns': {}, 'domain_rdap': {}, 'networks': {},
                  'active': {'route': 'tunnel', 'https': {'status': 403}, 'ping': {'rtt_ms': [0.2]}}}
        self.assertEqual(investigate.evidence_flags(result),
                         ['tunnel-measurement', 'https-not-confirmed', 'incomplete-path'])

    def test_dns_failure_or_private_answers_do_not_trigger_active_requests(self):
        for data in [OSError('timeout'), {'Status': 3}, {'Status': 0, 'Answer': [{'type': 1, 'data': '127.0.0.1'}]}]:
            with patch.object(investigate, 'request', side_effect=[data] * 7), \
                 patch.object(investigate, 'https') as https, patch.object(investigate, 'path_stats') as path:
                result = investigate.investigate('www.example.org', frozenset({'org'}), {}, 'current')
                self.assertEqual(result['status'], 'unresolved')
                https.assert_not_called()
                path.assert_not_called()

    def test_only_public_addresses_are_eligible(self):
        for ip in ('0.0.0.0', '10.1.1.1', '100.64.1.1', '198.18.0.1', '224.1.2.3', '::1', 'fc00::1',
                   '::ffff:10.1.1.1', 'fe80::1'):
            self.assertFalse(investigate.public(ip), ip)
        with self.assertRaises(ValueError):
            investigate.collect({'changes': [], 'quarantine': []}, ROOT / 'dist', {'unknown.example.org'}, 1, 1)

    def test_no_active_probes_by_default_and_mixed_answers_are_visible(self):
        rows = [{'type': 5, 'data': 'alias.example.org.'}, {'type': 1, 'data': '8.8.8.8'},
                {'type': 1, 'data': '223.5.5.5'}]
        with patch.object(investigate, 'request', return_value={'Status': 0, 'Answer': rows}), \
             patch.object(investigate, 'registration', return_value={}), \
             patch.object(investigate, 'routing', return_value={}), patch.object(investigate, 'https') as https:
            result = investigate.investigate('www.example.org', frozenset({'org'}),
                                             {4: [investigate.ipaddress.ip_network('223.5.5.0/24')]})
            self.assertEqual(result['status'], 'mixed')
            self.assertEqual(result['dns']['google']['A']['cname'], ['alias.example.org'])
            self.assertNotIn('active', result)
            https.assert_not_called()
