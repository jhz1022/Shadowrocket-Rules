"""Small, offline reproductions of past update failures. See fixtures/README.md."""
import base64
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import audit_sources
import build
import quarantine
import review_update
import update_guard

DATA = Path(__file__).parent / 'fixtures'


class UpdateReplayTests(unittest.TestCase):
    def decode(self, name, snapshot, invalid=False):
        specs = json.loads((ROOT/'sources/sources.json').read_bytes())['sources']
        spec = next(row for row in specs if row['id'] == name)
        # Complete the tiny excerpt with unique, offline control names so the
        # same record, duplicate and omission limits apply in both parsers.
        count = spec['min_records']
        records = (('  - "control%d.invalid"' if name == 'proxy' else 'control%d.invalid') % i
                   for i in range(count))
        snapshot += ('\n'.join(records)+'\n').encode()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root/'dist/inputs'
            inputs.mkdir(parents=True)
            (inputs/(name+'.txt')).write_bytes(snapshot)
            manifest = {'sources':{name:{'sha256':hashlib.sha256(snapshot).hexdigest()}}}
            (root/'dist/manifest.json').write_text(json.dumps(manifest))
            if invalid:
                with self.assertRaises(build.BuildError):
                    build.parse_source(snapshot, spec)
                with self.assertRaises(ValueError):
                    audit_sources.read_sources(root, {'sources':[spec]})
                return
            rows, stats = build.parse_source(snapshot, spec)
            actual = {(r.kind, r.value) for r in rows}
            self.assertEqual(actual, audit_sources.read_sources(root, {'sources':[spec]})[name])
            return {(k,h) for k,h in actual if not h.endswith('.invalid')}, stats

    def test_103_to_112_export_changes_and_malformed_neighbors(self):
        direct = (DATA/'enhanced-format.txt').read_bytes()
        proxy = (DATA/'proxy-format.txt').read_bytes()
        rows, stats = self.decode('enhanced', direct)
        self.assertEqual(rows, {('DOMAIN-SUFFIX','0.zone'),('DOMAIN','account-cn.alibabacloud.com')})
        self.assertEqual(len(stats['omitted_direct_regex']), 1)
        self.assertEqual(len(stats['excluded_by_attribute']), 2)
        expected = {('DOMAIN','1l-hit.mail.ru'), ('DOMAIN-SUFFIX','000webhost.com')}
        self.assertEqual(self.decode('proxy', proxy)[0], expected)
        self.assertEqual(self.decode('proxy', proxy.replace(b'"',b"'"))[0], expected)
        for bad in [b'full:example.org:@unknown', b'full:example.org:@cn,@cn',
                    b'full:example.org:@cn,PROXY',b'full:example.org:@', b'regexp::@cn']:
            with self.subTest(record=bad):
                self.decode('enhanced', direct + bad, invalid=True)
        for bad in [b'  - "mismatch.org\'', b'  - "example.org" # comment',
                    b'  - "example.org,DIRECT"',b'  - "escaped\\.org"']:
            with self.subTest(record=bad):
                self.decode('proxy', proxy + bad, invalid=True)

    def test_56_57_source_shrink_is_not_an_isolatable_ip_change(self):
        sources = json.loads((ROOT/'sources/sources.json').read_bytes())
        family = next(r for r in sources['sources'] if r['id'] == 'china4')
        # Recreate the prefix counts with artificial public networks, not the historic addresses.
        entries = ''.join(f'23.{k // 256}.{k % 256}.0/24\n' for k in range(4133)).encode()
        previous = {'sources':{'china4':{'unique':6226}}}
        with self.assertRaisesRegex(build.BuildError, '6226 -> 4133'):
            build.generate(dict(sources, sources=[family]), '', {}, {'china4':entries}, {}, previous)

    def test_97_alternate_transport_keeps_revision_and_rejects_blob_mismatch(self):
        sources = json.loads((ROOT/'sources/sources.json').read_bytes())
        family = next(r for r in sources['sources'] if r['id'] == 'china4')
        manifest = json.loads((ROOT/'dist/manifest.json').read_bytes())['sources']['china4']
        data = (ROOT/'dist/inputs/china4.txt').read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), manifest['sha256'])
        sha = hashlib.sha1(f'blob {len(data)}\0'.encode()+data, usedforsecurity=False).hexdigest()
        item = dict(type='file', path=family['path'], size=len(data), encoding='base64',
                    content=base64.b64encode(data).decode(), sha=sha)
        endpoint = 'https://api.github.com/repos/{repository}/contents/{path}?ref='.format(**family)
        for response in (json.dumps(item).encode(), json.dumps(dict(item,sha='0'*40)).encode(),
                         build.DownloadError('unavailable')):
            with patch.object(build,'download',side_effect=[build.DownloadError('offline'),response]) as request, \
                    patch.dict('os.environ',{'GH_TOKEN':''}), patch('sys.stderr'):
                if isinstance(response,bytes) and json.loads(response)['sha'] == sha:
                    self.assertEqual(build.fetch_snapshot(family,manifest['revision'],manifest['url'],
                                                          sources['max_bytes']),data)
                else:
                    with self.assertRaises(build.BuildError):
                        build.fetch_snapshot(family,manifest['revision'],manifest['url'],sources['max_bytes'])
                self.assertEqual([call.args[0] for call in request.call_args_list],
                                 [manifest['url'],endpoint+manifest['revision']])

    def test_94_to_96_freeze_only_the_excessive_ip_family(self):
        limits = json.loads((ROOT/'config/update-policy.json').read_bytes())
        reports = json.loads((DATA/'ip-budget.json').read_bytes())
        self.assertEqual(set(reports), {'94','95','96'})
        for number, report in reports.items():
            with self.subTest(run=number):
                guard = update_guard.assess(report, limits)
                self.assertFalse(guard['passed'])
                violation, = guard['violations']
                self.assertEqual(violation['metric'], 'china6_added_ratio')
                self.assertEqual(violation['limit'], 0.05)
                self.assertAlmostEqual(violation['value'], 0.4182378956888645, places=13)
                self.assertEqual(review_update.blocked_families(guard,'raw'), ['china6'])
                with self.assertRaises(ValueError):
                    review_update.blocked_families(guard,'effective')
                report['boundary_policy_changes'] = {'PROXY -> DIRECT':501}
                with self.assertRaises(ValueError):
                    review_update.blocked_families(update_guard.assess(report, limits),'raw')

    def test_conflicts_are_held_at_the_intersection_only(self):
        batches = json.loads((DATA/'source-conflicts.json').read_bytes())
        overrides = {'direct_exceptions':[], 'proxy_suffix':[]}
        for number, rows in batches.items():
            for key, source, evidence in rows:
                with self.subTest(run=number, scope=key):
                    if isinstance(key, list):
                        item = dict(type='removed-but-still-direct', removed=key, source=source,
                                    retained_samples=[dict(remaining_sources=v) for v in evidence])
                        host = key[1]
                    else:
                        item = dict(type='new-direct-conflict',host=key,
                                    direct_evidence=source,proxy_evidence=evidence)
                        host = key
                    item['reviewed'] = False
                    findings = {'review_queue':[item], 'source_changes':{}}
                    pending, _ = quarantine.plan([], findings, None, None, overrides)
                    self.assertTrue(pending)
                    for row in pending:
                        self.assertIn(row['action'], {'proxy'} if isinstance(key,str) else {'proxy','omit'})
                        self.assertTrue(row['host'] == host or row['host'].endswith('.'+host))
                        if number == '77':
                            self.assertEqual(row['host'], 'zh.okaapps.com')
