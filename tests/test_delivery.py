import datetime as dt
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import check_public_subscriptions as public
import check_update_health as health


class DeliveryTests(unittest.TestCase):
    def test_push_and_rerun_cannot_refresh_scheduler(self):
        now = dt.datetime(2026, 12, 28, tzinfo=dt.timezone.utc)
        old = {'event': 'schedule', 'id': 9, 'updated_at': now.isoformat(),
               'created_at': (now - dt.timedelta(hours=37)).isoformat()}
        recent = dict(old, id=10, created_at=now.isoformat(), event='push')
        for rows in ([], [recent], [old, recent], [dict(old, created_at=(now+dt.timedelta(days=1)).isoformat())]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                health.schedule_status(rows, now)
        on_limit = dict(old, created_at=(now - dt.timedelta(hours=36)).isoformat())
        self.assertEqual(health.schedule_status([recent, on_limit], now)['age_hours'], 36)
        self.assertEqual(health.schedule_status([dict(recent, event='schedule'), old], now)['id'], 10)

    def test_partial_single_page_is_not_success(self):
        with patch.object(health, 'github_json', return_value={'total_count': 2, 'workflow_runs': [{'id': 5}]}):
            with self.assertRaisesRegex(ValueError, 'Incomplete'):
                health.fetch_runs('owner/repo', 'main')

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dist = Path(directory.name)
        (self.dist / 'mihomo').mkdir()
        self.a, self.b = b'config', b'windows'
        self.ios, self.win = 'Shadowrocket.conf', 'mihomo/Mihomo.yaml'
        (self.dist / self.ios).write_bytes(self.a)
        (self.dist / self.win).write_bytes(self.b)
        digest = lambda data: hashlib.sha256(data).hexdigest()
        other = json.dumps({'source_config_sha256': digest(self.a),
                            'files': {'Mihomo.yaml': {'bytes': len(self.b), 'sha256': digest(self.b)}}}).encode()
        (self.dist / 'mihomo/manifest.json').write_bytes(other)
        (self.dist / 'manifest.json').write_text(json.dumps({'config_sha256': digest(self.a),
                                                           'mihomo_manifest_sha256': digest(other)}))

    def test_public_retry_only_failed_and_never_substitute_api(self):
        with patch.object(public, 'download', side_effect=[(503,b''), (200,self.b),
                                                         TimeoutError(), (200,self.a)]) as download:
            report = public.verify('a/b', 'main', self.dist, delays=(0, 0))
        self.assertEqual(report, {self.ios:['HTTP 503','TimeoutError','OK'], self.win:['OK']})
        self.assertEqual([x.args[0] for x in download.call_args_list],
                         ['/a/b/main/dist/' + p for p in (self.ios, self.win, self.ios, self.ios)])

    def test_wrong_same_size_truncated_or_redirected_is_not_healthy(self):
        for response in ((200,b'Config'), (200,b''), (200,self.a+b'x'), (302,self.a), (206,self.a)):
            with self.subTest(response=response), patch.object(public,'download',side_effect=[response, (200,self.b)]):
                result = public.verify('a/b','main',self.dist,delays=())
                self.assertNotEqual(result[self.ios][-1], 'OK')
                self.assertEqual(result[self.win], ['OK'])
        with patch.object(public,'verify',return_value={self.win:['OK'],self.ios:['HTTP 503']}), \
                patch.object(sys,'argv',['check']), patch('builtins.print'):
            self.assertEqual(public.main(), 1)

    def test_local_manifest_is_trusted_only_after_cross_check(self):
        for f in ('mihomo/manifest.json', self.ios, self.win):
            file = self.dist / f
            data = file.read_bytes()
            file.write_bytes(data + b' ')
            with self.assertRaises(ValueError), patch.object(public,'download') as download:
                public.verify('a/b','main',self.dist)
            download.assert_not_called()
            file.write_bytes(data)
        with self.assertRaises(ValueError):
            public.verify('a/b','../main',self.dist)

    def test_workflow_slots_and_permissions(self):
        import yaml
        read = lambda name: yaml.load((ROOT / '.github/workflows' / name).read_text(), Loader=yaml.BaseLoader)
        update, monitor = read('update.yml'), read('health.yml')
        self.assertEqual({v['cron'] for v in update['on']['schedule']}, {'23 4 * * *', '47 16 * * *'})
        self.assertEqual(update['jobs']['update']['needs'], ['verify', 'windows'])
        self.assertEqual(monitor['on']['workflow_run']['workflows'], [update['name']])
        self.assertEqual(set(monitor['permissions'].values()), {'read'})
        self.assertEqual(monitor['jobs']['health']['steps'][-1]['if'], '${{ !cancelled() }}')
        self.assertIn('check_public_subscriptions.py', monitor['jobs']['health']['steps'][-1]['run'])
