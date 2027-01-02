import tempfile
import hashlib
import io
import json
import subprocess
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import investigate
import investigation_queue as q


def plan(held, changes=()):
    return {'quarantine': [{'host':h, 'action':'omit'} for h in held],
            'changes': [{'host':h} for h in changes], 'raw':'test'}


def pack(member, data):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as z:
        z.writestr(member, json.dumps(data))
    raw = buffer.getvalue()
    return raw, {'name':'updated-policy-audit', 'size_in_bytes':len(raw), 'id':42, 'expired':False,
                 'workflow_run':{'id':21}, 'digest':'sha256:' + hashlib.sha256(raw).hexdigest()}


class QueueTests(unittest.TestCase):
    def test_transient_api_failure_retries_but_persistent_failure_is_visible(self):
        timeout = subprocess.TimeoutExpired('gh', 20)
        with patch.object(q.time, 'sleep'), patch.object(q.subprocess, 'check_output',
                                                        side_effect=[timeout, b'valid']) as request:
            self.assertEqual(q.api('repos/a/b'), b'valid')
            self.assertEqual(request.call_count, 2)
        with patch.object(q.time, 'sleep'), patch.object(q.subprocess, 'check_output', side_effect=timeout):
            with self.assertRaises(subprocess.TimeoutExpired):
                q.api('repos/a/b')

    def test_rotates_across_thirteen_clean_runners_even_on_one_date(self):
        held = [f'h{i}.example.com' for i in range(203)]
        state, batches = None, []
        for _ in range(13):
            work = q.prepare(plan(held), state)
            batch = q.select(work, set(), 16)
            batches.append(batch)
            after = q.advance(work, {h:{'status':'observed'} for h in batch})
            state = q.unpack(*pack(q.MEMBER, after))
        self.assertEqual(len(set(sum(batches[:12], []))), 192)
        self.assertEqual(set(sum(batches, [])), set(held))
        self.assertEqual(batches[0][:5], batches[-1][-5:])

    def test_deferred_stays_at_front_and_changes_share_capacity(self):
        held = [f'h{i}.example.com' for i in range(40)]
        new = [f'c{i}.example.com' for i in range(8)]
        work = q.prepare(plan(held, new))
        batch = q.select(work, set(), 16)
        self.assertEqual(batch[-4:], new[:4])
        results = {h:{'status':'observed'} for h in batch}
        results[batch[0]] = {'status':'deferred'}
        results[new[0]] = {'error':'TimeoutError'}
        state = q.advance(work, results)
        work = q.prepare(plan(held + ['another.example.com']), state)
        batch2 = q.select(work, set(), 16)
        self.assertEqual(batch2[0], batch[0])
        self.assertEqual(batch2[-4:], new[4:])
        self.assertEqual(work['changes'][-1], new[0])
        self.assertNotIn(new[1], work['changes'])
        self.assertEqual(work['pending'][-1], 'another.example.com')
        self.assertEqual(q.prepare(plan([]), state)['pending'], [])

    def test_queue_cannot_opt_in_active_checks_or_route_changes(self):
        previous = q.prepare(plan([], ['old.example.com']))
        current = plan(['www.example.com'])
        with self.assertRaises(ValueError):
            investigate.collect(current, ROOT/'dist', {'old.example.com'}, 16, 10, state=previous)
        with patch.object(investigate,'investigate',return_value={'status':'unresolved'}) as op:
            report = investigate.collect(current,ROOT/'dist',set(),16,10,state=previous)
        self.assertEqual(set(report['evidence']), {'old.example.com','www.example.com'})
        self.assertTrue(all(call.args[-1] is False for call in op.call_args_list))
        self.assertEqual(current, plan(['www.example.com']))
        self.assertTrue(report['review'][0]['needs_business_review'])

    def test_restore_does_not_trust_pull_requests_forks_or_wrong_branch(self):
        state = q.prepare(plan(['example.com']))
        raw, artifact = pack(q.MEMBER, state)
        good = {'id':21, 'event':'schedule', 'head_branch':'main','head_repository':{'full_name':'a/b'},
                'updated_at':'2026-12-27T04:00:00Z','conclusion':'success'}
        bad = dict(good, id=100, updated_at='2026-12-28T04:00:00Z')
        runs = [dict(bad,event='pull_request'),dict(bad,head_branch='other'),
                dict(bad,head_repository={'full_name':'fork/b'}),dict(bad,conclusion='failure'),good]
        with patch.object(q,'api',side_effect=[json.dumps({'workflow_runs':runs}),
                                              json.dumps({'artifacts':[artifact]}),raw]) as request:
            selected = list(q.successful_runs('a/b', 'main', 'update'))
            self.assertEqual(selected, [good])
            with q.download('a/b', selected[0], 'updated-policy-audit') as archive:
                self.assertEqual(q.previous_queue(archive), state)
            self.assertIn('/runs/21/artifacts?',request.call_args_list[1].args[0])

    def test_single_slot_and_deferred_batch_cannot_starve_changed_hosts(self):
        work = q.prepare(plan(['held.org'], ['change.org']))
        self.assertEqual(q.select(work, set(), 1), ['held.org'])
        work = q.advance(work, {'held.org': {'status': 'observed'}})
        self.assertEqual(q.select(work, set(), 1), ['change.org'])
        work = q.advance(work, {'change.org': {'status':'unresolved', 'dns': {
            'google':{'A':{'error':'TimeoutError'}}, 'cloudflare':{'AAAA':{'rcode':2}}}}})
        self.assertEqual(work['changes'], ['change.org'])
        self.assertEqual(q.select(work, set(), 1), ['held.org'])
        work = q.advance(work, {'change.org': {'status':'unresolved', 'dns':{'a':{'A':{'rcode':3}}}}})
        self.assertEqual(work['changes'], [])

    def test_checkpoint_replays_missed_updates_once_and_checks_published_identity(self):
        runs = [{'id':i, 'run_attempt':1, 'updated_at':'2026-12-29T00:00:00Z'} for i in (3,2,1)]
        manifest = {'config_sha256':'checked', 'quarantine':[]}
        state = q.prepare(plan([], ['waiting.org']))
        def download(repository, run, name):
            if name == 'investigation-evidence':
                files = {'queue.json':state, 'checkpoint.json':{'update':[1,1], 'held_since':{}}}
            else:
                files = {'update-review/decisions.json':dict(plan([], [str(run['id'])+'.org']), held_ip=[]),
                         'policy-audit.json':{'config_sha256':'checked'}}
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, 'w') as z:
                for member, value in files.items():
                    z.writestr(member, json.dumps(value))
            return zipfile.ZipFile(buf)
        with tempfile.TemporaryDirectory() as tmp, patch.object(q, 'download', download), patch.object(
                q, 'successful_runs', side_effect=[runs, [runs[2]]] * 2 + [[runs[2]], [runs[2]]]):
            dest = Path(tmp)
            q.recover('a/b', 'main', manifest, dest)
            self.assertEqual(json.loads((dest/'queue.json').read_bytes())['changes'],
                             ['waiting.org', '2.org', '3.org'])
            saved = json.loads((dest/'checkpoint.json').read_bytes())
            self.assertEqual(saved['update'], [3,1])
            self.assertEqual(set(saved['waiting_since']), {'waiting.org','2.org','3.org'})
            with self.assertRaisesRegex(ValueError, 'does not match'):
                q.recover('a/b', 'main', dict(manifest, config_sha256='other'), dest)
            q.recover('a/b', 'main', manifest, dest)
            self.assertEqual(json.loads((dest/'decisions.json').read_bytes())['changes'], [])
            self.assertEqual(json.loads((dest/'queue.json').read_bytes()), state)

    def test_passive_refill_limits_rotation_and_deadline(self):
        held = [f'h{i}.org' for i in range(328)]
        changes = [f'c{i}.org' for i in range(690)]
        decisions = plan(held, changes)
        decisions['quarantine'][-1]['action'] = 'proxy'
        with patch.object(investigate, 'investigate', return_value={'status':'non-public-name'}) as probe:
            report = investigate.collect(decisions, ROOT/'dist', set(), 128, 90, batch_size=64)
            self.assertEqual(len(report['evidence']), 128)
            self.assertEqual(len(report['queue']['changes']), 626)
            self.assertEqual(probe.call_count, 128)
            self.assertTrue(all(call.args[-1] is False for call in probe.call_args_list))
            self.assertEqual(next(iter(report['evidence'])), held[-1])
            with self.assertRaises(ValueError):
                investigate.collect(decisions, ROOT/'dist', {held[0]}, 128, 90, batch_size=64)
            with patch.object(investigate.time, 'monotonic', side_effect=[0,0] + [1]*64 + [90]):
                partial = investigate.collect(decisions, ROOT/'dist', set(), 128, 90, batch_size=64)
            self.assertEqual(len(partial['evidence']), 64)
            self.assertEqual(len(partial['queue']['changes']), 658)
        state = q.prepare(decisions)
        seen = set()
        for _ in range(11):
            hosts = sum(q.batches(state, decisions, 128, 64), [])
            self.assertEqual(len(set(hosts)), len(hosts))
            seen.update(hosts)
            state = q.advance(state, {h:{'status':'observed'} for h in hosts})
        self.assertEqual(seen, set(held + changes))
        self.assertEqual(state['changes'], [])
        self.assertEqual(set(state['pending']), set(held))

    def test_paginated_restore_checks_each_page_and_fails_on_gaps(self):
        def run(i):
            return {'id':i, 'run_attempt':1, 'head_branch':'main', 'head_repository':{'full_name':'a/b'},
                    'event':'schedule', 'conclusion':'success', 'updated_at':'2027-01-01T00:00:00Z'}
        first = json.dumps({'workflow_runs':[run(i) for i in range(102,2,-1)], 'total_count':102})
        for second in ([dict(run(2), head_branch='other'), run(1)], [run(3),run(1)], []):
            with patch.object(q,'api',side_effect=[first,json.dumps({'workflow_runs':second, 'total_count':102})]) as api:
                if second and second[0]['id'] == 2:
                    restored = list(q.successful_runs('a/b','main','update'))
                    self.assertEqual([r['id'] for r in restored], list(range(102,2,-1)) + [1])
                    self.assertIn('&page=2', api.call_args.args[0])
                else:
                    with self.assertRaises(ValueError):
                        list(q.successful_runs('a/b','main','update'))

    def test_health_reports_only_verified_progress_and_skips_ineligible_jobs(self):
        import datetime as dt
        import check_investigation_health as health
        now = dt.datetime(2027,1,2,tzinfo=dt.timezone.utc)
        runs = [{'conclusion':c, 'updated_at':'2027-01-01T23:00:00Z'}
                for c in ['failure','skipped','cancelled','success']]
        queue = q.prepare(plan([], ['delayed.org']))
        def archive(*args):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf,'w') as z:
                z.writestr('queue.json',json.dumps(queue))
                z.writestr('checkpoint.json',json.dumps({'waiting_since':{'delayed.org':'2026-12-26T00:00:00Z'}}))
            return zipfile.ZipFile(buf)
        with patch.object(q,'history',return_value=runs), patch.object(q,'download',archive):
            report = health.assess('a/b','main',now)
        self.assertEqual(report['oldest_hours'],168)
        self.assertEqual(report['consecutive_failures'],2)
        self.assertEqual(len(health.alerts(report)),2)
        self.assertEqual(len(health.alerts(dict(report,age_hours=36))),3)
        self.assertFalse(health.alerts(dict(report,oldest_hours=1,consecutive_failures=0)))

    def test_unreachable_checkpoint_cannot_reset_state(self):
        previous = {'id':91, 'updated_at':'2027-01-01T00:00:00Z'}
        current = {'id':11, 'run_attempt':1, 'updated_at':'2027-01-01T01:00:00Z'}
        state = q.prepare(plan([],['retry.org']))
        saved = {'update':[10,1], 'held_since':{}, 'waiting_since':{'retry.org':'2026-12-25T00:00:00Z'}}
        def download(*args):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer,'w') as z:
                z.writestr('queue.json',json.dumps(state))
                z.writestr('checkpoint.json',json.dumps(saved))
            return zipfile.ZipFile(buffer)
        with tempfile.TemporaryDirectory() as tmp, patch.object(q,'download',download), patch.object(
                q,'successful_runs',side_effect=[[current],[previous]]):
            dest = Path(tmp)
            path = dest/'queue.json'
            path.write_bytes(q.build.json_bytes(state))
            with self.assertRaisesRegex(ValueError,'outside available history'):
                q.recover('a/b','main',{},dest)
            self.assertEqual(json.loads(path.read_bytes()), state)
            self.assertFalse((dest/'checkpoint.json').exists())

    def test_interrupted_batch_preserves_unstarted_and_retryable_hosts(self):
        work = q.prepare(plan(['held.org'],['a.org','b.org','c.org']))
        result = q.advance(work, {'a.org':{'error':'TimeoutError'},'b.org':{'status':'deferred'}})
        self.assertEqual(result['changes'],['b.org','c.org','a.org'])
        self.assertEqual(result['pending'],['held.org'])
        for limit,size in [(129,64),(128,0),(128,129)]:
            with self.assertRaises(ValueError):
                list(q.batches(work,plan(['held.org']),limit,size))

    def test_integrity_and_schema(self):
        state = q.prepare(plan(['example.com']))
        raw, artifact = pack(q.MEMBER,state)
        with self.assertRaises(ValueError):
            q.unpack(raw, dict(artifact,digest='sha256:'+'0'*64))
        for bad in [dict(state,changes=['example.com']),dict(state,changes=['127.0.0.1']),
                    dict(state,active=['example.com']),dict(state,pending=['../x']),dict(state,schema=2)]:
            with self.assertRaises(ValueError):
                q.unpack(*pack(q.MEMBER,bad))

    def test_previous_observations_bootstrap(self):
        previous = {'review':[{'host':'a.org'},{'host':'b.org'}],'deferred':['b.org','c.org']}
        work = q.unpack(*pack('update-review/observations.json',previous))
        self.assertEqual(work,{'schema':1,'pending':['b.org','a.org'],'changes':['c.org']})

    def test_address_observations_are_bounded_public_and_passive(self):
        ranges = [f'2408:{i}000::/20' for i in range(1,6)]
        with patch.object(investigate, 'registration',return_value={}) as rdap, \
                patch.object(investigate, 'routing',return_value={}) as bgp, \
                patch.object(investigate, 'https') as active:
            samples = investigate.ip_observations({'china6':{'prefixes':{'added':ranges,'removed':[]}}})
            self.assertEqual(list(samples),ranges[:3])
            self.assertEqual((rdap.call_count,bgp.call_count),(3,3))
            active.assert_not_called()
            with self.assertRaises(ValueError):
                investigate.ip_observations({'china4':{'prefixes':{'added':['10.0.0.0/8'],'removed':[]}}})
