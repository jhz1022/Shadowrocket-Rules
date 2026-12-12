"""Replay the Dec 9 → Dec 12 source delta using today's updater and the original policy."""
import json
from pathlib import Path
import shutil
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import build
import investigate
from check_routing_contract import Policy


def replay(base, newer, reports):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        for folder in ('dist', 'sources', 'config', 'docs', 'tests'):
            shutil.copytree(base / folder, root / folder)
        specs = json.loads((root / 'sources/sources.json').read_text())
        snapshots = build.offline_inputs(newer / 'dist', specs)
        with patch.object(build, 'fetch_inputs', return_value=snapshots):
            changed = build.run(root=root, report_dir=reports)
            if not changed:
                raise ValueError('Historical source delta lost')
            build.run(root=root, offline=True, check=True)
            repeated = build.run(root=root, report_dir=reports / 'repeat')
            if repeated:
                raise ValueError('Second build changed a quarantined snapshot')

        raw = json.loads((reports / 'raw-sources.json').read_text())
        plan = json.loads((reports / 'decisions.json').read_text())
        repeat = json.loads((reports / 'repeat/decisions.json').read_text())
        if len(raw['blockers']) != 11 or len(plan['changes']) != 154:
            raise ValueError('Historical conflicts or source changes missing')
        if repeat['quarantine'] != plan['quarantine'] or repeat['changes']:
            raise ValueError('Quarantine did not survive unchanged sources')

        proxy = {'qwen.ai', 'qwenlm.ai', 'time.hko.hk', 'surface.download.prss.microsoft.com',
                 'msdn.download.prss.microsoft.com', 'collaborateppe.download.prss.microsoft.com'}
        defer = {'dishang.com', 'lakecn.com', 'bjybzjx.com', 'blueyeeeee.xyz', 'sztbkj.com'}
        expected = {host: 'proxy' for host in proxy}
        expected.update({host: 'omit' for host in defer})
        if {row['host']: row['action'] for row in plan['quarantine']} != expected:
            raise ValueError('Unexpected quarantine scope')
        policy = Policy((root / 'dist/Shadowrocket.conf').read_text())
        for host in proxy | {'chat.qwen.ai', 'chat.qwenlm.ai', 'buygpt.pro'}:
            decision = policy.decide(host, lambda _: ['193.112.125.33'])
            if decision['policy'] != 'PROXY' or decision['routing_dns_requested']:
                raise ValueError('Expected domain proxy: ' + host)
        for host in defer:
            for address, action in [('193.112.125.33', 'DIRECT'), ('8.8.8.8', 'PROXY')]:
                decision = policy.decide(host, lambda _: [address])
                if decision['policy'] != action or not decision['routing_dns_requested']:
                    raise ValueError('Expected IP fallback: ' + host)
        for host in ('www.qianwen.com', 'www.hko.hk', 'surface.downloads.prss.microsoft.com'):
            if policy.decide(host, lambda _: [])['policy'] != 'DIRECT':
                raise ValueError('Unrelated DIRECT rule changed: ' + host)

        result = investigate.collect(plan, root / 'dist', set(), len(expected), 180)
        build.atomic_write(reports / 'observations.json', build.json_bytes(result))
        if set(result['evidence']) != set(expected) or any(
                'dns' not in row or 'active' in row for row in result['evidence'].values()):
            raise ValueError('Missing public investigation or unexpected active measurement')
        print('Replay passed: 154 changes, 11 raw findings, 6 proxy scopes, 5 deferred suffixes, '
              '11 public investigations, stable repeat build')


if __name__ == '__main__':
    replay(ROOT / '.build/dec09-base', ROOT / '.build/dec12-inputs', ROOT / '.build/replay')
