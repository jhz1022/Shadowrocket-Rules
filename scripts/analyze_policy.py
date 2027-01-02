#!/usr/bin/env python3
"""Measure first-match coverage and the cost of removing layers, without editing dist."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from check_routing_contract import check
from policy import source_blocks

ROOT = Path(__file__).resolve().parents[1]


def shadows(blocks):
    """Earlier exact domains cover only exact hosts. Suffixes also cover descendants."""
    exact, suffix = {}, {}
    result = []
    index = 0
    for title, rows in blocks.items():
        for row in rows:
            index += 1
            kind, host, action, *_ = row.split(',')
            if kind not in ('DOMAIN', 'DOMAIN-SUFFIX'):
                continue
            labels = host.split('.')
            hits = [suffix[h] for i in range(len(labels))
                    if (h := '.'.join(labels[i:])) in suffix]
            if kind == 'DOMAIN' and host in exact:
                hits.append(exact[host])
            if hits:
                _, layer, winner = min(hits)
                result.append({'layer':title, 'row':row, 'winner_layer':layer, 'winner':winner,
                               'same_action':winner.split(',')[2] == action})
            target = exact if kind == 'DOMAIN' else suffix
            target.setdefault(host, (index, title, row))
    return result


def verify_compaction(blocks, rows):
    """Check coverage from serialized rows only, independently of the compiler."""
    positions = {title:i for i, title in enumerate(blocks)}
    emitted = {key:set(values) for key,values in blocks.items()}
    seen = set()
    same = saved = 0
    for item in rows:
        layer, earlier = item['layer'], item['cover_layer']
        removed, cover = item['row'], item['cover']
        if (layer not in ('REGIONAL', 'DIRECT', 'PROXY') or earlier not in positions
                or positions[earlier] >= positions[layer] or cover not in emitted[earlier]
                or removed in emitted[layer] or (layer,removed) in seen):
            raise ValueError('Invalid compaction evidence or order')
        seen.add((layer,removed))
        kind, host, action = removed.split(',')
        other, name, target = cover.split(',')
        full = ((other == 'DOMAIN-SUFFIX' and (host == name or host.endswith('.' + name)))
                or (other == kind == 'DOMAIN' and name == host))
        if (kind not in ('DOMAIN', 'DOMAIN-SUFFIX') or not full
                or action != ('PROXY' if layer == 'PROXY' else 'DIRECT')):
            raise ValueError('Incomplete domain coverage')
        same += int(action == target)
        saved += len(removed.encode()) + 1
    return {'rows':len(rows), 'same_action':same, 'different_action':len(rows)-same,
            'bytes_saved':saved}


def analyze(text, cases):
    blocks = source_blocks(text)
    hidden = shadows(blocks)
    original = check(text, cases)
    if original['failures']:
        raise ValueError('Cannot compare against a failing routing baseline')
    report = {'config_sha256':original['config_sha256'], 'cases':len(cases),
              'layers':{k: {'rows':len(v), 'bytes':sum(len(r.encode())+1 for r in v)}
                        for k,v in blocks.items()},
              'fully_shadowed':len(hidden), 'same_action':sum(r['same_action'] for r in hidden),
              'shadows':hidden, 'experiments':{}}
    for name in ('DIRECT', 'PROXY', 'shadowed'):
        if name == 'shadowed' and not hidden:
            report['experiments'][name] = dict(bytes_saved=0, failed_cases=0, route_changes=0,
                                               additional_dns=0, changes=[])
            continue
        drop = Counter((r['layer'],r['row']) for r in hidden) if name == 'shadowed' else Counter()
        if name != 'shadowed':
            drop.update((name,row) for row in blocks[name])
        # Remove later duplicates first. Keep the original winner even within one block.
        kept, saved = [], 0
        for layer, rows in reversed(list(blocks.items())):
            for row in reversed(rows):
                if drop[layer,row]:
                    drop[layer,row] -= 1
                    saved += len(row.encode()) + 1
                else:
                    kept.append(row)
        trial = check('[Rule]\n' + '\n'.join(reversed(kept)) + '\nFINAL,PROXY\n', cases)
        changes = []
        if len(original['results']) != len(trial['results']):
            raise ValueError('Layer analysis lost routing results')
        for old, new in zip(original['results'], trial['results']):
            if not new['passed']:
                changes.append({'id':old['id'], 'host':old['host'], 'before':old['policy'],
                                'after':new['policy'], 'dns_before':old['routing_dns_requested'],
                                'dns_after':new['routing_dns_requested']})
        report['experiments'][name] = {
            'bytes_saved':saved, 'failed_cases':len(changes),
            'route_changes':sum(c['before'] != c['after'] for c in changes),
            'additional_dns':sum(c['dns_after'] and not c['dns_before'] for c in changes),
            'changes':changes}
    if report['experiments']['shadowed']['failed_cases']:
        raise ValueError('Shadow analysis changed an observed decision')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT/'.build/layers.json')
    args = parser.parse_args()
    report = analyze((ROOT/'dist/Shadowrocket.conf').read_text(),
                     json.loads((ROOT/'tests/routing_cases.json').read_text()))
    raw = (ROOT/'dist/compaction.json').read_bytes()
    expected = json.loads((ROOT/'dist/manifest.json').read_text())['compaction']
    proof = verify_compaction(source_blocks((ROOT/'dist/Shadowrocket.conf').read_text()), json.loads(raw))
    if (expected['sha256'] != hashlib.sha256(raw).hexdigest() or
            any(expected[k] != proof[k] for k in ('rows','bytes_saved'))):
        raise ValueError('Compaction manifest mismatch')
    if any(row['layer'] in ('REGIONAL','DIRECT','PROXY') for row in report['shadows']):
        raise ValueError('Dynamic domain rule still fully shadowed')
    report['compaction'] = proof
    print('verified compaction:', proof)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False)+'\n', encoding='utf-8')
    for name, row in report['experiments'].items():
        print(name, {k:v for k,v in row.items() if k != 'changes'})
    print('fully shadowed:', report['fully_shadowed'], 'same action:', report['same_action'])


if __name__ == '__main__':
    main()
