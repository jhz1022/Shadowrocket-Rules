#!/usr/bin/env python3
"""Measure first-match coverage and the cost of removing layers, without editing dist."""
import argparse
from collections import Counter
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
        for old, new in zip(original['results'], trial['results'], strict=True):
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
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False)+'\n', encoding='utf-8')
    for name, row in report['experiments'].items():
        print(name, {k:v for k,v in row.items() if k != 'changes'})
    print('fully shadowed:', report['fully_shadowed'], 'same action:', report['same_action'])


if __name__ == '__main__':
    main()
