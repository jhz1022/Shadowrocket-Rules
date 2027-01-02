#!/usr/bin/env python3
"""Fail-closed, deterministic Shadowrocket builder. Python 3.9+, stdlib only."""
import argparse
import base64
import http.client
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import mihomo
import policy
import quarantine

ROOT = Path(__file__).resolve().parents[1]


class BuildError(ValueError):
    pass


def sha(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + '\n').encode()


@dataclass(frozen=True, order=True)
class Rule:
    kind: str
    value: str
    policy: str

    def line(self, resolve=False):
        extra = ',no-resolve' if not resolve and self.kind in ('IP-CIDR', 'IP-CIDR6', 'GEOIP') else ''
        return f'{self.kind},{self.value},{self.policy}{extra}'


def domain(value):
    value = value.lower().rstrip('.')
    try:
        value = value.encode('idna').decode('ascii')
    except UnicodeError as exc:
        raise BuildError('Invalid IDNA domain') from exc
    if not value or len(value) > 253:
        raise BuildError('Invalid domain length')
    if any(not re.fullmatch(r'[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?', x)
           for x in value.split('.')):
        raise BuildError(f'Invalid domain: {value!r}')
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise BuildError('IP literal in domain source')


def parents(value):
    labels = value.split('.')
    return ('.'.join(labels[i:]) for i in range(len(labels)))


def parse_community_archive(data, entry, attribute=None):
    """Read without extracting; implement upstream includes AND affiliations."""
    entry = entry.lower()
    attribute = attribute.lower() if attribute else None
    lists, includes = {}, {}
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
            for member in archive:
                total += member.size
                if total > 16 * 1024 * 1024 or member.size > 2 * 1024 * 1024:
                    raise BuildError('Domain archive uncompressed limit exceeded')
                match = re.fullmatch(r'[^/]+/data/([a-z0-9_!-]+)', member.name)
                if not match:
                    continue
                if not member.isfile() or member.size > 2 * 1024 * 1024:
                    raise BuildError('Invalid domain archive member')
                name = match[1]
                if name in lists:
                    raise BuildError('Duplicate archive member')
                lists[name] = []
                includes[name] = []
                text = archive.extractfile(member).read().decode('utf-8-sig')
                for index, raw in enumerate(text.splitlines(), 1):
                    line = raw.split('#', 1)[0].strip()
                    if not line:
                        continue
                    fields = line.split()
                    head, tokens = fields[0], fields[1:]
                    if any(not re.fullmatch(r'[@&][a-zA-Z0-9_!-]+', t) for t in tokens):
                        raise BuildError(f'{name}:{index}: invalid attribute/affiliation')
                    attrs = frozenset(t[1:].lower() for t in tokens if t.startswith('@'))
                    affiliates = tuple(t[1:].lower() for t in tokens if t.startswith('&'))
                    if head.lower().startswith('include:'):
                        target = head.split(':', 1)[1].lower()
                        if not re.fullmatch('[a-z0-9_!-]+', target) or affiliates:
                            raise BuildError('Invalid include')
                        includes[name].append((target, attrs))
                    else:
                        kind, sep, value = head.partition(':')
                        kind = kind.lower()
                        if not sep:
                            kind, value = 'domain', head
                        if kind not in ('domain', 'full', 'regexp', 'keyword') or not value:
                            raise BuildError(f'{name}:{index}: unknown domain syntax')
                        lists[name].append((kind, value, attrs, affiliates))
    except (tarfile.TarError, UnicodeError, EOFError) as exc:
        raise BuildError('Invalid domain archive') from exc
    if len(lists) < 1000:
        raise BuildError('Incomplete community archive')
    # Affiliation adds a record to a target list, including targets without files.
    affiliations = [(record, target) for records in lists.values() for record in records for target in record[3]]
    for record, target in affiliations:
        lists.setdefault(target, []).append(record)
    memo = {}

    def expand(name, stack=()):
        if name in memo:
            return memo[name]
        if name in stack or len(stack) > 64 or name not in lists:
            raise BuildError(f'Missing/cyclic/deep domain include: {name}')
        result = {(k, v, attrs) for k, v, attrs, _ in lists[name]}
        for target, filters in includes.get(name, []):
            for record in expand(target, stack + (name,)):
                attrs = record[2]
                if all((f[1:] not in attrs) if f.startswith('-') else (f in attrs) for f in filters):
                    result.add(record)
        memo[name] = result
        return result

    records = expand(entry)
    # Ads are not blocked: they simply follow other routing rules / FINAL.
    # Foreign-marked entries must not enter the DIRECT whitelist.
    lines = []
    for kind, value, attrs in sorted(records, key=lambda r: (r[0], r[1], sorted(r[2]))):
        if 'ads' in attrs or '!cn' in attrs:
            continue
        if attribute and attribute not in attrs:
            continue
        lines.append(f'{kind}:{value}')
    return ('\n'.join(lines) + '\n').encode()


def parse_public_suffixes(data):
    """Only ICANN registration boundaries; PRIVATE hosting is a separate policy."""
    try:
        lines = data.decode('utf-8-sig').splitlines()
    except UnicodeError as exc:
        raise BuildError('Public suffix list is not UTF-8') from exc
    begin, end = '// ===BEGIN ICANN DOMAINS===', '// ===END ICANN DOMAINS==='
    if lines.count(begin) != 1 or lines.count(end) != 1 or lines.index(begin) >= lines.index(end):
        raise BuildError('Missing or repeated ICANN public suffix section')
    result = set()
    for raw in lines[lines.index(begin) + 1:lines.index(end)]:
        if not raw.strip() or raw.lstrip().startswith('//'):
            continue
        line = raw.split()[0]  # PSL records end at the first whitespace.
        prefix = '*.' if line.startswith('*.') else '!' if line.startswith('!') else ''
        name = domain(line[len(prefix):])
        if '_' in name:
            raise BuildError('Invalid public suffix record')
        rule = prefix + name
        if rule in result:
            raise BuildError('Duplicate public suffix record')
        result.add(rule)
    if not result:
        raise BuildError('Empty ICANN public suffix section')
    for rule in result:
        if rule.startswith('!') and '*.' + rule[1:].partition('.')[2] not in result:
            raise BuildError('Public suffix exception without wildcard')
    return frozenset(result)


@lru_cache(maxsize=4)
def registry_boundaries(registry):
    # Also forbid a parent above a registry boundary, e.g. kawasaki.jp above
    # *.kawasaki.jp. Whitelisting that parent would cover unrelated registrants.
    return {p for rule in registry if not rule.startswith('!')
            for p in parents(rule.removeprefix('*.'))}


def registry_suffix(name, registry, boundaries=None):
    if '!' + name in registry:
        return False
    if boundaries is None:
        boundaries = registry_boundaries(registry)
    return ('.' not in name or name in boundaries
            or '*.' + name.partition('.')[2] in registry)


def default_registry():
    return parse_public_suffixes((ROOT / 'dist/inputs/registry.txt').read_bytes())


def parse_source(data, spec):
    """Accept only the reviewed source formats, never arbitrary YAML."""
    if spec['format'] == 'v2fly-archive':
        flattened = parse_community_archive(data, spec['path'].removeprefix('data/'), spec.get('attribute'))
        return parse_source(flattened, dict(spec, format='v2ray-direct'))
    if spec['format'] == 'loyal-direct':
        # Published bare records are suffixes; full: remains exact. Never widen
        # full: Apple CDN hosts or silently accept unsupported keyword syntax.
        try:
            lines = data.decode('utf-8-sig').splitlines()
        except UnicodeError as exc:
            raise BuildError('Invalid Loyalsoldier UTF-8') from exc
        normalized = '\n'.join(line if ':' in line or not line or line.startswith('#')
                               else 'domain:' + line for line in lines)
        return parse_source(normalized.encode(), dict(spec, format='v2ray-direct'))
    try:
        lines = data.decode('utf-8-sig').splitlines()
    except UnicodeError as exc:
        raise BuildError(f'{spec["id"]}: not UTF-8') from exc
    rules = set()
    rows = 0
    omitted, excluded = [], []
    if spec['format'] == 'public-suffix':
        rules = {Rule('PUBLIC-SUFFIX', value, 'VALIDATE') for value in parse_public_suffixes(data)}
        rows = len(rules)
    elif spec['format'] == 'clash-domain':
        if not lines or lines[0] != 'payload:':
            raise BuildError(f'{spec["id"]}: missing payload header')
        for index, line in enumerate(lines[1:], 2):
            if not line.strip() or line.lstrip().startswith('#'):
                continue
            match = re.fullmatch(r"""  - (['"])([^'"\\]+)\1""", line)
            if not match:
                raise BuildError(f'{spec["id"]}:{index}: unexpected domain format')
            value = match[2]
            kind = 'DOMAIN-SUFFIX' if value.startswith('+.') else 'DOMAIN'
            rules.add(Rule(kind, domain(value[2:] if kind == 'DOMAIN-SUFFIX' else value), spec['policy']))
            rows += 1
    elif spec['format'] == 'v2ray-direct':
        if spec['policy'] != 'DIRECT':
            raise BuildError('Regex omission is permitted only in the DIRECT source')
        for index, line in enumerate(lines, 1):
            if not line.strip() or line.startswith('#'):
                continue
            body, _, attributes = line.partition(':@')
            if ':@' in line and not re.fullmatch(r'[a-zA-Z0-9_!-]+(?:,@[a-zA-Z0-9_!-]+)*', attributes):
                raise BuildError(f'{spec["id"]}:{index}: invalid attributes')
            kind, separator, value = body.partition(':')
            if not separator or not value:
                raise BuildError(f'{spec["id"]}:{index}: missing typed value')
            tags = attributes.lower().split(',@') if attributes else []
            if not set(tags) <= {'cn', '!cn', 'ads', 'telemetry'} or len(set(tags)) != len(tags):
                raise BuildError(f'{spec["id"]}:{index}: unsupported attributes')
            if kind == 'regexp':
                # Shadowrocket has no verified equivalent domain-regex rule.
                # Omitting a DIRECT exception keeps the conservative PROXY default.
                if len(value) > 2048:
                    raise BuildError('Excessively long regular expression')
                omitted.append(body if tags == ['cn'] else line)
            elif kind in ('domain', 'full'):
                host = domain(value)
                if 'ads' in tags or '!cn' in tags:
                    excluded.append(line)
                    continue
                rules.add(Rule('DOMAIN-SUFFIX' if kind == 'domain' else 'DOMAIN', host, 'DIRECT'))
            else:
                raise BuildError(f'{spec["id"]}:{index}: unsupported V2Ray record type')
            rows += 1
        if len(omitted) > 100 or len(omitted) > rows * 0.01:
            raise BuildError('Unexpected proportion of omitted DIRECT regex rules')
    elif spec['format'] in ('cidr4', 'cidr6'):
        version = int(spec['format'][-1])
        nets = set()
        for index, line in enumerate(lines, 1):
            if not line.strip() or line.startswith('#'):
                continue
            try:
                net = ipaddress.ip_network(line, strict=True)
            except ValueError as exc:
                raise BuildError(f'{spec["id"]}:{index}: invalid canonical CIDR') from exc
            if '/' not in line or net.version != version or net.prefixlen == 0:
                raise BuildError(f'{spec["id"]}:{index}: incorrect IP family/default route')
            # A new default/supernet must not turn most of the Internet into DIRECT.
            if net.prefixlen < (8 if version == 4 else 16) or not net.is_global:
                raise BuildError(f'{spec["id"]}:{index}: non-public or excessively broad CIDR')
            nets.add(net)
            rows += 1
        kind = 'IP-CIDR' if version == 4 else 'IP-CIDR6'
        rules = {Rule(kind, str(n), spec['policy']) for n in nets}
    else:
        raise BuildError('Unsupported source format')
    count = len(rules)
    if not spec['min_records'] <= count <= spec['max_records']:
        raise BuildError(f'{spec["id"]}: unexpected unique count {count}')
    duplicates = rows - count - len(omitted)
    if rows and duplicates / rows > 0.05:
        raise BuildError(f'{spec["id"]}: more than 5% duplicate input records')
    stats = {'records': rows, 'unique': count, 'duplicates': duplicates, 'omitted_direct_regex': omitted}
    if excluded:
        stats['excluded_by_attribute'] = excluded
    return rules, stats


def minimize(rules):
    suffixes = {r.value for r in rules if r.kind == 'DOMAIN-SUFFIX'}
    result = set()
    for rule in rules:
        candidates = list(parents(rule.value))
        if rule.kind == 'DOMAIN-SUFFIX':
            candidates = candidates[1:]
        if not any(p in suffixes for p in candidates):
            result.add(rule)
    return result


def precise_direct(rules, config, registry=None):
    """A TLD/registry suffix is not evidence about an individual business."""
    excluded = set(config['direct_excluded_suffixes'])
    if not {'cn', 'com.cn', 'net.cn', 'org.cn'} <= excluded:
        raise BuildError('Missing registry-level DIRECT exclusions')
    registry = default_registry() if registry is None else registry
    allowed = set(config.get('direct_allowed_registry_suffixes', []))
    if allowed:
        raise BuildError('Unreviewed registry whitelist expansion')
    # A cache hit on an equal but separately decoded frozenset compares the
    # entire registry. Resolve the index once per batch, not once per domain.
    boundaries = registry_boundaries(registry)
    return {r for r in rules if r.value in allowed or not (r.kind == 'DOMAIN-SUFFIX'
            and (registry_suffix(r.value, registry, boundaries) or r.value in excluded))}


def resolve_conflicts(proxy, direct):
    """PROXY wins, even a broader suffix vs a more specific DIRECT entry."""
    p_suffix = {r.value: r for r in proxy if r.kind == 'DOMAIN-SUFFIX'}
    p_exact = {r.value: r for r in proxy if r.kind == 'DOMAIN'}
    d_suffix = {r.value: r for r in direct if r.kind == 'DOMAIN-SUFFIX'}
    kept, conflicts = set(), []
    for rule in sorted(direct):
        winner = next((p_suffix[p] for p in parents(rule.value) if p in p_suffix), None)
        if rule.kind == 'DOMAIN' and not winner:
            winner = p_exact.get(rule.value)
        if winner:
            conflicts.append({'direct': rule.line(), 'proxy': winner.line(), 'action': 'drop-direct'})
        else:
            kept.add(rule)
    for rule in sorted(proxy):
        ancestor = next((d_suffix[p] for p in parents(rule.value) if p in d_suffix), None)
        if ancestor and ancestor in kept:
            conflicts.append({'direct': ancestor.line(), 'proxy': rule.line(), 'action': 'proxy-first-exception'})
    return kept, sorted(conflicts, key=lambda x: (x['direct'], x['proxy'], x['action']))


def domain_overlap(a, b):
    """Whether two exact/suffix rules can match at least one common hostname."""
    if a.kind == b.kind == 'DOMAIN':
        return a.value == b.value
    if a.kind == 'DOMAIN':
        return a.value == b.value or a.value.endswith('.' + b.value)
    if b.kind == 'DOMAIN':
        return b.value == a.value or b.value.endswith('.' + a.value)
    return (a.value == b.value or a.value.endswith('.' + b.value)
            or b.value.endswith('.' + a.value))


def reviewed_rules(overrides, archive=None):
    """Local reviewed policy is independent of upstream minimization/classification."""
    if set(overrides) - {'omit_ordinary_direct_suffixes', 'exact_only_direct_hosts', 'proxy_exact'} != {'schema', 'proxy_suffix', 'lan_domains', 'direct_exceptions'} or overrides['schema'] != 2:
        raise BuildError('Unknown reviewed-policy schema')
    omitted = overrides.get('omit_ordinary_direct_suffixes', [])
    if (not isinstance(omitted, list) or any(not isinstance(h, str) or '.' not in h or domain(h) != h
                                             for h in omitted) or len(set(omitted)) != len(omitted)):
        raise BuildError('Invalid ordinary DIRECT suffix exclusions')
    if not isinstance(overrides['proxy_suffix'], list) or not overrides['proxy_suffix']:
        raise BuildError('Missing protected proxy domains')
    protected = {Rule('DOMAIN-SUFFIX', domain(x), 'PROXY') for x in overrides['proxy_suffix']}
    if len(protected) != len(overrides['proxy_suffix']):
        raise BuildError('Duplicate protected proxy domain')
    exact = overrides.get('proxy_exact', [])
    if (not isinstance(exact, list) or any(not isinstance(h, str) or '.' not in h or domain(h) != h for h in exact)
            or len(set(exact)) != len(exact)):
        raise BuildError('Invalid protected proxy hosts')
    protected.update(Rule('DOMAIN', h, 'PROXY') for h in exact)
    result, ids, seen, evidence_cache = {}, set(), set(), {}
    broad = {'cn', 'com', 'net', 'org', 'com.cn', 'net.cn', 'org.cn', 'co.uk',
             'apple.com', 'microsoft.com', 'cloudflare.net',
             'cloudflare.com', 'akadns.net', 'akamaiedge.net', 'akamaihd.net', 'cloudfront.net'}
    for section in ('lan_domains', 'direct_exceptions'):
        groups = overrides[section]
        if not isinstance(groups, list) or not groups:
            raise BuildError('Missing reviewed-policy groups')
        entries = {}
        for group in groups:
            required = {'id', 'type', 'domains', 'reason', 'evidence'}
            if not isinstance(group, dict) or not required <= set(group) or set(group) - required - {'community_check'}:
                raise BuildError('Invalid reviewed group fields')
            ident = group['id']
            if not isinstance(ident, str) or not re.fullmatch('[a-z0-9-]+', ident) or ident in ids:
                raise BuildError('Invalid/duplicate reviewed group ID')
            ids.add(ident)
            kind = group['type']
            if kind not in ('DOMAIN', 'DOMAIN-SUFFIX') or (section == 'lan_domains' and kind != 'DOMAIN'):
                raise BuildError('Reviewed rules must be exact or approved domain families')
            if not isinstance(group['reason'], str) or not group['reason'].strip() or '\n' in group['reason']:
                raise BuildError('Missing reviewed-policy rationale')
            evidence = group['evidence']
            if (not isinstance(evidence, list) or not evidence
                    or any(not isinstance(u, str) or not re.fullmatch(r'https://[^\s]+', u) for u in evidence)):
                raise BuildError('Missing HTTPS policy evidence')
            values = group['domains']
            if not isinstance(values, list) or not values or len(values) > 100:
                raise BuildError('Invalid reviewed domain list')
            witness = None
            if 'community_check' in group:
                check = group['community_check']
                if (not isinstance(check, dict) or set(check) - {'entry', 'attribute'}
                        or not re.fullmatch('[a-z0-9_!-]+', check.get('entry', ''))
                        or ('attribute' in check and check['attribute'] != 'cn')):
                    raise BuildError('Invalid community evidence selector')
                if archive is not None:
                    key = (check['entry'], check.get('attribute'))
                    if key not in evidence_cache:
                        data = parse_community_archive(archive, *key)
                        evidence_cache[key], _ = parse_source(data, {'id': ident, 'format': 'v2ray-direct',
                            'policy': 'DIRECT', 'min_records': 1, 'max_records': 50000})
                    witness = evidence_cache[key]
            for value in values:
                if not isinstance(value, str) or domain(value) != value or '.' not in value or value in broad:
                    raise BuildError('Unsafe broad/noncanonical reviewed domain')
                rule = Rule(kind, value, 'DIRECT')
                if rule in seen:
                    raise BuildError('Duplicate reviewed rule')
                seen.add(rule)
                if any(domain_overlap(rule, p) for p in protected):
                    raise BuildError(f'Reviewed DIRECT intersects protected proxy: {value}')
                if witness is not None and not any(
                        (w.kind == 'DOMAIN-SUFFIX' and (value == w.value or value.endswith('.' + w.value)))
                        or (w.kind == kind == 'DOMAIN' and value == w.value) for w in witness):
                    raise BuildError(f'Reviewed domain lost its upstream evidence: {value}')
                entries[rule] = ident
        result[section] = entries
    if len(seen) > 250:
        raise BuildError('Reviewed policy exceeds small-list budget')
    exact_hosts = overrides.get('exact_only_direct_hosts', [])
    if not isinstance(exact_hosts, list) or any(
            not isinstance(host, str) or Rule('DOMAIN', host, 'DIRECT') not in result['direct_exceptions']
            for host in exact_hosts) or len(set(exact_hosts)) != len(exact_hosts):
        raise BuildError('Exact-only hosts require a reviewed exact DIRECT rule')
    return result, protected


def match_rules(rules, host, address=None, port=None):
    """Textual first-match model. Does not simulate Shadowrocket's DNS/TUN."""
    host = host.lower().rstrip('.')
    ip = ipaddress.ip_address(address) if address else None
    for line in rules:
        parts = line.split(',')
        kind = parts[0]
        if kind == 'FINAL':
            return parts[1]
        value, policy = parts[1:3]
        if kind == 'DST-PORT' and port is not None and int(value) == port:
            return policy
        if kind == 'DOMAIN' and host == value:
            return policy
        if kind == 'DOMAIN-SUFFIX' and (host == value or host.endswith('.' + value)):
            return policy
        if kind == 'DOMAIN-KEYWORD' and value in host:
            return policy
        if kind in ('IP-CIDR', 'IP-CIDR6') and ip:
            net = ipaddress.ip_network(value)
            if ip.version == net.version and ip in net:
                return policy
    raise BuildError('No FINAL rule')


def rule_lines(conf):
    section, result = None, []
    for raw in conf.splitlines():
        line = raw.strip()
        if line.startswith('['):
            section = line
        elif section == '[Rule]' and line and not line.startswith('#'):
            result.append(line)
    return result


def quarantine_rules(rows, reviewed, registry):
    omitted, protected = set(), set()
    boundaries = registry_boundaries(registry)
    for row in rows:
        host = row['host']
        if (not isinstance(host, str) or domain(host) != host or '.' not in host
                or registry_suffix(host, registry, boundaries)):
            raise BuildError('Invalid quarantine domain')
        if row['action'] == 'omit':
            omitted.add(Rule(row['kind'], host, 'DIRECT'))
        else:
            rule = Rule(row['kind'], host, 'PROXY')
            if any(domain_overlap(rule, local) for group in reviewed.values() for local in group):
                raise BuildError('Quarantine intersects reviewed DIRECT: ' + host)
            protected.add(rule)
    return omitted, protected


def validate(conf, overrides=None, registry=None, pending=None):
    registry = default_registry() if registry is None else registry
    if overrides is None:
        overrides = json.loads((ROOT / 'config/overrides.json').read_text())
        if pending is None:
            pending = quarantine.read(json.loads((ROOT / 'dist/manifest.json').read_text()))
    reviewed, protected = reviewed_rules(overrides)
    protected.update(quarantine_rules(pending or [], reviewed, registry)[1])
    sections = re.findall(r'^\[([^\]]+)\]$', conf, flags=re.M)
    if sections != ['General', 'Rule', 'Host'] or '{{' in conf or '\r' in conf:
        raise BuildError('Unexpected sections, template token, or encoding')
    general = conf.split('[General]\n', 1)[1].split('[Rule]', 1)[0]
    settings = {}
    for line in general.splitlines():
        if not line.strip() or line.startswith('#'):
            continue
        if ' = ' not in line:
            raise BuildError('Malformed General setting')
        key, value = line.split(' = ', 1)
        if key in settings:
            raise BuildError('Duplicate General setting')
        settings[key] = value
    required = {
        'skip-proxy': 'localhost, *.local, *.lan, *.home.arpa, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16',
        'tun-excluded-routes': '10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255/32, ::1/128, fc00::/7, fe80::/10, ff00::/8',
        'private-ip-answer': 'true',
        'dns-server': 'https://1.1.1.1/dns-query#proxy, https://8.8.8.8/dns-query#proxy',
        'fallback-dns-server': 'https://8.8.8.8/dns-query#proxy',
        'proxy-dns-server': 'https://223.5.5.5/dns-query, https://223.6.6.6/dns-query',
        'dns-fallback': 'false', 'dns-direct-system': 'true',
        'dns-direct-fallback-proxy': 'false', 'always-ip-address': 'false',
        'use-local-host-item-for-proxy': 'false', 'ipv6': 'false',
        'prefer-ipv6': 'false',
        'hijack-dns': '*:53',
        'bypass-system': 'false', 'udp-policy-not-supported-behaviour': 'REJECT'
    }
    if settings != required:
        raise BuildError('DNS/routing baseline changed: update the design and validator together')
    hosts = [line.strip() for line in conf.split('[Host]\n', 1)[-1].splitlines()
             if line.strip() and not line.lstrip().startswith('#')]
    if hosts != ['localhost = 127.0.0.1']:
        raise BuildError('Unexpected Host mappings')
    markers = ['# BEGIN LAN', '# END LAN', '# BEGIN DNS GUARD', '# END DNS GUARD',
               '# BEGIN LOCAL NAMES', '# END LOCAL NAMES', '# BEGIN PROTECTED', '# END PROTECTED',
               '# BEGIN REVIEWED DIRECT', '# END REVIEWED DIRECT', '# BEGIN REGIONAL', '# END REGIONAL',
               '# BEGIN DIRECT', '# END DIRECT',
               '# BEGIN PROXY', '# END PROXY', '# BEGIN CHINA IP', '# END CHINA IP', 'FINAL,PROXY']
    offsets = [conf.index(m) for m in markers]
    if offsets != sorted(offsets) or any(conf.count(m) != 1 for m in markers):
        raise BuildError('Wrong routing block order')
    rules = rule_lines(conf)
    if not rules or rules[-1] != 'FINAL,PROXY' or len(rules) != len(set(rules)):
        raise BuildError('Duplicate rules or incorrect FINAL')
    guard = conf.split('# BEGIN DNS GUARD\n')[1].split('# END DNS GUARD')[0]
    guard_rules = [x for x in guard.splitlines() if x and not x.startswith('#')]
    if guard_rules != ['DST-PORT,53,REJECT']:
        raise BuildError('Missing or weakened port-53 DNS guard')
    protected_block = conf.split('# BEGIN PROTECTED\n')[1].split('# END PROTECTED')[0]
    if set(protected_block.splitlines()) != {r.line() for r in protected}:
        raise BuildError('Protected service block differs from policy')
    for section, marker in [('lan_domains', 'LOCAL NAMES'), ('direct_exceptions', 'REVIEWED DIRECT')]:
        actual = conf.split(f'# BEGIN {marker}\n')[1].split(f'# END {marker}')[0]
        actual = [x for x in actual.splitlines() if x and not x.startswith('#')]
        if set(actual) != {r.line() for r in reviewed[section]} or len(actual) != len(set(actual)):
            raise BuildError(f'Reviewed block differs from approved policy: {marker}')
    resolving_ip_rules = set(conf.split('# BEGIN CHINA IP\n')[1].split('# END CHINA IP')[0].splitlines())
    boundaries = registry_boundaries(registry)
    for line in rules[:-1]:
        # This single security guard is the only permitted REJECT rule.
        # Upstream domain/IP data still cannot inject blocking policies.
        if line == 'DST-PORT,53,REJECT':
            continue
        parts = line.split(',')
        if len(parts) not in (3, 4) or parts[2] not in ('DIRECT', 'PROXY'):
            raise BuildError('Unexpected rule/policy')
        if parts[0] in ('DOMAIN', 'DOMAIN-SUFFIX'):
            if len(parts) != 3 or domain(parts[1]) != parts[1]:
                raise BuildError('Malformed domain rule')
            reserved = {'local', 'lan', 'home.arpa', 'in-addr.arpa', 'ip6.arpa', 'gov.cn', 'edu.cn'}
            if parts[2] == 'DIRECT' and parts[0] == 'DOMAIN-SUFFIX' and (
                    parts[1] not in reserved and registry_suffix(parts[1], registry, boundaries)):
                raise BuildError('Registry-level DIRECT rule is forbidden')
        elif parts[0] in ('IP-CIDR', 'IP-CIDR6'):
            if line in resolving_ip_rules:
                if len(parts) != 3:
                    raise BuildError('China IP fallback must allow DNS resolution')
            elif len(parts) != 4 or parts[3] != 'no-resolve':
                raise BuildError('LAN IP rule must not trigger DNS resolution')
            net = ipaddress.ip_network(parts[1], strict=True)
            if net.version != (4 if parts[0] == 'IP-CIDR' else 6):
                raise BuildError('Incorrect rule IP family')
        else:
            raise BuildError('Unsupported rule type (no remote sets, scripts or GEOIP)')
    # Validate policy inside each dynamic block, not only the canary endpoints.
    for block, policy in [('PROTECTED', 'PROXY'), ('REGIONAL', 'DIRECT'),
                          ('PROXY', 'PROXY'), ('DIRECT', 'DIRECT'), ('CHINA IP', 'DIRECT')]:
        content = conf.split(f'# BEGIN {block}\n')[1].split(f'# END {block}')[0]
        if not content.strip() or any(x.split(',')[2] != policy for x in content.splitlines()):
            raise BuildError(f'Invalid {block} block')
    canaries = [('www.baidu.com', None, 'DIRECT'), ('www.taobao.com', None, 'DIRECT'),
                ('www.qq.com', None, 'DIRECT'),
                ('short.weixin.qq.com', None, 'DIRECT'),
                ('long.weixin.qq.com', None, 'DIRECT'),
                ('wx.qlogo.cn', None, 'DIRECT'), ('mmbiz.qpic.cn', None, 'DIRECT'),
                ('www.google.com', None, 'PROXY'),
                ('github.com', None, 'PROXY'), ('chatgpt.com', None, 'PROXY'),
                ('api.openai.com', None, 'PROXY'), ('www.google.cn', None, 'DIRECT'),
                ('fresh-unlisted.invalid', None, 'PROXY'),
                ('fresh-unlisted.cn', None, 'PROXY'),
                ('fresh-unlisted.com.cn', None, 'PROXY'),
                ('fresh-unlisted.in.th', None, 'PROXY'),
                ('fresh-unlisted.xn--fiqs8s', None, 'PROXY'),
                ('cn.bing.com', None, 'DIRECT'), ('sydney.bing.com', None, 'PROXY'),
                ('copilot.microsoft.com', None, 'PROXY'), ('claude.ai', None, 'PROXY'),
                ('gateway.icloud.com.cn', None, 'DIRECT'),
                ('alibaba.cdn.steampipe.steamcontent.com', None, 'DIRECT'),
                ('steamcommunity.com', None, 'PROXY'),
                ('printer.local', None, 'DIRECT'), ('nas.home.arpa', None, 'DIRECT'),
                ('', '192.168.1.1', 'DIRECT'), ('', '223.5.5.5', 'DIRECT'),
                ('', '2400:3200::1', 'DIRECT'), ('', '1.1.1.1', 'PROXY'),
                ('', '2606:4700:4700::1111', 'PROXY')]
    for host, ip, expected in canaries:
        if match_rules(rules, host, ip) != expected:
            raise BuildError(f'Routing canary failed: {host or ip}')
    dns_canaries = [('223.5.5.5', 'REJECT'), ('119.29.29.29', 'REJECT'),
                    ('9.9.9.9', 'REJECT'), ('2606:4700:4700::1111', 'REJECT'),
                    ('192.168.1.1', 'DIRECT'), ('fe80::1', 'DIRECT')]
    for address, expected in dns_canaries:
        if match_rules(rules, '', address, port=53) != expected:
            raise BuildError(f'DNS fallback rule failed: {address}')
    for section, entries in reviewed.items():
        for rule in entries:
            host = rule.value
            if match_rules(rules, host, port=443) != 'DIRECT':
                raise BuildError(f'Reviewed route failed: {host}')
            if match_rules(rules, host, port=53) != 'REJECT':
                raise BuildError(f'Reviewed route bypasses DNS guard: {host}')
    return {'rules': len(rules), 'types': dict(sorted(Counter(x.split(',')[0] for x in rules).items())),
            'routing_canaries': len(canaries), 'dns_port_canaries': len(dns_canaries),
            'reviewed_route_canaries': sum(len(x) for x in reviewed.values())}


class DownloadError(BuildError):
    """Network failure after retries, distinct from invalid source data."""


def download(url, limit=8388608, token=None, attempts=3):
    if not url.startswith('https://'):
        raise BuildError('HTTPS required')
    for attempt in range(attempts):
        try:
            headers = {'User-Agent': 'Shadowrocket-Rules-builder/1'}
            if token and url.startswith('https://api.github.com/'):
                headers['Authorization'] = f'Bearer {token}'
            request = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(request, timeout=30) as response:
                if not response.geturl().startswith('https://'):
                    raise BuildError('Insecure download redirect')
                data = response.read(limit + 1)
                if not data or len(data) > limit:
                    raise BuildError('Empty or oversized download')
                return data
        except (urllib.error.URLError, TimeoutError, OSError, http.client.IncompleteRead) as exc:
            if attempt + 1 == attempts:
                # Do not print tokens or URLs supplied by external error bodies.
                reason = f'HTTP {exc.code}' if isinstance(exc, urllib.error.HTTPError) else type(exc).__name__
                raise DownloadError(f'Download failed after {attempts} attempts ({reason}): {url}') from exc
            time.sleep(2 ** attempt)


def fetch_snapshot(spec, revision, url, limit):
    """Retry a pinned CIDR file via GitHub Contents only on transport failure."""
    try:
        return download(url, limit=limit)
    except DownloadError as exc:
        if spec.get('format') not in ('cidr4', 'cidr6'):
            raise
        print(f'{exc}. Trying GitHub Contents at the same revision.', file=sys.stderr)
    path = spec['path']
    endpoint = f'https://api.github.com/repos/{spec["repository"]}/contents/{path}?ref={revision}'
    # The Contents API returns Base64 for files up to 1 MiB. Fail closed
    # on an unsupported representation, wrong path, or incomplete response.
    raw = download(endpoint, limit=2 * 1024 * 1024, token=os.environ.get('GH_TOKEN'))
    item = json.loads(raw)
    if (not isinstance(item, dict) or item.get('type') != 'file' or item.get('path') != path
            or item.get('encoding') != 'base64' or not isinstance(item.get('content'), str)
            or type(item.get('size')) is not int or not 0 < item['size'] <= limit):
        raise BuildError('Invalid pinned Contents response')
    data = base64.b64decode(''.join(item['content'].splitlines()), validate=True)
    blob = hashlib.sha1(f'blob {len(data)}\0'.encode() + data, usedforsecurity=False).hexdigest()
    if len(data) != item['size'] or blob != item.get('sha'):
        raise BuildError('Pinned Contents size or Git blob mismatch')
    return data


def fetch_inputs(config):
    revisions, inputs, metadata, downloads = {}, {}, {}, {}
    for spec in config['sources']:
        repo, ref = spec['repository'], spec['ref']
        key = (repo, ref)
        if key not in revisions:
            url = f'https://api.github.com/repos/{repo}/git/ref/heads/{ref}'
            obj = json.loads(download(url, token=os.environ.get('GH_TOKEN')))['object']
            if obj['type'] != 'commit' or not re.fullmatch('[a-f0-9]{40}', obj['sha']):
                raise BuildError('Invalid upstream revision')
            revisions[key] = obj['sha']
        revision = revisions[key]
        url = (f'https://codeload.github.com/{repo}/tar.gz/{revision}' if spec.get('format') == 'v2fly-archive'
               else f'https://raw.githubusercontent.com/{repo}/{revision}/{spec["path"]}')
        if url not in downloads:
            downloads[url] = fetch_snapshot(spec, revision, url, config['max_bytes'])
        inputs[spec['id']] = downloads[url]
        metadata[spec['id']] = {'revision': revision, 'url': url}
    return inputs, metadata


def offline_inputs(output, config):
    manifest = json.loads((output / 'manifest.json').read_text())
    inputs, metadata = {}, {}
    for spec in config['sources']:
        ident = spec['id']
        data = (output / 'inputs' / snapshot_name(spec)).read_bytes()
        if sha(data) != manifest['sources'][ident]['sha256']:
            raise BuildError(f'{ident}: offline snapshot hash mismatch')
        inputs[ident] = data
        metadata[ident] = {k: manifest['sources'][ident][k] for k in ('revision', 'url')}
    return inputs, metadata


def snapshot_name(spec):
    return spec['id'] + ('.tar.gz' if spec['format'] == 'v2fly-archive' else '.txt')


def generate(config, template, overrides, inputs, metadata, baseline=None, mihomo_settings=None, pending=None):
    all_rules, sources = {}, {}
    for spec in config['sources']:
        ident = spec['id']
        data = inputs[ident]
        if not data or len(data) > config['max_bytes']:
            raise BuildError(f'{ident}: empty or oversized input')
        rules, stats = parse_source(data, spec)
        if baseline and ident in baseline['sources']:
            old = baseline['sources'][ident]['unique']
            ratio = stats['unique'] / old
            if not config['min_ratio'] <= ratio <= config['max_ratio']:
                raise BuildError(f'{ident}: abnormal change {old} -> {stats["unique"]}')
        all_rules[ident] = rules
        sources[ident] = {**stats, **metadata[ident], 'sha256': sha(data),
                          'bytes': len(data), 'license': spec['license']}
    reviewed, protected = reviewed_rules(overrides, inputs['direct'])
    registry = frozenset(r.value for r in all_rules['registry'])
    if pending is None:
        pending = quarantine.read(baseline)
    held, forced = quarantine_rules(pending, reviewed, registry)
    protected.update(forced)
    proxy = minimize(all_rules['proxy']) - protected
    ordinary = all_rules['direct'] | all_rules['enhanced']
    # Drop only the reviewed source rows, before minimization can erase child rules.
    omitted = {Rule('DOMAIN-SUFFIX', host, 'DIRECT') for host in overrides.get('omit_ordinary_direct_suffixes', [])}
    # Preserve separately listed children; discard only the unreviewed parent suffix.
    broad = {Rule('DOMAIN-SUFFIX', host, 'DIRECT') for host in overrides.get('exact_only_direct_hosts', [])}
    regional_raw = all_rules['regional'] | all_rules['apple_cn']
    combined = ordinary | regional_raw
    excluded_registry = combined - precise_direct(combined, config, registry)
    direct = minimize(ordinary - omitted - broad - held - excluded_registry)
    regional = minimize(regional_raw - broad - held - excluded_registry)
    regional, regional_conflicts = resolve_conflicts(protected, regional)
    direct, conflicts = resolve_conflicts(protected, direct)
    for item in conflicts:
        item['stage'] = 'ordinary-sources'
    # Explicit local policy remains separate, so .cn minimization cannot erase it.
    explicit = set().union(*reviewed.values())
    regional -= explicit
    direct -= regional
    proxy = {r for r in proxy if not (r.kind == 'DOMAIN' and Rule(r.kind, r.value, 'DIRECT') in explicit)}
    direct -= explicit
    for item in regional_conflicts:
        item['stage'] = 'protected-over-regional'
    conflicts.extend(regional_conflicts)
    # Record every regional override of an ordinary proxy suffix, including
    # exact hosts. This is generated from whole categories, not brand patches.
    p_suffix = {r.value: r for r in proxy if r.kind == 'DOMAIN-SUFFIX'}
    p_exact = {r.value: r for r in proxy if r.kind == 'DOMAIN'}
    for r in sorted(regional | direct):
        hits = [p_suffix[p] for p in parents(r.value) if p in p_suffix]
        if r.value in p_exact:
            hits.append(p_exact[r.value])
        for p in hits:
            conflicts.append({'stage': 'regional-policy' if r in regional else 'enhanced-whitelist',
                              'action': 'whitelist-direct-override',
                              'direct': r.line(), 'proxy': p.line()})
    direct_suffix = {r.value: r for r in regional | direct if r.kind == 'DOMAIN-SUFFIX'}
    # Only reviewed suffixes need a reverse lookup of proxy descendants.
    descendants = {r.value: [] for r in explicit if r.kind == 'DOMAIN-SUFFIX'}
    for p in sorted(proxy):
        for name in parents(p.value):
            if name in descendants:
                descendants[name].append(p)
        for name in parents(p.value):
            if name in direct_suffix and name != p.value:
                conflicts.append({'stage': 'enhanced-whitelist', 'action': 'whitelist-parent-override',
                                  'direct': direct_suffix[name].line(), 'proxy': p.line()})
                break
    for entries in reviewed.values():
        for rule, ident in sorted(entries.items()):
            hits = {p_suffix[h] for h in parents(rule.value) if h in p_suffix}
            if rule.kind == 'DOMAIN-SUFFIX':
                hits.update(descendants[rule.value])
            elif rule.value in p_exact:
                hits.add(p_exact[rule.value])
            for p in sorted(hits):
                conflicts.append({'action': 'reviewed-direct-override', 'stage': 'reviewed-policy', 'group': ident,
                                  'direct': rule.line(), 'proxy': p.line()})
    # Never let an upstream entry duplicate or shadow reserved local namespaces.
    reserved = {'local', 'lan', 'home.arpa', 'in-addr.arpa', 'ip6.arpa', 'localhost'}
    for rule in proxy | direct | regional | protected:
        if any(p in reserved for p in parents(rule.value)):
            raise BuildError('Upstream intrudes into reserved local namespace')
    ip_rules = set()
    coverage = {}
    for ident in ('china4', 'china6'):
        nets = [ipaddress.ip_network(r.value) for r in all_rules[ident]]
        nets = list(ipaddress.collapse_addresses(nets))
        coverage[ident] = sum(n.num_addresses for n in nets)
        if baseline:
            old = baseline['ip_coverage'][ident]
            ratio = coverage[ident] / old
            if not config['min_ratio'] <= ratio <= config['max_ratio']:
                raise BuildError(f'{ident}: abnormal covered address change')
        kind = 'IP-CIDR' if ident == 'china4' else 'IP-CIDR6'
        ip_rules.update(Rule(kind, str(net), 'DIRECT') for net in nets)
    try:
        blocks, content, covered = policy.compile_blocks(template, {
            'LOCAL NAMES': reviewed['lan_domains'], 'PROTECTED': protected,
            'REGIONAL': regional, 'REVIEWED DIRECT': reviewed['direct_exceptions'],
            'PROXY': proxy, 'DIRECT': direct, 'CHINA IP': ip_rules})
    except ValueError as exc:
        raise BuildError(str(exc)) from exc
    stats = validate(content, overrides, registry, pending)
    if stats['rules'] > config['max_output_rules'] or len(content.encode()) > config['max_output_bytes']:
        raise BuildError('Output exceeds reviewed client size budget')
    manifest = {'schema': 1, 'sources': sources, 'ip_coverage': coverage,
                'quarantine': pending, 'quarantine_sha256': quarantine.checksum(pending),
                'omitted_ordinary_direct_suffixes': sorted(r.value for r in ordinary & omitted),
                'excluded_registry_direct': sorted(r.line() for r in excluded_registry),
                'config_sha256': sha(content.encode()),
                'generator_sha256': sha(Path(__file__).read_bytes()),
                'template_sha256': sha(template.encode()),
                'sources_spec_sha256': sha(json_bytes(config)),
                'overrides_sha256': sha(json_bytes(overrides)),
                'output': stats, 'conflicts': len(conflicts)}
    files = {'Shadowrocket.conf': content.encode(), 'manifest.json': json_bytes(manifest),
             'conflicts.json': json_bytes(conflicts), 'compaction.json': json_bytes(covered)}
    manifest['compaction'] = {'rows': len(covered), 'sha256': sha(files['compaction.json']),
                              'bytes_saved': sum(len(row['row'].encode()) + 1 for row in covered)}
    files.update({f'inputs/{snapshot_name(spec)}': inputs[spec['id']] for spec in config['sources']})
    manifest['policy_compiler_sha256'] = sha(Path(policy.__file__).read_bytes())
    files.update(mihomo.generate(content, mihomo_settings, blocks=blocks))
    manifest['mihomo_manifest_sha256'] = sha(files['mihomo/manifest.json'])
    files['manifest.json'] = json_bytes(manifest)
    return files


def atomic_write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(name, 0o644)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def run(root=ROOT, output=None, offline=False, check=False, report_dir=None):
    output = output or root / 'dist'
    config = json.loads((root / 'sources/sources.json').read_text())
    template = (root / 'config/template.conf').read_text()
    overrides = json.loads((root / 'config/overrides.json').read_text())
    mihomo_settings = json.loads((root / 'config/mihomo.json').read_text())
    previous_dist = output if (output / 'manifest.json').exists() else root / 'dist'
    old_manifest = previous_dist / 'manifest.json'
    baseline = json.loads(old_manifest.read_text()) if old_manifest.exists() else None
    inputs, metadata = offline_inputs(output, config) if offline else fetch_inputs(config)
    def generate_candidate(pending, held=()):
        selected, provenance = inputs.copy(), metadata.copy()
        if held:
            if not set(held) <= {'china4', 'china6'}:
                raise BuildError('Only a reviewed IP family can be pinned')
            previous, previous_meta = offline_inputs(previous_dist, config)
            for ident in held:
                selected[ident] = previous[ident]
                provenance[ident] = previous_meta[ident]
        return generate(config, template, overrides, selected, provenance, baseline, mihomo_settings, pending)

    files = generate_candidate(quarantine.read(baseline))
    source_changes = False
    if not offline:
        # The independent audit imports this builder. Delay loading it until the
        # complete candidate is available, keeping offline builds network-free.
        import review_update
        files, source_changes = review_update.review(root, previous_dist, files, generate_candidate, report_dir)
    conf_path = output / 'Shadowrocket.conf'
    unchanged = conf_path.exists() and conf_path.read_bytes() == files['Shadowrocket.conf']
    if check:
        # --check proves exact reproducibility including audit files and input hashes.
        if any(not (output / name).exists() or (output / name).read_bytes() != data
               for name, data in files.items()):
            raise BuildError('Generated files differ; rebuild before publishing')
        print('CHECK_OK: complete configuration and provenance reproduce exactly')
        return False
    # Revision-only changes are not publications. Keep the last published provenance.
    identity = ('generator_sha256', 'policy_compiler_sha256', 'template_sha256',
                'sources_spec_sha256', 'overrides_sha256', 'mihomo_manifest_sha256',
                'quarantine_sha256', 'compaction')
    candidate = json.loads(files['manifest.json'])
    if (not source_changes and unchanged and baseline
            and all(baseline.get(k) == candidate.get(k) for k in identity)
            and all((output / name).exists() and (output / name).read_bytes() == data
                    for name, data in files.items() if name.startswith('mihomo/')
                    or name in ('conflicts.json', 'compaction.json'))):
        print('NO_CHANGE: keeping published configuration and its source snapshots')
        return False
    # No mutation occurs before ALL downloads, parsing, gates and canaries pass.
    # Config is replaced last and atomically; a Git commit publishes the whole set.
    for name, data in files.items():
        if name != 'Shadowrocket.conf':
            atomic_write(output / name, data)
    atomic_write(conf_path, files['Shadowrocket.conf'])
    stats = json.loads(files['manifest.json'])['output']
    print('BUILT:', json.dumps(stats, sort_keys=True))
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--offline', action='store_true', help='Use verified dist/inputs snapshots')
    parser.add_argument('--check', action='store_true', help='Compare, never write (normally with --offline)')
    parser.add_argument('--output', type=Path, default=ROOT / 'dist')
    parser.add_argument('--report-dir', type=Path, default=ROOT / '.build/update-review')
    args = parser.parse_args()
    try:
        run(output=args.output, offline=args.offline, check=args.check, report_dir=args.report_dir)
    except (BuildError, OSError, KeyError, ValueError) as exc:
        print(f'BUILD FAILED: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
