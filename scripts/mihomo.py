#!/usr/bin/env python3
"""Deterministic Mihomo policy output for Clash Verge Rev.

No network, credentials, new upstream lists, or second routing classifier.
The small YAML emitter only serializes JSON-compatible values; independent
PyYAML and native Mihomo checks validate the serialized artifacts.
"""
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import warnings
import zlib

from policy import BLOCKS, source_blocks

ROOT = Path(__file__).resolve().parents[1]
WINDOWS = ('www.msftconnecttest.com', 'dns.msftncsi.com')
MAX_BYTES = 3840 * 1024


def digest(data):
    return hashlib.sha256(data).hexdigest()


def payload_rows(values):
    """Anchor line breaks to content so a single insertion does not reflow a whole set."""
    start = 0
    for end, value in enumerate(values, 1):
        if (end == len(values) or end - start == 24
                or (isinstance(value, str) and zlib.crc32(value.encode()) % 16 == 0)):
            yield start, end
            start = end


def yaml_bytes(value):
    """Emit ordinary, alias-free YAML with JSON-escaped string scalars."""
    def scalar(item):
        if not isinstance(item, (str, int, bool, type(None))):
            raise ValueError('Unsupported YAML scalar')
        return json.dumps(item, ensure_ascii=False)

    def key(item):
        return item if re.fullmatch(r'[a-z][a-z0-9_-]*', item) else scalar(item)

    def emit(item, indent=0):
        pad = ' ' * indent
        if isinstance(item, dict):
            for name, val in item.items():
                head = pad + key(name) + ':'
                if isinstance(val, (dict, list)) and val:
                    yield head
                    if name == 'payload' and isinstance(val, list):
                        # Quoted, bounded-length flow rows keep the atomic subscription small.
                        for start, end in payload_rows(val):
                            prefix = '[' if start == 0 else ' '
                            suffix = ']' if end == len(val) else ','
                            yield pad + '  ' + prefix + ','.join(map(scalar, val[start:end])) + suffix
                    else:
                        yield from emit(val, indent + 2)
                else:
                    yield head + ' ' + ('{}' if val == {} else '[]' if val == [] else scalar(val))
        elif isinstance(item, list):
            for val in item:
                if isinstance(val, (dict, list)) and val:
                    yield pad + '-'
                    yield from emit(val, indent + 2)
                else:
                    yield pad + '- ' + ('{}' if val == {} else '[]' if val == [] else scalar(val))
        else:
            raise ValueError('YAML root/container must be a mapping or list')
    return ('# Generated from the shared routing policy; do not edit dist.\n'
            + '\n'.join(emit(value)) + '\n').encode()


def validate_settings(settings):
    if set(settings) != {'schema', 'direct_dns'} or settings['schema'] != 1:
        raise ValueError('Unknown Mihomo deployment-settings schema')
    servers = settings['direct_dns']
    if not isinstance(servers, list) or not servers or len(set(servers)) != len(servers):
        raise ValueError('Missing/duplicate explicit local DNS servers')
    for server in servers:
        match = re.fullmatch(r'udp://([0-9.]+):53#DIRECT', server)
        if not match:
            raise ValueError('Local DNS must be an explicit IPv4 UDP upstream with #DIRECT')
        ip = ipaddress.ip_address(match[1])
        if not ip.is_global or ip.is_multicast:
            raise ValueError('Local DNS must use a public unicast IPv4 address')


def dns_servers(conf, setting, via):
    match = re.search(r'^' + re.escape(setting) + r' = (.+)$', conf, re.M)
    if not match:
        raise ValueError(f'Missing DNS contract: {setting}')
    result = []
    for endpoint in match[1].split(', '):
        # The reviewed input has IP-literal HTTPS endpoints, with #proxy only
        # for proxy/unknown lookups. No implicit system resolver or fallback.
        original, _, tag = endpoint.partition('#')
        if not re.fullmatch(r'https://[0-9.]+/dns-query', original):
            raise ValueError('Unexpected DNS endpoint in reviewed policy')
        if tag != ('proxy' if via == 'PROXY' else ''):
            raise ValueError('Unexpected DNS routing tag')
        result.append(original + '#' + via)
    return result


def generate(conf, settings=None, *, blocks=None):
    settings = settings if settings is not None else json.loads((ROOT/'config/mihomo.json').read_text())
    validate_settings(settings)
    blocks = dict(blocks if blocks is not None else source_blocks(conf))
    layers = list(BLOCKS)
    # Split the mixed LAN layer so no IP set participates in DNS/Fake-IP.
    lan = blocks['LAN']
    blocks['LAN'] = [row for row in lan if row.startswith('DOMAIN')]
    blocks['LAN IP'] = [row for row in lan if row.startswith('IP-CIDR')]
    if blocks['LAN'] + blocks['LAN IP'] != lan:
        raise ValueError('LAN domain/IP order changed')
    layers.insert(1, ('LAN IP', 'lan-ip', 'DIRECT'))
    layers.insert(layers.index(('PROTECTED', 'protected', 'PROXY')) + 1,
                  ('WINDOWS', 'windows', 'DIRECT'))
    blocks['WINDOWS'] = ['DOMAIN,' + name + ',DIRECT' for name in WINDOWS]
    proxy_dns = dns_servers(conf, 'dns-server', 'PROXY')
    bootstrap = dns_servers(conf, 'proxy-dns-server', 'DIRECT')
    local_dns = settings['direct_dns']
    providers, rules, policy, fake_filter, files, counts = {}, [], {}, [], {}, {}
    for title, name, action in layers:
        rows = blocks[title]
        if name is None:
            if rows != ['DST-PORT,53,REJECT']:
                raise ValueError('DNS port guard differs from reviewed contract')
            rules.extend(rows)
            continue
        behavior = 'ipcidr' if name in ('lan-ip', 'china-ip') else 'domain'
        payload = []
        for row in rows:
            kind, value, target, *flags = row.split(',')
            if kind not in ('DOMAIN', 'DOMAIN-SUFFIX', 'IP-CIDR', 'IP-CIDR6'):
                raise ValueError('Unreviewed rule type in Mihomo conversion')
            expected = ['no-resolve'] if title == 'LAN IP' else []
            if target != action or flags != expected:
                raise ValueError('Unexpected target or resolution flag')
            if behavior == 'domain' and kind in ('DOMAIN', 'DOMAIN-SUFFIX'):
                payload.append(('+.' if kind == 'DOMAIN-SUFFIX' else '') + value)
            elif behavior == 'ipcidr' and kind in ('IP-CIDR', 'IP-CIDR6'):
                payload.append(value)
            else:
                raise ValueError(f'Unexpected rule type in {title}')
        counts[name] = len(payload)
        providers[name] = {'type': 'inline', 'behavior': behavior, 'payload': payload}
        rules.append(f'RULE-SET,{name},{action}' + (',no-resolve' if title == 'LAN IP' else ''))
        if action == 'PROXY':
            # Mihomo skips unsupported-UDP outbounds. Do not let a protected
            # domain then hit a later CN-IP DIRECT rule (SR rejects instead).
            rules.append(f'AND,((NETWORK,udp),(RULE-SET,{name})),REJECT')
        if behavior == 'domain':
            # Keep private labels and reverse queries off public resolvers.
            upstream = local_dns if action == 'DIRECT' else proxy_dns
            policy['rule-set:' + name] = ['rcode://success'] if name == 'lan' else upstream
            fake_filter.append(f'RULE-SET,{name},' + ('real-ip' if action == 'DIRECT' else 'fake-ip'))
    # DNS only. A per-profile merge supplies one exact hostname, never a
    # suffix or a routing bypass. The reserved placeholder has no credentials.
    providers['subscription-bootstrap'] = {
        'type': 'inline', 'behavior': 'domain', 'payload': ['subscription.invalid']}
    policy = {'rule-set:subscription-bootstrap': bootstrap, **policy}
    rules.extend(['MATCH,PROXY', 'MATCH,REJECT'])
    fake_filter.append('MATCH,fake-ip')
    config = {
        'mixed-port': 7897, 'allow-lan': False, 'bind-address': '127.0.0.1',
        'mode': 'rule', 'log-level': 'info', 'ipv6': False, 'find-process-mode': 'strict',
        'profile': {'store-fake-ip': True}, 'sniffer': {'enable': False},
        'tun': {'enable': False, 'stack': 'mips', 'auto-route': True,
                'auto-detect-interface': True, 'strict-route': True, 'mtu': 1500,
                'dns-hijack': ['any:53', 'tcp://any:53']},
        'hosts': {'localhost': '127.0.0.1'},
        'proxies': [],
        # This is explicitly unconfigured, not a working/placeholder node.
        # Empty provider/selector defaults must never select DIRECT.
        'proxy-groups': [{'name': 'PROXY', 'type': 'select', 'proxies': ['REJECT'], 'empty-fallback': 'REJECT'}],
        'dns': {
            'enable': True, 'listen': '127.0.0.1:7874', 'ipv6': False,
            'enhanced-mode': 'fake-ip', 'fake-ip-range': '198.18.0.1/16',
            'fake-ip-filter-mode': 'rule', 'fake-ip-filter': fake_filter,
            'use-hosts': True, 'use-system-hosts': False, 'respect-rules': False,
            'default-nameserver': bootstrap, 'proxy-server-nameserver': bootstrap,
            'nameserver': proxy_dns,
            # Re-resolving a CN-IP DIRECT result must not leak the previously
            # unknown domain to local DNS. Known DIRECT names match the policy.
            'direct-nameserver': proxy_dns, 'direct-nameserver-follow-policy': True,
            'nameserver-policy': policy,
        },
        'rule-providers': providers, 'rules': rules,
    }
    files['Mihomo.yaml'] = yaml_bytes(config)
    size = len(files['Mihomo.yaml'])
    if size > MAX_BYTES:
        raise ValueError(f'Verge subscription size budget exceeded: {size}')
    if size > 3584 * 1024:
        warnings.warn(f'Verge subscription approaching size budget: {size}')
    manifest = {
        'schema': 1, 'source_config_sha256': digest(conf.encode()),
        'generator_sha256': digest(Path(__file__).read_bytes()),
        'settings_sha256': digest(json.dumps(settings, sort_keys=True).encode()),
        'node_state': 'UNCONFIGURED_REJECT', 'source_rules': sum(counts.values()) + 2 - len(WINDOWS),
        'windows_rules': len(WINDOWS), 'target': 'Clash Verge Rev',
        'dns_only': ['subscription-bootstrap'],
        'blocks': counts, 'unsupported_udp_guards': 2, 'final_reject_guard': True,
        'files': {name: {'sha256': digest(data), 'bytes': len(data)} for name, data in sorted(files.items())},
    }
    files['manifest.json'] = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode()
    return {'mihomo/' + name: data for name, data in files.items()}
