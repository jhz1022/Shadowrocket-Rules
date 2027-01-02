#!/usr/bin/env python3
"""Bounded public-source checks. Active measurements require named hosts."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import datetime as dt
from functools import lru_cache
import http.client
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse

import build
import investigation_queue as queue
import windows_probe


def public(address):
    ip = ipaddress.ip_address(address)
    return (ip.is_global and not ip.is_multicast and not ip.is_reserved
            and not ip.is_loopback and not ip.is_link_local
            and not getattr(ip, 'ipv4_mapped', None))


def request(url, referral=None):
    # RIR transfers may refer to another registry. Only the same public IP is eligible.
    target = urllib.parse.urlsplit(url)
    if target.scheme != 'https' or target.username or target.port not in (None, 443):
        raise ValueError('Invalid public data endpoint')
    conn = http.client.HTTPSConnection(target.hostname, timeout=4)
    try:
        path = target.path + ('?' + target.query if target.query else '')
        accept = 'application/dns-json' if target.hostname == 'cloudflare-dns.com' else 'application/json'
        conn.request('GET', path, headers={'Accept': accept})
        response = conn.getresponse()
        if response.status in (301, 302, 303, 307, 308) and referral:
            location = response.getheader('Location')
            if location in referral:
                return request(location)
        if response.status != 200:
            raise ValueError('Data service unavailable')
        body = response.read(1048577)
        if len(body) > 1048576:
            raise ValueError('Oversized response')
        return json.loads(body)
    finally:
        conn.close()


def observe(function, *args):
    try:
        return function(*args)
    except (OSError, ValueError, TypeError, KeyError, IndexError, http.client.HTTPException,
            subprocess.TimeoutExpired) as exc:
        return {'error': type(exc).__name__}


def resolve(url, host, kind):
    result = request(url + '?' + urllib.parse.urlencode({'name': host, 'type': kind}))
    addresses, aliases = set(), set()
    code = int(result['Status'])
    for row in result.get('Answer', []):
        if row['type'] == 5:
            aliases.add(build.domain(row['data']))
        elif row['type'] == {'A': 1, 'AAAA': 28}[kind]:
            ip = ipaddress.ip_address(row['data'])
            if ip.version != (4 if kind == 'A' else 6) or not public(str(ip)):
                raise ValueError('Non-public DNS answer')
            addresses.add(str(ip))
    return {'rcode': code, 'addresses': sorted(addresses) if code == 0 else [], 'cname': sorted(aliases)}


@lru_cache(maxsize=3)
def bootstrap(family):
    return request('https://data.iana.org/rdap/' + family + '.json')['services']


def registration(value, family):
    matches = []
    for ranges, urls in bootstrap(family):
        for key in ranges:
            if family == 'dns':
                if value.split('.')[-1] != key:
                    continue
                length = 0
            else:
                network = ipaddress.ip_network(key)
                if ipaddress.ip_address(value) not in network:
                    continue
                length = network.prefixlen
            matches.extend((length, url) for url in urls if url.startswith('https://'))
    if not matches:
        return {'status': 'no-rdap-service'}
    endpoint = max(matches)[1].rstrip('/')
    if family == 'dns':
        info = request(endpoint + '/domain/' + value)
        return {'domain': value, 'registered': [e['eventDate'] for e in info.get('events', [])
                                               if e['eventAction'] == 'registration'],
                'nameservers': sorted(n['ldhName'] for n in info.get('nameservers', []) if 'ldhName' in n)}
    allowed = {url.rstrip('/') + '/ip/' + value for _, urls in bootstrap(family)
               for url in urls if url.startswith('https://')}
    info = request(endpoint + '/ip/' + value, allowed)
    return {key: info.get(key) for key in ('name', 'country', 'startAddress', 'endAddress')}


def routing(address):
    data = request('https://stat.ripe.net/data/network-info/data.json?resource=' + address)['data']
    return {'prefix': data['prefix'], 'asns': data['asns']}


def https(host, address):
    # Connect only to the already checked address, retaining SNI and hostname verification.
    if not public(address):
        raise ValueError('Private address')
    with socket.create_connection((address, 443), timeout=4) as sock:
        with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as tls:
            tls.sendall(f'HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode('ascii'))
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                return {'verified': True, 'status': response.status, 'tls': tls.version()}


def path_stats(tool, address):
    if not public(address) or ipaddress.ip_address(address).version != 4:
        raise ValueError('Expected public IPv4')
    options = {'ping': ['-n', '-c', '2'], 'traceroute': ['-n', '-q', '1', '-m', '18', '-w', '1']}
    run = subprocess.run([tool, *options[tool], address], capture_output=True, text=True,
                         timeout=22 if tool == 'traceroute' else 7, env={'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})
    if tool == 'ping':
        return {'exit': run.returncode, 'rtt_ms': [float(x) for x in re.findall(r'time[=<]([0-9.]+)', run.stdout)]}
    hops = [s.split() for s in run.stdout.splitlines() if re.match(r'^\s*\d+\s', s)]
    return {'exit': run.returncode, 'hops_seen': sum(len(h) > 1 and h[1] != '*' for h in hops),
            'target_replied': any(address in h for h in hops)}


def route_context(address):
    if sys.platform != 'darwin':
        return 'unknown'
    result = subprocess.run(['/sbin/route', '-n', 'get', address], capture_output=True, text=True, timeout=3)
    if re.search(r'interface:\s+(utun|tun|ppp|ipsec)', result.stdout):
        return 'tunnel'
    return 'unverified'


def investigate(host, registry, networks, active=False):
    if (build.domain(host) != host or '_' in host or build.registry_suffix(host, registry)
            or host.split('.')[-1] not in registry
            or any(host == s or host.endswith('.' + s) for s in ('home.arpa', 'in-addr.arpa', 'ip6.arpa'))):
        return {'status': 'non-public-name'}
    domain = next(name for name in build.parents(host) if build.registry_suffix(name.partition('.')[2], registry))
    providers = {'google': 'https://dns.google/resolve', 'cloudflare': 'https://cloudflare-dns.com/dns-query'}
    if active == 'current':
        providers['alidns'] = 'https://dns.alidns.com/resolve'
    dns = {name: {kind: observe(resolve, url, host, kind) for kind in ('A', 'AAAA')}
           for name, url in providers.items()}
    if active == 'win11':
        guest = observe(windows_probe.resolve, host)
        if 'error' in guest:
            dns['win11'] = {'A': guest}
        else:
            values = guest['addresses']
            if not all(public(a) and ipaddress.ip_address(a).version == 4 for a in values):
                return {'status': 'unresolved', 'error': 'NonPublicGuestAnswer'}
            dns['win11'] = {'A': {'rcode': 0, 'addresses': values}}
    addresses = {a for result in dns.values() for answer in result.values() for a in answer.get('addresses', [])}
    classes = {}
    for address in addresses:
        ip = ipaddress.ip_address(address)
        classes[address] = 'CN' if any(ip in n for n in networks[ip.version]) else 'outside'
    evidence = {'dns': dns, 'domain_rdap': observe(registration, domain, 'dns'), 'address_classes': classes,
                'networks': {}, 'status': 'unresolved' if not addresses else
                ('mixed' if len(set(classes.values())) > 1 else 'observed')}
    # Bound third-party lookups to one address per family and class. Retain all public DNS answers.
    sampled = set()
    for address in sorted(addresses):
        version = ipaddress.ip_address(address).version
        key = version, classes[address]
        if key not in sampled:
            sampled.add(key)
            evidence['networks'][address] = {'rdap': observe(registration, address, 'ipv' + str(version)),
                                            'bgp': observe(routing, address)}
    if active == 'win11':
        answers = dns['win11']['A'].get('addresses', [])
        evidence['active'] = (observe(windows_probe.measure, host, answers[0], guest['adapter'])
                              if answers else {'status': 'guest-unavailable-or-no-public-A'})
    elif active == 'current':
        answers = dns['alidns']['A'].get('addresses', [])
        if answers:
            ip = answers[0]
            evidence['active'] = {'address': ip, 'route': observe(route_context, ip),
                                  'https': observe(https, host, ip),
                                  'ping': observe(path_stats, 'ping', ip),
                                  'traceroute': observe(path_stats, 'traceroute', ip)}
        else:
            evidence['active'] = {'status': 'no-public-A'}
    return evidence


def evidence_flags(result):
    """Prioritize review without turning network reachability into authorization."""
    flags = []
    if 'error' in result or result.get('status') in ('unresolved', 'deferred', 'non-public-name'):
        return [result.get('status', 'unavailable')]
    if result.get('status') == 'mixed':
        flags.append('mixed-address-regions')
    answers = [answer for resolver in result['dns'].values() for answer in resolver.values()]
    if any(a.get('rcode') != 0 for a in answers):
        flags.append('incomplete-dns')
    if any('error' in info or 'status' in info for info in
           [result['domain_rdap']] + [s for entry in result['networks'].values() for s in entry.values()]):
        flags.append('incomplete-registration-or-routing')
    if 'active' in result:
        active = result['active']
        if active.get('route') == 'tunnel':
            flags.append('tunnel-measurement')
        if not 200 <= active.get('https', {}).get('status', 0) < 400:
            flags.append('https-not-confirmed')
        if not active.get('traceroute', {}).get('target_replied'):
            flags.append('incomplete-path')
    return flags


def ip_observations(isolation):
    """Sample registry and announced routes only. Never connect to a held IP."""
    samples = {}
    for family, change in isolation.items():
        for direction in ('added', 'removed'):
            for prefix in change['prefixes'][direction][:3]:
                net = ipaddress.ip_network(prefix)
                address = str(net.network_address)
                if family != f'china{net.version}' or not public(address):
                    raise ValueError('Unexpected IP observation target')
                samples[prefix] = address

    def inspect(item):
        prefix, address = item
        return prefix, {'sample': address, 'rdap': observe(registration, address, 'ipv' + str(
            ipaddress.ip_address(address).version)), 'bgp': observe(routing, address)}

    with ThreadPoolExecutor(max_workers=4) as pool:
        return dict(pool.map(inspect, samples.items()))


def collect(decisions, dist, active, limit, seconds, network='win11', state=None, batch_size=None):
    pending = {r['host'] for r in decisions['quarantine']}
    hosts = pending | {r['host'] for r in decisions['changes']}
    if not active <= hosts:
        raise ValueError('Active hosts must be named in the change report')
    work = queue.prepare(decisions, state)
    hosts.update(work['changes'])
    if batch_size is not None and active:
        raise ValueError('Batch refill is passive only')
    batches = (queue.batches(work, decisions, limit, batch_size) if batch_size is not None
               else [queue.select(work, active, limit)])
    inputs, _ = build.offline_inputs(dist, json.loads((build.ROOT / 'sources/sources.json').read_text()))
    registry = build.parse_public_suffixes(inputs['registry'])
    networks = {v: [ipaddress.ip_network(s) for s in inputs['china' + str(v)].decode().splitlines()
                    if s and not s.startswith('#')] for v in (4, 6)}
    now = dt.datetime.now(dt.timezone.utc)
    deadline = time.monotonic() + seconds
    def inspect(host):
        if time.monotonic() >= deadline:
            return host, {'status': 'deferred'}
        return host, observe(investigate, host, registry, networks, network if host in active else False)

    # Guest checks share the user's VM with other work. Never fan out guest processes.
    with ThreadPoolExecutor(max_workers=1 if active else 4) as pool:
        results = {}
        for batch in batches:
            if time.monotonic() >= deadline:
                break
            results.update(pool.map(inspect, batch))
    review = []
    for item in decisions['quarantine']:
        evidence = results.get(item['host'], {'status': 'deferred'})
        flags = evidence_flags(evidence)
        review.append({**item, 'flags': flags, 'needs_business_review': True})
    review.sort(key=lambda item: (item['action'] != 'proxy', not item['flags'], item['host']))
    return {'observed_at': now.isoformat(), 'raw': decisions['raw'], 'evidence': results, 'review': review,
            'queue': queue.advance(work, results),
            'deferred': sorted(h for h in hosts if h not in results or results[h].get('status') == 'deferred')}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report-dir', type=Path, default=build.ROOT / '.build/update-review')
    parser.add_argument('--dist', type=Path, default=build.ROOT / 'dist')
    parser.add_argument('--active-host', action='append', default=[], help='Opt in a reviewed public host to local connection checks')
    parser.add_argument('--active-network', choices=('win11', 'current'), default='win11')
    parser.add_argument('--limit', type=int, default=16)
    parser.add_argument('--batch-size', type=int, help='Passive refill batch within the total limit')
    args = parser.parse_args()
    if not 1 <= args.limit <= 128:
        parser.error('limit must be 1..128')
    plan = json.loads((args.report_dir / 'decisions.json').read_text())
    path = args.report_dir / 'queue.json'
    state = queue.validate(json.loads(path.read_bytes())) if path.exists() else None
    result = collect(plan, args.dist, set(args.active_host), args.limit, 90, args.active_network, state, args.batch_size)
    if plan.get('held_ip'):
        isolation = json.loads((args.report_dir / 'ip-isolation.json').read_bytes())
        if sorted(isolation) != plan['held_ip']:
            raise ValueError('IP isolation report does not match decisions')
        result['ip_samples'] = ip_observations(isolation)
    next_state = result.pop('queue')
    encoded = build.json_bytes(next_state)
    observations = build.json_bytes(result)
    if len(observations) > queue.MAX_STATE:
        raise ValueError('Investigation evidence exceeds storage limit')
    if len(encoded) > queue.MAX_STATE:
        raise ValueError('Investigation queue exceeds storage limit')
    checkpoint = args.report_dir / 'checkpoint.json'
    if checkpoint.exists():
        saved = json.loads(checkpoint.read_bytes())
        saved['waiting_since'] = {h: saved['waiting_since'][h] for h in next_state['changes']}
        build.atomic_write(checkpoint, build.json_bytes(saved))
    build.atomic_write(args.report_dir / 'observations.json', observations)
    build.atomic_write(path, encoded)
    print('Investigation:', len(result['evidence']), 'records;', len(result['deferred']), 'deferred')
