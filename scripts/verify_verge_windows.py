#!/usr/bin/env python3
"""One-shot Windows acceptance, separate from the client and offline CI.

Only GETs on Verge's local named pipe. No profile changes, no external IP
lookup, no user URLs or process list in the report. --traffic sends public
HTTPS requests through Windows routing, never through an explicit proxy.
"""
import argparse
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import time

from check_mihomo import load_yaml
from prepare_mihomo_nodes import verge_merge

ROOT = Path(__file__).resolve().parents[1]
FAKE = ipaddress.ip_network('198.18.0.0/16')
BOOT = 'subscription-bootstrap'


def tun_ok(tun):
    return (all(tun.get(k) is True for k in
                ('enable', 'auto-route', 'auto-detect-interface', 'strict-route'))
            and str(tun.get('stack')).lower() == 'mips'
            and tun.get('mtu') == 1500
            and tun.get('dns-mode', '') in ('', 'hijack')
            and set(tun.get('dns-hijack', [])) == {'any:53', 'tcp://any:53'}
            and not tun.get('route-exclude-address'))


def compare(reference, actual):
    """Compare routing data independently of device, ports and credentials."""
    providers = actual.get('rule-providers', {})
    expected = reference['rule-providers']
    same_dns = (actual.get('dns') == reference['dns']
                and list(actual['dns']['nameserver-policy']) == list(reference['dns']['nameserver-policy']))
    result = {
        'tun_profile': tun_ok(actual.get('tun', {})),
        'routing': actual.get('rules') == reference['rules'],
        'dns': same_dns,
        'hosts': actual.get('hosts') == reference['hosts'],
        'baseline': all(actual.get(k) == reference[k] for k in
                        ('mode', 'allow-lan', 'ipv6', 'find-process-mode', 'sniffer')),
        'providers': (providers.keys() == expected.keys()
                      and all(providers[k] == v for k, v in expected.items() if k != BOOT)),
    }
    nodes = actual.get('proxy-providers', {}).get('nodes')
    if nodes is not None:
        merge = verge_merge(nodes['url'])
        wanted = merge.get('rule-providers', {}).get(BOOT, expected.get(BOOT))
        result['cold_start'] = (BOOT in expected and providers.get(BOOT) == wanted
                                and nodes.get('proxy') == 'DIRECT')
        result['provider_policy'] = (actual.get('proxy-groups') == merge['proxy-groups']
                                     and not actual.get('proxies')
                                     and actual['proxy-providers'] == merge['proxy-providers'])
    else:
        group, = actual['proxy-groups']
        node, = actual['proxies']
        result['static_node'] = (not actual.get('proxy-providers')
                                 and node.get('type') == 'vless' and node.get('tls') is True
                                 and node.get('network', 'tcp') == 'tcp'
                                 and node.get('skip-cert-verify', False) is False
                                 and group == {'type':'select', 'name':'PROXY', 'proxies':[node['name']],
                                               'empty-fallback':'REJECT'}
                                 and providers.get(BOOT) == expected.get(BOOT))
    return result


def read_api(config, path):
    import pywintypes
    import win32file
    import win32pipe
    pipe = config['external-controller-pipe']
    if not re.fullmatch(r'\\\\\.\\pipe\\verge-mihomo[-a-zA-Z0-9_]*', pipe):
        raise ValueError('Unexpected control pipe')
    secret = config.get('secret') or ''
    if '\r' in secret or '\n' in secret:
        raise ValueError('Invalid controller header')
    req = (f'GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n'
           f'Authorization: Bearer {secret}\r\n\r\n')
    handle = win32file.CreateFile(pipe, win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                                  0, None, win32file.OPEN_EXISTING, 0, None)
    try:
        win32file.WriteFile(handle, req.encode())
        body = bytearray()
        deadline = time.monotonic() + 5
        while len(body) < 8 * 1024 * 1024:
            if time.monotonic() >= deadline:
                raise TimeoutError('Controller stalled')
            try:
                _, available, _ = win32pipe.PeekNamedPipe(handle, 0)
                if not available:
                    time.sleep(.01)
                    continue
                _, chunk = win32file.ReadFile(handle, min(65536, available))
            except pywintypes.error as exc:
                if exc.winerror != 109:
                    raise
                break
            if not chunk:
                break
            body.extend(chunk)
        else:
            raise ValueError('Oversized response')
    finally:
        handle.Close()

    class ResponseStream:
        def makefile(self, *args, **kwargs):
            return io.BytesIO(body)
    response = http.client.HTTPResponse(ResponseStream())
    response.begin()
    if response.status != 200:
        raise ValueError('Controller unavailable')
    return json.loads(response.read())


def check_live(actual, api):
    live = api('/configs')
    group = api('/proxies/PROXY')
    loaded = api('/providers/rules')['providers'] or {}
    result = {
        'tun_live': tun_ok(live.get('tun', {})),
        'rule_mode': live.get('mode') == 'rule' and live.get('allow-lan') is False,
        'loaded_providers': all((loaded.get(k) or {}).get('ruleCount') == len(v['payload'])
                                for k, v in actual['rule-providers'].items()),
        'node_selected': bool(group.get('now')) and group['now'] not in ('DIRECT', 'REJECT'),
    }
    if 'nodes' in actual.get('proxy-providers', {}):
        nodes = api('/providers/proxies/nodes')['proxies']
        result['one_live_vless'] = (len(nodes) == 1 and nodes[0].get('type') == 'Vless'
                                    and nodes[0].get('alive') is True
                                    and nodes[0].get('name') == group['now'])
    return result


def route_probe(host, proxy, api):
    """Check actual socket and chain together. A fake answer alone proves neither."""
    client = http.client.HTTPSConnection(host, timeout=8)
    try:
        client.connect()
        addr, port = client.sock.getpeername()[:2]
        if (ipaddress.ip_address(addr) in FAKE) != proxy:
            return False
        local_port = client.sock.getsockname()[1]
        selected = api('/proxies/PROXY')['now']
        for _ in range(4):
            for conn in api('/connections').get('connections') or []:
                meta = conn['metadata']
                if (meta.get('type') != 'Tun' or meta.get('network') != 'tcp'
                        or str(meta.get('destinationPort')) != str(port)
                        or str(meta.get('sourcePort')) != str(local_port)):
                    continue
                chain = conn['chains']
                if proxy:
                    return 'PROXY' in chain and selected in chain and 'DIRECT' not in chain
                return chain == ['DIRECT']
            time.sleep(.05)
        return False
    finally:
        client.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference', type=Path, default=ROOT/'dist/mihomo/Mihomo.yaml')
    parser.add_argument('--traffic', action='store_true')
    args = parser.parse_args()
    result = {}
    try:
        root = Path(os.environ['APPDATA'])/'io.github.clash-verge-rev.clash-verge-rev'
        actual = load_yaml(root/'clash-verge.yaml')
        result.update(compare(load_yaml(args.reference), actual))
        result['auto_launch'] = load_yaml(root/'verge.yaml').get('enable_auto_launch') is True

        def api(path):
            return read_api(actual, path)
        result.update(check_live(actual, api))
        if args.traffic:
            if not all(result.values()):
                raise ValueError('Preconditions failed')
            for host, proxy in [('www.baidu.com', False), ('github.com', True), ('chatgpt.com', True)]:
                try:
                    result[host] = route_probe(host, proxy, api)
                except (OSError, http.client.HTTPException):
                    result[host] = False
    except Exception as exc:
        # YAML, network and API exceptions can contain private data.
        result['error'] = type(exc).__name__
    print(json.dumps(result, indent=2))
    return int(not all(value is True for value in result.values()))


if __name__ == '__main__':
    raise SystemExit(main())
