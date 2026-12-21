#!/usr/bin/env python3
"""Optional offline preparation of a private Clash Verge Rev YAML merge.

Reads the subscription URL from a private file, not a command-line argument.
The 3x-ui /mihomo/<sub-id> response is consumed as nodes only. Public routing,
DNS, groups or DIRECT choices in that response are not imported.
"""
import argparse
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit

from mihomo import yaml_bytes
from private_files import atomic_private_write


def provider_config(url, allow_http=False):
    if not isinstance(url, str) or any(c.isspace() for c in url):
        raise ValueError('Subscription must be one absolute HTTPS URL')
    parsed=urlsplit(url)
    schemes=('https','http') if allow_http else ('https',)
    if parsed.scheme not in schemes or not parsed.hostname or parsed.fragment or parsed.username or parsed.password:
        raise ValueError('Subscription must use an explicitly allowed scheme without inline basic-auth or fragment')
    if '/clash-legacy/' in parsed.path:
        raise ValueError('VLESS needs the Mihomo endpoint, not clash-legacy')
    # Force validation of authority and port before constructing a DNS selector.
    if parsed.port == 0 or '\\' in parsed.netloc or '@' in parsed.netloc:
        raise ValueError('Invalid subscription authority')
    return {'proxy-providers': {'nodes': {
        'type':'http', 'url':url, 'path':'./proxy_provider/nodes.private.yaml',
        'interval':3600, 'proxy':'DIRECT', 'size-limit':16*1024*1024,
        'exclude-type':'direct|reject|reject-drop|pass|compatible',
        'health-check':{'enable':True, 'lazy':False, 'interval':300,
                        'url':'https://www.gstatic.com/generate_204'}, 'header':{'User-Agent':['mihomo']},
    }}}


def verge_merge(url):
    """A per-profile static merge. Lists are replaced in full by Verge."""
    result = provider_config(url)
    host = urlsplit(url).hostname
    try:
        ipaddress.ip_address(host)
    except ValueError:
        labels = host.split('.')
        if (len(host) > 253 or len(labels) < 2 or labels[-1].isdigit()
                or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                       for label in labels)):
            raise ValueError('Expected one exact ASCII subscription hostname')
        result['rule-providers'] = {'subscription-bootstrap': {
            'type': 'inline', 'behavior': 'domain', 'payload': [host]}}
    result['proxy-groups'] = [{'name':'PROXY', 'type':'select', 'use':['nodes'],
                               'empty-fallback':'REJECT'}]
    return result


def write_private(path, data):
    if not path.name.endswith(('.private.yaml','.private.yml')):
        raise ValueError('Private output must end in .private.yaml or .private.yml')
    atomic_private_write(path, data)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--subscription-file',type=Path,required=True)
    parser.add_argument('--output',type=Path,default=Path('.build/nodes.private.yaml'))
    args=parser.parse_args()
    try:
        value=verge_merge(args.subscription_file.read_text().strip())
        write_private(args.output,yaml_bytes(value))
    except (ValueError, OSError) as exc:
        parser.exit(1, f'Private merge failed ({type(exc).__name__}). Check URL and file permissions.\n')
    print('Prepared private Verge merge for the current user. No URL printed, fetched or deployed.')


if __name__=='__main__':
    main()
