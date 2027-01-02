#!/usr/bin/env python3
"""Optional Mac live probes. Requires active Shadowrocket; never changes the clock.

Exit 1 for a failed probe, 2 for incomplete acceptance or missing prerequisites.
Native connection logs and business checks are required even on expected HTTP replies.
Only expected policies come from the text model. Results stay local unless shared.
"""
import argparse
import concurrent.futures
import datetime as dt
import json
from pathlib import Path
import socket
import struct
import subprocess
import time

import build
from verify_client_config import require_active_config, ClientConfigMismatch

# Each target has one fixed origin and a response contract. No redirects are followed.
HTTP = {
    'http://captive.apple.com/hotspot-detect.html': 'captive',
    'https://apps.apple.com/cn/': 'store',
    'http://swcdn.apple.com/': 'cdn',
    'https://www.hsbc.com.cn/': 'bank',
    'https://www.hsbcinsurance.com.cn/': 'bank',
    'https://www.hsbcqh.com.cn/': 'bank',
    'https://account-cn.alibabacloud.com/': 'account',
    'http://download.windowsupdate.com/': 'cdn',
    'http://dl.delivery.mp.microsoft.com/': 'cdn',
    'http://officecdn.microsoft.com/': 'cdn',
    'https://www.baidu.com/': 'search',
    'https://www.google.com/generate_204': 'empty',
    'https://github.com/': 'repository',
}
NTP = ['cn.pool.ntp.org'] + [f'{i}.cn.pool.ntp.org' for i in range(4)] + ['time.apple.com']


def ntp_probe(host):
    row = {'host': host, 'protocol': 'UDP/123', 'clock_modified': False}
    try:
        peer = socket.getaddrinfo(host, 123, socket.AF_INET, socket.SOCK_DGRAM)[0][4]
        request = bytearray(48)
        request[0] = 0x23  # NTPv4 client mode
        request[40:48] = struct.pack('!Q', int((time.time() + 2208988800) * (2 ** 32)))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.connect(peer)
            start = time.monotonic()
            sock.send(request)
            response = sock.recv(1024)
        valid = (len(response) >= 48 and response[0] & 7 == 4
                 and (response[0] >> 3) & 7 in (3, 4) and response[0] >> 6 != 3
                 and 1 <= response[1] <= 15 and response[24:32] == request[40:48]
                 and any(response[40:48]))
        row.update(valid_ntp_response=valid, rtt_ms=round((time.monotonic() - start) * 1000, 2),
                   stratum=response[1] if len(response) >= 2 else None)
    except (OSError, OverflowError) as exc:
        row.update(valid_ntp_response=False, error=str(exc))
    return row


def response_status(url, metrics, body):
    """Grade only the named endpoint. A response cannot prove the actual egress."""
    kind = HTTP[url]
    code = metrics.get('http_code')
    if type(code) is not int or not 100 <= code <= 599:
        return 'unknown-response'
    if url.startswith('https://') and (type(metrics.get('ssl_verify_result')) is not int
                                       or metrics['ssl_verify_result'] != 0):
        return 'tls-unverified'
    if metrics.get('num_redirects') != 0 or metrics.get('url_effective') != url:
        return 'unexpected-target'
    if 300 <= code < 400:
        # Never follow an untrusted Location, even if the final page would return 200.
        target = metrics.get('redirect_url')
        if code in (301, 302, 303, 307, 308) and url.endswith('/') and target == url[:-1] and kind == 'store':
            return 'redirect-unverified'
        return 'unexpected-redirect'
    if kind == 'cdn' and code in (400, 404):
        return 'root-response-only'
    if code >= 400:
        return 'unexpected-status'
    if kind == 'empty':
        return 'expected' if code == 204 and metrics.get('size_download') == 0 and not body else 'unexpected-204-probe'
    if code != 200:
        return 'unexpected-status'
    if kind == 'captive':
        expected = b'<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>'
        return 'expected' if body.strip() == expected else 'unexpected-captive-page'
    if kind == 'cdn':
        return 'root-response-only'
    if (not isinstance(metrics.get('size_download'), (int, float)) or metrics['size_download'] <= 0
            or str(metrics.get('content_type')).partition(';')[0].strip().lower() != 'text/html'):
        return 'unexpected-page'
    return 'page-response-only'


def http_probe(url):
    # Disable user curlrc, proxies and implicit redirects. Keep response bodies out of reports.
    capture = HTTP[url] in ('captive', 'empty')
    command = ['curl', '--disable', '--proxy', '', '--noproxy', '*', '--silent', '--show-error',
               '--proto', '=http,https', '--max-redirs', '0', '--connect-timeout', '5', '--max-time', '15',
               '--max-filesize', '2097152', '--output', '-' if capture else '/dev/null',
               '--write-out', r'\n%{json}', url]
    result = subprocess.run(command, capture_output=True, timeout=20)
    body, marker, raw = result.stdout.rpartition(b'\n')
    try:
        metrics = json.loads(raw) if marker else {}
    except (ValueError, UnicodeError):
        metrics = {}
    if not isinstance(metrics, dict):
        metrics = {}
    if result.returncode:
        status = 'transport-failed'
    else:
        status = response_status(url, metrics, body)
    return {'url': url, 'curl_exit': result.returncode, 'response': status,
            'actual_policy': 'unverified', 'business': 'unverified',
            **{k: metrics.get(k) for k in ['http_code', 'ssl_verify_result', 'time_appconnect',
                                          'time_starttransfer', 'time_total']}}


def exit_status(ntp, http):
    if not all(row['valid_ntp_response'] for row in ntp):
        return 1
    accepted = {'expected', 'root-response-only', 'page-response-only', 'redirect-unverified'}
    if any(row['response'] not in accepted for row in http):
        return 1
    # This script has no native log or application transaction evidence.
    return 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    conf = (build.ROOT / 'dist/Shadowrocket.conf').read_text()
    try:
        identity = require_active_config(conf)
    except ClientConfigMismatch as exc:
        print('CLIENT_NOT_VERIFIED:', exc)
        return 2
    rules = build.rule_lines(conf)
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
            ntp = list(executor.map(ntp_probe, NTP))
            http = list(executor.map(http_probe, HTTP))
    except (OSError, subprocess.TimeoutExpired) as exc:
        print('Client probe could not complete:', exc)
        return 2
    for row in ntp:
        row['expected_policy'] = build.match_rules(rules, row['host'], port=123)
        print('NTP', row['host'], row['expected_policy'], row['valid_ntp_response'], row.get('rtt_ms'))
    for row in http:
        host = row['url'].split('/')[2]
        row['expected_policy'] = build.match_rules(rules, host, port=80 if row['url'].startswith('http:') else 443)
        print('HTTP', host, 'expected', row['expected_policy'], 'actual', row['actual_policy'],
              row['http_code'], row['response'], 'business', row['business'])
    status = exit_status(ntp, http)
    print('FAILED' if status == 1 else 'PENDING: check native connections and application results')
    report = {'exit_status': status, 'timestamp': dt.datetime.now(dt.timezone.utc).isoformat(),
              'config_sha256': build.sha(conf.encode()), 'client_identity': identity, 'ntp': ntp, 'http': http,
              'scope': __doc__}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2) + '\n')
    return status


if __name__ == '__main__':
    raise SystemExit(main())
