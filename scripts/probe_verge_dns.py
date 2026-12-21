#!/usr/bin/env python3
"""Optional elevated Windows DNS egress test on specified external pktmon NICs.

Only test labels and counters are reported. No monitoring service is installed.
Requires an idle, unfiltered Packet Monitor and exclusive use during the test.
"""
import argparse
import concurrent.futures
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import tempfile
import time

from private_files import ensure_private_directory
from verify_mihomo_native import dns_packet, exact
from verify_verge_windows import FAKE


def matches(data, labels):
    """Inspect only captured bytes of enhanced packets, never pcapng comments."""
    names = {name: dns_packet(name, 1)[12:-4] for name in labels}
    offset, found = 0, set()
    while offset < len(data):
        kind, size = struct.unpack_from('<II', data, offset)
        end = offset + size
        if (size < 12 or size % 4 or end > len(data)
                or struct.unpack_from('<I', data, end - 4)[0] != size):
            raise ValueError('Invalid capture')
        if kind == 6:
            captured = struct.unpack_from('<I', data, offset + 20)[0]
            if size < 32 + captured:
                raise ValueError('Truncated packet')
            packet = data[offset+28:offset+28+captured].lower()
            found.update(name for name, wire in names.items() if wire in packet)
        offset = end
    return found


def assess(data, controls, targets, fake_results):
    observed = matches(data, controls | targets)
    return {'control_seen': bool(observed & controls),
            'unexpected_cleartext': len(observed & targets),
            'fake_ip_checks': len(fake_results),
            'fake_ip_ok': len(fake_results) == len(targets) and all(fake_results)}


def system_lookup(name):
    try:
        answers = socket.getaddrinfo(name, 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
        return bool(answers) and all(ipaddress.ip_address(a[4][0]) in FAKE for a in answers)
    except socket.gaierror:
        return False


def explicit(name, tcp):
    query = dns_packet(name, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(4)
        sock.connect(('223.5.5.5', 53))
        if tcp:
            sock.sendall(struct.pack('!H', len(query)) + query)
            data = exact(sock, struct.unpack('!H', exact(sock, 2))[0])
        else:
            sock.send(query)
            data = sock.recv(4096)
    return (data[:2] == query[:2] and data[3] & 15 == 0
            and struct.unpack_from('!HHH', data, 6) == (1, 0, 0)
            and ipaddress.IPv4Address(data[-4:]) in FAKE)


def monitor(*args):
    exe = Path(os.environ['SystemRoot'])/'System32/pktmon.exe'
    result = subprocess.run([str(exe), *args], capture_output=True, timeout=20, check=True)
    try:
        return result.stdout.decode('utf-8')
    except UnicodeError:
        return result.stdout.decode('mbcs')


def capture(folder, components):
    status = monitor('status').lower()
    filters = monitor('filter', 'list').lower()
    if not (('没有运行' in status or 'not running' in status)
            and filters.strip().endswith(('无', 'none', 'none.'))):
        raise RuntimeError('Packet Monitor busy or unsupported locale')
    nonce = secrets.token_hex(6)
    controls = {f'{nonce}-{i}.baidu.com' for i in range(4)}
    system = {f'{nonce}-{i}.{zone}' for i in range(4)
              for zone in ('github.com', 'claude.ai', 'chatgpt.com', 'google.com', 'example.net')}
    manual = [f'{nonce}-udp.github.com', f'{nonce}-tcp.github.com']
    etl, pcap = folder/'dns.etl', folder/'dns.pcapng'
    key = 'vg' + nonce
    own = None
    monitor('filter', 'add', key, '-p', '53')
    try:
        own = monitor('filter', 'list')
        monitor('start', '--capture', '--comp', *map(str, components), '--pkt-size', '224',
                '--file-name', str(etl), '--log-mode', 'multi-file', '--file-size', '1024')
        try:
            time.sleep(.7)
            # Send each uncached domestic control straight to the loopback
            # DNS listener. Windows may retry NXDOMAIN on several interfaces.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                for control in controls:
                    sock.sendto(dns_packet(control, 1), ('127.0.0.1', 7874))
                    time.sleep(.15)
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                fake = list(pool.map(system_lookup, sorted(system)))
            fake.extend(explicit(name, tcp) for name, tcp in zip(manual, (False, True)))
            time.sleep(1)
        finally:
            monitor('stop')
    finally:
        # pktmon remove clears ALL filters. Refuse if another filter appeared.
        current = monitor('filter', 'list')
        if key not in current or current != own:
            raise RuntimeError('Packet filter changed')
        monitor('filter', 'remove')
    # Circular logging can discard an entire short trace on machines with
    # many CPU buffers. Reject a split trace instead of inspecting only part.
    etl, = folder.glob('*.etl')
    monitor('etl2pcap', str(etl), '--out', str(pcap))
    return assess(pcap.read_bytes(), controls, system | set(manual), fake)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--components', type=int, nargs='+', required=True)
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix='verge-dns-') as temp:
            folder = Path(temp)/'private'
            ensure_private_directory(folder)
            result = capture(folder, args.components)
    except Exception as exc:
        print(json.dumps({'status':'inconclusive', 'error':type(exc).__name__}))
        return 2
    print(json.dumps(result))
    return int(not result['control_seen'] or result['unexpected_cleartext'] > 0 or not result['fake_ip_ok'])


if __name__ == '__main__':
    raise SystemExit(main())
