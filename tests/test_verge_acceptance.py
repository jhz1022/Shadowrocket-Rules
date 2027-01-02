import copy
import json
from pathlib import Path
import struct
import sys
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
from check_mihomo import load_yaml
from prepare_mihomo_nodes import verge_merge
from verify_mihomo_native import dns_packet
from verify_verge_windows import compare, tun_ok, check_live
from probe_verge_dns import assess


def packet(name):
    payload = dns_packet(name, 1)
    size = 32 + len(payload) + (-len(payload) % 4)
    return (struct.pack('<7I', 6, size, 0, 0, 0, len(payload), len(payload))
            + payload + bytes(-len(payload) % 4) + struct.pack('<I', size))


class AcceptanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.public = load_yaml(ROOT/'dist/mihomo/Mihomo.yaml')
        cls.runtime = copy.deepcopy(cls.public)
        merge = verge_merge('https://private.example/mihomo/secret')
        cls.runtime['rule-providers'].update(merge.pop('rule-providers'))
        cls.runtime.update(merge)
        cls.runtime['tun']['enable'] = True

    def test_profile_merge_preserves_routing_and_detects_legacy_cache_dependency(self):
        self.assertTrue(all(compare(self.public, self.runtime).values()))
        for case in ('missing', 'wrong', 'suffix'):
            broken = copy.deepcopy(self.runtime)
            slot = broken['rule-providers']['subscription-bootstrap']
            slot['payload'] = [{'missing':'subscription.invalid', 'wrong':'another.example',
                                'suffix':'+.private.example'}[case]]
            report = compare(self.public, broken)
            self.assertFalse(report['cold_start'])
            self.assertNotIn('private.example', json.dumps(report))
            self.assertNotIn('secret', json.dumps(report))

    def test_documented_merge_matches_generated_private_overlay(self):
        template = (ROOT/'docs/MIHOMO.md').read_text(encoding='utf-8').split('~~~yaml\n', 1)[1].split('~~~', 1)[0]
        example = yaml.safe_load(template)
        self.assertEqual(example, verge_merge(example['proxy-providers']['nodes']['url']))

    def test_host_override_and_unreviewed_egress_are_detected(self):
        bad = dict(self.runtime, hosts={'example.org':'1.1.1.1'})
        self.assertFalse(compare(self.public, bad)['hosts'])
        self.assertFalse(compare(self.public, dict(self.runtime, proxies=[{}]))['provider_policy'])
        example = yaml.safe_load((ROOT/'config/verge-node.example.yaml').read_text())
        static = {**self.public, **example}
        self.assertTrue(compare(self.public, static)['static_node'])
        static['proxies'][0]['network'] = 'ws'
        self.assertFalse(compare(self.public, static)['static_node'])

    def test_dns_reordering_is_a_change(self):
        broken = copy.deepcopy(self.runtime)
        entries = broken['dns']['nameserver-policy']
        broken['dns']['nameserver-policy'] = dict(reversed(list(entries.items())))
        self.assertFalse(compare(self.public, broken)['dns'])

    def test_runtime_overrides_cannot_silently_disable_capture(self):
        tun = self.runtime['tun']
        self.assertTrue(tun_ok({**tun, 'dns-mode':'hijack', 'stack':'Mips'}))
        for key, value in [('strict-route',False), ('auto-route',False), ('enable',False),
                           ('dns-mode','native'), ('dns-hijack',['any:53']), ('stack','mixed')]:
            self.assertFalse(tun_ok({**tun, key:value}), key)

    def test_live_state_is_independent_from_files(self):
        data = {'/configs':{'tun':{},'mode':'rule','allow-lan':False},
                '/proxies/PROXY':{'now':'REJECT'},
                '/providers/rules':{'providers':{}},
                '/providers/proxies/nodes':{'proxies':[]}}
        result = check_live(self.runtime, data.__getitem__)
        for name in ('tun_live','node_selected','loaded_providers','one_live_vless'):
            self.assertFalse(result[name])

    def test_capture_requires_control_and_detects_escape_even_with_fake_ip(self):
        controls, targets = {'cn.example'}, {'proxy.example'}
        empty = assess(b'', controls, targets, [True])
        self.assertFalse(empty['control_seen'])
        control = packet('cn.example')
        self.assertFalse(assess(control, controls, targets, [False])['fake_ip_ok'])
        result = assess(control + packet('PROXY.example'), controls, targets, [True])
        self.assertTrue(result['control_seen'])
        self.assertEqual(result['unexpected_cleartext'], 1)
        self.assertEqual(assess(control, controls, targets, [True])['unexpected_cleartext'], 0)
        with self.assertRaises(ValueError):
            assess(control[:-1], controls, targets, [True])


if __name__ == '__main__':
    unittest.main()
