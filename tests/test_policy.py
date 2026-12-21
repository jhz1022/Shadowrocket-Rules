from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
from analyze_policy import shadows
from policy import source_blocks
from check_routing_contract import Policy


class PolicyCoverageTests(unittest.TestCase):
    def test_exact_does_not_hide_suffix_or_similar_name(self):
        blocks = {'first':['DOMAIN,a.test,DIRECT','DOMAIN-SUFFIX,b.test,PROXY'],
                  'second':['DOMAIN-SUFFIX,a.test,PROXY','DOMAIN,notb.test,DIRECT',
                            'DOMAIN-SUFFIX,sub.b.test,DIRECT','DOMAIN,b.test,PROXY',
                            'DOMAIN,a.test,PROXY']}
        hidden = shadows(blocks)
        self.assertEqual([r['same_action'] for r in hidden], [False, True, False])
        self.assertEqual(hidden[-1]['winner'], 'DOMAIN,a.test,DIRECT')

    def test_missing_static_guard_is_invalid(self):
        template = (ROOT/'config/template.conf').read_text()
        with self.assertRaises(ValueError):
            source_blocks(template.replace('DST-PORT,53,REJECT', ''), template_mode=True)

    def test_proxy_layer_cannot_be_replaced_by_final_proxy(self):
        text = (ROOT/'dist/Shadowrocket.conf').read_text()
        policy = Policy(text)
        for host in ('gemini.google.com', 'generativelanguage.googleapis.com'):
            result = policy.decide(host, lambda _: ['223.5.5.5'])
            self.assertEqual(result['policy'], 'PROXY')
            self.assertFalse(result['routing_dns_requested'])
