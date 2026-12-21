from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'scripts'))
from analyze_policy import shadows, verify_compaction
from build import Rule
from policy import compact
import check_source_quality as quality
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

    def test_compaction_recomputes_coverage_when_an_earlier_source_changes(self):
        exact = Rule('DOMAIN','one.test','DIRECT')
        broad = Rule('DOMAIN-SUFFIX','two.test','DIRECT')
        proxy = {Rule('DOMAIN-SUFFIX',h,'PROXY')
                 for h in ('one.test','nested.two.test','nottwo.test')}
        groups = {'REVIEWED DIRECT':{exact}, 'DIRECT':{broad}, 'PROXY':proxy}
        kept, rows = compact(groups)
        self.assertEqual([r['row'] for r in rows], ['DOMAIN-SUFFIX,nested.two.test,PROXY'])
        self.assertEqual(len(kept['PROXY']), 2)
        self.assertEqual(compact(groups), (kept,rows))
        groups['DIRECT'] = set()
        restored, removed = compact(groups)
        self.assertEqual(set(restored['PROXY']),proxy)
        self.assertEqual(removed, [])

    def test_compaction_proof_requires_an_earlier_retained_cover(self):
        blocks = {'REGIONAL':['DOMAIN,a.test,DIRECT','DOMAIN-SUFFIX,b.test,DIRECT'],
                  'PROXY':['DOMAIN-SUFFIX,other.test,PROXY']}
        row = {'layer':'PROXY','row':'DOMAIN-SUFFIX,b.test,PROXY',
               'cover_layer':'REGIONAL','cover':'DOMAIN-SUFFIX,b.test,DIRECT'}
        self.assertEqual(verify_compaction(blocks,[row])['different_action'],1)
        for mutation in ({'row':'DOMAIN-SUFFIX,a.test,PROXY','cover':'DOMAIN,a.test,DIRECT'},
                         {'row':'DOMAIN-SUFFIX,notb.test,PROXY'},
                         {'cover':'DOMAIN-SUFFIX,test,DIRECT'},
                         {'layer':'REGIONAL'}):
            with self.assertRaises(ValueError):
                verify_compaction(blocks,[dict(row,**mutation)])

    def test_scope_reports_distinguish_apex_from_inherited_action(self):
        pol = Policy('[Rule]\nDOMAIN,a.test,DIRECT\nIP-CIDR,223.5.5.0/24,DIRECT\nFINAL,PROXY\n')
        row = quality.quarantine_scopes(pol,[{'host':'a.test'}])[0]
        self.assertEqual((row['apex'],row['inherited']), ('DIRECT','IP_STAGE'))
        self.assertEqual(quality.domain_scope(pol,'x.a.test'),'IP_STAGE')

    def test_regex_proof_is_conservative_and_requires_known_anchored_input(self):
        pattern = r'regexp:^cdn\d-epicgames-\d+\.file\.myqcloud\.com$'
        default = 'DOMAIN-SUFFIX,myqcloud.com,DIRECT\nFINAL,PROXY\n'
        pol = Policy('[Rule]\n'+default)
        self.assertEqual(quality.gap_scope(pattern,pol)['status'],'covered-direct')
        self.assertEqual(quality.gap_scope('other|'+pattern,pol)['status'],'unproven')
        changed = Policy('[Rule]\nDOMAIN,x.file.myqcloud.com,PROXY\n'+default)
        self.assertEqual(quality.gap_scope(pattern,changed)['status'],'mixed-subtree')

    def test_protected_service_pins_survive_upstream_proxy_removal(self):
        conf = (ROOT/'dist/Shadowrocket.conf').read_text()
        pol = Policy(conf.split('# BEGIN PROXY\n')[0] + conf.split('# END PROXY\n')[1])
        for h in ('gemini.google.com','generativelanguage.googleapis.com',
                  'aistudio.google.com','api.githubcopilot.com',
                  'cdn.openaimerge.com','oaistatsig.com','api.oaistatsig.com'):
            result = pol.decide(h, lambda _: ['223.5.5.5'])
            self.assertEqual((result['policy'],result['routing_dns_requested']),('PROXY',False))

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
