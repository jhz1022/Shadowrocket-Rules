from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'scripts'),str(ROOT/'tests')]
import prepare_mihomo_nodes as nodes
import mihomo
from private_permissions import assert_private


class PrivateNodeTests(unittest.TestCase):
    def test_only_nodes_are_supplied_by_subscription(self):
        url='https://subscription.example/mihomo/private-token?x=a%24b'
        config=nodes.provider_config(url)
        self.assertEqual(set(config),{'proxy-providers'})
        self.assertEqual(config['proxy-providers']['nodes']['url'],url)
        self.assertEqual(config['proxy-providers']['nodes']['proxy'],'DIRECT')
        self.assertTrue(config['proxy-providers']['nodes']['health-check']['enable'])

    def test_verge_merge_cannot_overwrite_public_dns_or_rules(self):
        value=nodes.verge_merge('https://subscription.example/mihomo/token')
        self.assertEqual(set(value), {'proxy-providers','proxy-groups'})
        self.assertEqual(value['proxy-groups'], [
            {'name':'PROXY','type':'select','use':['nodes'],'empty-fallback':'REJECT'}])
        self.assertIn('direct',value['proxy-providers']['nodes']['exclude-type'].split('|'))

    def test_verge_checks_node_even_when_idle(self):
        value=nodes.verge_merge('https://subscription.example/mihomo/token')
        check=value['proxy-providers']['nodes']['health-check']
        self.assertFalse(check['lazy'])
        self.assertEqual(check['interval'],300)

    def test_static_merge_requires_https(self):
        with self.assertRaises(ValueError):
            nodes.verge_merge('http://subscription.example/mihomo/token')

    def test_bad_or_legacy_urls_rejected_without_echoing_secret(self):
        for url in ('http://host/mihomo/secret','https://host/clash-legacy/secret',
                    'https://user:password@host/mihomo/x','https://host/x#fragment',
                    'https://host/x\nsecret'):
            with self.subTest(case=url.split(':')[0]),self.assertRaises(ValueError) as error:
                nodes.provider_config(url)
            self.assertNotIn(url,str(error.exception))

    def test_explicit_authorization_required_for_existing_http_subscription(self):
        url='http://subscription.example:2096/custom/private-token'
        with self.assertRaises(ValueError):
            nodes.provider_config(url)
        self.assertEqual(nodes.provider_config(url,allow_http=True)['proxy-providers']['nodes']['url'],url)

    def test_private_files_are_restricted_and_yaml_data_is_literal(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'nodes.private.yaml'
            url='https://subscription.example/mihomo/token$KEEP?key=quote%22'
            nodes.write_private(path,mihomo.yaml_bytes(nodes.provider_config(url)))
            assert_private(self,path)
            self.assertEqual(yaml.safe_load(path.read_text())['proxy-providers']['nodes']['url'],url)
            with self.assertRaises(ValueError):
                nodes.write_private(Path(tmp)/'public.yaml',b'secret')

    def test_replacement_has_private_permissions_and_no_leftover_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'配置.private.yml'
            path.write_bytes(b'old')
            nodes.write_private(path,b'new')
            assert_private(self,path)
            self.assertEqual(path.read_bytes(),b'new')
            self.assertEqual(list(Path(tmp).iterdir()),[path])

    @unittest.skipUnless(sys.platform == 'win32', 'Requires Windows file security descriptors')
    def test_unprotected_acl_blocks_write_and_preserves_original(self):
        import win32security
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'nodes.private.yaml'
            nodes.write_private(path,b'original')
            sd=win32security.GetFileSecurity(str(path),win32security.OWNER_SECURITY_INFORMATION |
                                            win32security.DACL_SECURITY_INFORMATION)
            sd.SetSecurityDescriptorControl(win32security.SE_DACL_PROTECTED,0)
            with patch('private_files.security.GetSecurityInfo',return_value=sd), \
                    patch('private_files.win32file.WriteFile') as write, self.assertRaises(PermissionError):
                nodes.write_private(path,b'secret')
            write.assert_not_called()
            self.assertEqual(path.read_bytes(),b'original')
            self.assertEqual(list(Path(tmp).iterdir()),[path])


if __name__=='__main__':
    unittest.main()
