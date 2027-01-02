"""Offline counterexamples for the Mac probe. No client, shell or traffic."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import probe_client_services as services


def exchange(url, code=200, **extra):
    data = dict(http_code=code, url_effective=url, ssl_verify_result=0, num_redirects=0,
                size_download=120, content_type='text/html', redirect_url='')
    body = extra.pop('body', b'')
    data.update(extra)
    return Mock(returncode=0, stdout=body + b'\n' + json.dumps(data).encode(),
                stderr=b'')


class AcceptanceTests(unittest.TestCase):
    def test_http_error_with_clean_transport_fails_process(self):
        url = 'https://github.com/'
        for code in (403, 451, 500, 503):
            with self.subTest(code=code), patch.object(services, 'HTTP', {url:'repository'}), \
                    patch.object(services, 'NTP', []), patch.object(services, 'require_active_config'), \
                    patch.object(services.subprocess, 'run', return_value=exchange(url, code)), \
                    patch.object(sys, 'argv', ['probe']), patch('builtins.print'):
                self.assertEqual(services.main(), 1)

    def probe(self, url, code, **extra):
        with patch.object(services.subprocess, 'run', return_value=exchange(url, code, **extra)) as run:
            row = services.http_probe(url)
        args = run.call_args.args[0]
        self.assertEqual(args[:2], ['curl', '--disable'])
        self.assertNotIn('--location', args)
        self.assertEqual(args[-1], url)
        self.assertEqual(row['business'], 'unverified')
        self.assertEqual(row['actual_policy'], 'unverified')
        return row['response']

    def test_captive_and_empty_endpoints_require_specific_content(self):
        captive = next(u for u in services.HTTP if 'hotspot-detect' in u)
        empty = next(u for u in services.HTTP if 'generate_204' in u)
        body = b'<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>'
        self.assertEqual(self.probe(captive, 200, body=body), 'expected')
        self.assertEqual(self.probe(captive, 200, body=b'Login Success'), 'unexpected-captive-page')
        self.assertEqual(self.probe(empty, 204, size_download=0), 'expected')
        for code, body in [(200,b''),(204,b'portal')]:
            self.assertNotEqual(self.probe(empty, code, size_download=0, body=body), 'expected')

    def test_all_endpoints_reject_access_blocks_errors_and_redirects(self):
        for url, kind in services.HTTP.items():
            with self.subTest(target=url):
                for code in (403, 405, 451, 500, 502, 503):
                    self.assertNotIn(self.probe(url, code), {'expected','root-response-only','page-response-only'})
                self.assertEqual(self.probe(url, 302, redirect_url='https://other.example/login'),
                                 'unexpected-redirect')
                self.assertEqual(self.probe(url, 200, num_redirects=2), 'unexpected-target')
                if url.startswith('https:'):
                    self.assertEqual(self.probe(url, 200, ssl_verify_result=60), 'tls-unverified')
                for code in (400, 404):
                    self.assertEqual(self.probe(url, code),
                                     'root-response-only' if kind == 'cdn' else 'unexpected-status')

    def test_wrong_page_and_missing_native_evidence_cannot_certify_business(self):
        home = 'https://github.com/'
        self.assertEqual(self.probe(home, 200, url_effective='https://github.com/login'), 'unexpected-target')
        self.assertEqual(self.probe(home, 200, content_type='application/json'), 'unexpected-page')
        self.assertEqual(self.probe(home, 200, size_download=0), 'unexpected-page')
        self.assertEqual(self.probe(home, 200), 'page-response-only')
        self.assertEqual(services.exit_status([], [dict(response='page-response-only')]), 2)
        self.assertEqual(services.exit_status([], [dict(response='root-response-only')]), 2)
        self.assertEqual(services.exit_status([dict(valid_ntp_response=False)], []), 1)

    def test_same_store_path_only_and_no_implicit_success_on_204(self):
        store = next(h for h, kind in services.HTTP.items() if kind == 'store')
        url = next(h for h, kind in services.HTTP.items() if kind == 'empty')
        self.assertEqual(self.probe(store, 301, redirect_url=store[:-1]), 'redirect-unverified')
        for target in (store+'/login',store.replace('https:', 'http:'),store+'?secret=1'):
            self.assertEqual(self.probe(store, 302, redirect_url=target), 'unexpected-redirect')
        with patch.object(services, 'HTTP', {url:'empty'}), patch.object(services, 'NTP', []), \
                patch.object(services,'require_active_config',return_value={}), \
                patch.object(services.subprocess,'run',return_value=exchange(url,204,size_download=0)), \
                patch.object(sys,'argv',['probe']), patch('builtins.print'):
            self.assertEqual(services.main(), 2)

    def test_transport_tls_and_diagnostic_integrity(self):
        url = 'https://github.com/'
        for value, expected in [(Mock(returncode=0,stdout=b'bad'), 'unknown-response'),
                                (Mock(returncode=0,stdout=b'\n[]'), 'unknown-response'),
                                (Mock(returncode=60,stdout=b''), 'transport-failed')]:
            with patch.object(services.subprocess, 'run', return_value=value):
                self.assertEqual(services.http_probe(url)['response'], expected)
        result = exchange(url, 302, redirect_url='https://bad.example/?token=PRIVATE')
        result.stderr = b'PRIVATE'
        with patch.object(services.subprocess, 'run', return_value=result):
            self.assertNotIn('PRIVATE', json.dumps(services.http_probe(url)))

    def test_config_mismatch_stops_before_any_observation(self):
        with patch.object(services, 'require_active_config', side_effect=services.ClientConfigMismatch('wrong')), \
                patch.object(services, 'ntp_probe') as ntp, patch.object(services, 'http_probe') as http, \
                patch.object(sys, 'argv', ['probe']), patch('builtins.print'):
            self.assertEqual(services.main(), 2)
            ntp.assert_not_called()
            http.assert_not_called()
