"""Synthetic keys, fake responses and loopback fixtures; no actual platform data."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import dnslog_client as api

KEY = 'SYNTHETIC_API_KEY_0123456789abcdef'
BASE = 'https://logs.controlled.example.org'
NAME = 'case01.logs.controlled.example.org'
LABEL = 'case01-allocated'


class Reply(io.BytesIO):
    pass


class Transport:
    def __init__(self, payload=b'{}', error=None):
        self.payload, self.error, self.requests = payload, error, []

    def open(self, request, timeout):
        self.requests.append((request, timeout))
        if self.error:
            raise self.error
        return Reply(self.payload)


def fixture(transport=None, base=BASE, key=KEY):
    return api.Client({'DNSLOG_BASE_URL': base, 'DNSLOG_API_KEY': key},
                      opener=transport or Transport())


def redirect_payload(hops=1):
    return json.dumps({'redirect_url': f'http://{NAME}/redirect/{hops}?url=https%3A%2F%2Fdestination.example.org%2F',
                      'subdomain': LABEL,
                      'check_path': f'/api/v1/dnslog/check?subdomain={LABEL}&protocol=http&since=3600&limit=100',
                      'steps': [{'step': index + 1, 'status_code': 302} for index in range(hops)]}).encode()


class ClientTests(unittest.TestCase):
    def test_configuration_keeps_key_local_and_environment_override_is_explicit(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / '.env'
            path.write_text('\ufeffDNSLOG_API_KEY=' + KEY + '\nUNKNOWN=ignored\n', encoding='utf-8')
            values = api.configuration(path, {})
            self.assertEqual(values['DNSLOG_API_KEY'], KEY)
            self.assertNotIn('UNKNOWN', values)
            self.assertEqual(api.configuration(path, {'DNSLOG_API_KEY': ''})['DNSLOG_API_KEY'], '')

    def test_status_hides_credentials_and_does_not_construct_an_api_transport(self):
        values = {'DNSLOG_BASE_URL': BASE, 'DNSLOG_PROFILE_URL': BASE + '/profile', 'DNSLOG_API_KEY': KEY}
        with patch.object(api, 'configuration', return_value=values), patch.object(api, 'Client') as construct:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(api.main(['status']), 0)
            construct.assert_not_called()
            self.assertNotIn(KEY, output.getvalue())
            self.assertEqual(json.loads(output.getvalue())['api_connectivity'], 'not_checked')

    def test_probe_generates_unique_nonsecret_markers_without_network(self):
        with patch.object(api.urllib.request, 'build_opener') as network:
            first, second = api.probe(NAME, 'case-01'), api.probe(NAME, 'case-01')
            network.assert_not_called()
        self.assertNotEqual(first['subdomain'], second['subdomain'])
        self.assertTrue(first['subdomain'].endswith('.' + NAME))
        self.assertEqual(first['network_requests_sent'], 0)
        self.assertFalse(first['allocation_verified'])
        self.assertTrue(api.probe(NAME, 'case-01', 'https')['url'].startswith('https://'))

    def test_probe_and_scoped_reads_refuse_urls_wildcards_and_invalid_names(self):
        for name in [BASE + '/profile', '*.example.org', 'a..example.org', '127.0.0.1', 'host.local', 'x.test']:
            with self.subTest(name=name), self.assertRaises(api.ClientError):
                api.probe(name, 'case01')
        with self.assertRaises(api.ClientError):
            api.probe(NAME, 'a/b')

    def test_check_uses_exact_get_query_and_header_without_a_key_in_url(self):
        transport = Transport(b'{"received":true,"dns_count":1,"http_count":0,"total":1}')
        result = fixture(transport).get('check', subdomain=LABEL, protocol='dns', since=180, limit=5)
        request, timeout = transport.requests[0]
        self.assertEqual(request.get_method(), 'GET')
        self.assertEqual(request.get_header('X-api-key'), KEY)
        self.assertNotIn(KEY, request.full_url)
        self.assertEqual(urllib.parse.urlsplit(request.full_url).path, '/api/v1/dnslog/check')
        self.assertEqual(urllib.parse.parse_qs(urllib.parse.urlsplit(request.full_url).query),
                         {'subdomain': [LABEL], 'protocol': ['dns'], 'since': ['180'], 'limit': ['5']})
        self.assertEqual(timeout, 10)
        self.assertEqual(result['verdict'], 'not_assessed')
        self.assertEqual(result['response']['http_count'], 0)

    def test_check_requires_the_allocated_label_instead_of_callback_full_domain(self):
        transport = Transport()
        for value in [NAME, BASE + '/profile', 'a.b', '*.example.org', '', '-invalid']:
            with self.subTest(value=value), self.assertRaises(api.ClientError):
                fixture(transport).get('check', subdomain=value, protocol='all', since=300, limit=1)
        self.assertEqual(transport.requests, [])
        fixture(transport).get('dns-logs', subdomain=LABEL, page=1, page_size=1)
        self.assertIn('subdomain=' + LABEL, transport.requests[0][0].full_url)

    def test_log_results_preserve_query_scope_without_promoting_counts_to_case_evidence(self):
        response = {'received': True, 'dns_count': 4, 'http_count': 0,
                    'dns_logs': [{'query': 'an-older-case.' + NAME}]}
        result = fixture(Transport(json.dumps(response).encode())).get(
            'check', subdomain=LABEL, protocol='all', since=90, limit=5)
        self.assertEqual(result['query_scope'], {'subdomain': LABEL, 'protocol': 'all', 'since': 90, 'limit': 5})
        self.assertEqual(result['response'], response)
        self.assertEqual(result['case_correlation'], 'not_assessed')
        self.assertEqual(result['verdict'], 'not_assessed')
        self.assertFalse(result['target_request_performed'])
        self.assertLessEqual(result['request_started_at'], result['request_completed_at'])
        logs = fixture().get('dns-logs', subdomain=LABEL, page=2, page_size=10)
        self.assertEqual(logs['query_scope'], {'subdomain': LABEL, 'page': 2, 'page_size': 10})

    def test_dns_log_query_requires_explicit_subdomain_and_pagination(self):
        transport = Transport()
        fixture(transport).get('dns-logs', subdomain=NAME, page=2, page_size=10)
        self.assertIn('page=2', transport.requests[0][0].full_url)
        for arguments in [{}, {'subdomain': NAME, 'page': 0, 'page_size': 20}]:
            with self.assertRaises(api.ClientError):
                fixture().get('dns-logs', **arguments)

    def test_subdomain_and_summary_preserve_actual_response_envelope(self):
        for operation, path in [('subdomain', '/api/v1/dnslog/subdomain'), ('summary', '/api/v1/summary')]:
            transport = Transport(b'{"data":{"provider_field":"actual value"}}')
            result = fixture(transport).get(operation)
            self.assertEqual(result['response'], {'data': {'provider_field': 'actual value'}})
            self.assertEqual(transport.requests[0][0].full_url, BASE + path)

    def test_redirect_creation_preserves_target_and_sends_one_authenticated_post_for_each_supported_hop_count(self):
        target = 'https://destination.example.org/path?x=1%2F2&y=three+four#fragment'
        for hops in [1, 2, 3]:
            with self.subTest(hops=hops):
                transport = Transport(redirect_payload(hops))
                result = fixture(transport).redirect(target, hops)
                self.assertEqual(len(transport.requests), 1)
                request, timeout = transport.requests[0]
                self.assertEqual(request.full_url, BASE + '/api/v1/dnslog/redirect')
                self.assertEqual(request.get_method(), 'POST')
                self.assertEqual(request.get_header('X-api-key'), KEY)
                self.assertEqual(request.get_header('Content-type'), 'application/json')
                self.assertEqual(json.loads(request.data), {'url': target, 'hops': hops})
                self.assertFalse(result['callback_visited_by_client'])
                self.assertFalse(result['retry_automatically'])
                self.assertEqual(result['verdict'], 'not_assessed')
                self.assertNotIn(KEY, json.dumps(result))
                self.assertEqual(timeout, 10)

    def test_redirect_reuses_only_explicit_subdomain_and_domain_parameters(self):
        transport = Transport(redirect_payload())
        fixture(transport).redirect('https://destination.example.org/', subdomain=LABEL, domain_name='collector.example.org')
        self.assertEqual(json.loads(transport.requests[0][0].data), {'url': 'https://destination.example.org/',
                         'hops': 1, 'subdomain': LABEL, 'domain': 'collector.example.org'})

    def test_invalid_redirect_hops_urls_and_optional_labels_never_dispatch(self):
        transport = Transport()
        for hops in [0, 4, True, 1.5, '2', None]:
            with self.subTest(hops=hops), self.assertRaises(api.ClientError):
                fixture(transport).redirect('https://destination.example.org/', hops)
        for target in ['file:///tmp/fixture', 'ftp://host.example.org/', '//host.example.org/',
                       'https://user:pass@host.example.org/', 'https://host.example.org/line\nend',
                       'https://host.example.org/a\\b', 'https://host.example.org/%xx',
                       'https://host.example.org:' + '9' * 8 + '/', 'https://host.example.org/' + 'a' * 8192]:
            with self.subTest(target=target[:80]), self.assertRaises(api.ClientError):
                fixture(transport).redirect(target)
        with self.assertRaises(api.ClientError):
            fixture(transport).redirect('https://destination.example.org/', subdomain=NAME)
        self.assertEqual(transport.requests, [])

    def test_returned_check_path_is_queried_only_on_the_configured_management_origin(self):
        transport = Transport(b'{"received":false,"dns_count":0,"http_count":0}')
        result = fixture(transport).redirect_check(f'/api/v1/dnslog/check?subdomain={LABEL}&protocol=http&since=3600&limit=100')
        request, _ = transport.requests[0]
        self.assertEqual(request.get_method(), 'GET')
        self.assertTrue(request.full_url.startswith(BASE + '/api/v1/dnslog/check?'))
        self.assertEqual(urllib.parse.parse_qs(urllib.parse.urlsplit(request.full_url).query),
                         {'subdomain': [LABEL], 'protocol': ['http'], 'since': ['3600'], 'limit': ['100']})
        self.assertEqual(result['operation'], 'check')
        self.assertFalse(result['response']['received'])

    def test_malicious_or_wrong_check_paths_never_receive_the_key(self):
        transport = Transport()
        valid = f'/api/v1/dnslog/check?subdomain={LABEL}'
        for value in ['https://external.example.org' + valid, '//external.example.org' + valid,
                      '/api/v1/profile/apikey?subdomain=x', valid + '&subdomain=other', valid + '&url=https://external.example.org/',
                      valid + '&since=-1', valid + '&limit=101', valid + '#fragment', valid + '&protocol=ftp',
                      '/api/v1/dnslog/check?subdomain=' + NAME]:
            with self.subTest(value=value), self.assertRaises(api.ClientError):
                fixture(transport).redirect_check(value)
        self.assertEqual(transport.requests, [])

    def test_malformed_generation_response_is_not_retried_or_followed(self):
        payloads = [{}, {'error': 'Synthetic provider refusal'}]
        original = json.loads(redirect_payload())
        for changes in [{'check_path': 'https://external.example.org/'}, {'subdomain': 'different-label'},
                        {'steps': []}, {'redirect_url': 'ftp://external.example.org/'}]:
            payloads.append({**original, **changes})
        for payload in payloads:
            with self.subTest(payload=payload):
                transport = Transport(json.dumps(payload).encode())
                with self.assertRaises(api.ClientError) as raised:
                    fixture(transport).redirect('https://destination.example.org/')
                self.assertEqual(raised.exception.code, 'redirect_response_invalid')
                self.assertEqual(len(transport.requests), 1)

    def test_redirect_spec_uses_the_documented_read_route(self):
        transport = Transport(b'{"version":"1.0"}')
        result = fixture(transport).get('redirect-spec')
        self.assertEqual(transport.requests[0][0].full_url, BASE + '/api/v1/redirect/spec')
        self.assertEqual(result['response']['version'], '1.0')

    def test_http_downgrade_userinfo_and_query_bases_are_rejected(self):
        for base in ['http://logs.example.org', 'https://u:p@logs.example.org', BASE + '/api', BASE + '?key=x']:
            with self.subTest(base=base), self.assertRaises(api.ClientError):
                fixture(base=base)

    def test_invalid_keys_arguments_and_mutating_operations_never_dispatch(self):
        transport = Transport()
        for key in ['', 'short', KEY + '\n']:
            with self.assertRaises(api.ClientError):
                fixture(transport, key=key).get('summary')
        for operation in ['rotate-key', 'delete-logs', 'http-logs']:
            with self.assertRaises(api.ClientError):
                fixture(transport).get(operation)
        for change in [{'limit': 101}, {'since': -1}, {'protocol': 'ftp'}, {'limit': True}, {'token': KEY}]:
            arguments = {'subdomain': LABEL, 'protocol': 'all', 'since': 300, 'limit': 20, **change}
            with self.assertRaises(api.ClientError):
                fixture(transport).get('check', **arguments)
        self.assertEqual(transport.requests, [])

    def test_response_and_error_output_do_not_echo_the_key(self):
        payload = json.dumps({'api_key': 'another-private-key', 'nested': [KEY], KEY: 'value'}).encode()
        result = fixture(Transport(payload)).get('summary')
        self.assertNotIn(KEY, json.dumps(result))
        self.assertNotIn('another-private-key', json.dumps(result))
        error = urllib.error.HTTPError(BASE, 403, KEY, {}, Reply(KEY.encode()))
        with self.assertRaises(api.ClientError) as raised:
            fixture(Transport(error=error)).get('summary')
        self.assertEqual(str(raised.exception), 'api_http_error')
        self.assertEqual(raised.exception.status, 403)
        self.assertNotIn(KEY, str(raised.exception))
        self.assertTrue(error.fp.closed)

    def test_hop_log_header_lists_and_raw_http_hide_unrelated_credentials(self):
        private = 'SYNTHETIC_DIFFERENT_SESSION_VALUE'
        payload = {'headers': [{'name': 'Authorization', 'value': 'Bearer ' + private},
                               {'name': 'Cookie', 'value': 'session=' + private},
                               {'name': 'Location', 'value': 'https://destination.example.org/'}],
                   'raw_http': 'GET /redirect/1 HTTP/1.1\r\nAuthorization: Bearer ' + private + '\r\nCookie: session=' + private + '\r\n'}
        result = api.scrub(payload, KEY)
        self.assertNotIn(private, json.dumps(result))
        self.assertEqual(result['headers'][2]['value'], 'https://destination.example.org/')

    def test_non_json_oversized_and_connection_failures_keep_distinct_errors(self):
        for transport, code in [(Transport(b'<html>blocked</html>'), 'api_response_not_json'),
                                (Transport(b'x' * (api.MAX_RESPONSE + 1)), 'api_response_too_large'),
                                (Transport(error=urllib.error.URLError(KEY)), 'api_connection_failed')]:
            with self.assertRaises(api.ClientError) as raised:
                fixture(transport).get('summary')
            self.assertEqual(raised.exception.code, code)

    def test_real_loopback_redirect_never_forwards_authentication(self):
        requests = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                requests.append(self.path)
                self.send_response(302)
                self.send_header('Location', '/must-not-follow')
                self.end_headers()

            do_POST = do_GET

        server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            client = api.Client({'DNSLOG_BASE_URL': f'http://127.0.0.1:{server.server_port}', 'DNSLOG_API_KEY': KEY},
                                allow_loopback_http=True)
            with self.assertRaises(api.ClientError) as raised:
                client.get('summary')
            self.assertEqual(raised.exception.status, 302)
            self.assertEqual(requests, ['/api/v1/summary'])
            with self.assertRaises(api.ClientError) as raised:
                client.redirect('https://destination.example.org/', 3)
            self.assertEqual(raised.exception.status, 302)
            self.assertEqual(requests, ['/api/v1/summary', '/api/v1/dnslog/redirect'])
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)


if __name__ == '__main__':
    unittest.main(verbosity=2)
