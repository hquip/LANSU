#!/usr/bin/env python3
"""Bounded Python HTTP regressions; synthetic random-port loopback only."""
import asyncio
import importlib.util
import io
import json
import pathlib
import socket
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock


HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('_bounded_http_fixture_engine', HERE / 'workflow_engine.py')
engine = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = engine
spec.loader.exec_module(engine)
states = {}
chinese = ('中' * 3333 + '🙂尾').encode('utf-8')
json_body = json.dumps({'fixture': '中文', 'rows': [1, 2, 3]}, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


class Fixture(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_args):
        pass

    def do_HEAD(self):
        self.send_response(200)
        self.send_header('Content-Length', '2000000000')
        self.end_headers()

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.send_body(json.dumps({'method': 'POST', 'body': body.decode('utf-8'),
                                  'authorization': self.headers.get('Authorization'),
                                  'contentType': self.headers.get('Content-Type')}).encode('utf-8'))

    def send_body(self, data):
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split('?', 1)[0]
        state = {'sent': 0, 'closed': False}
        states[path] = state
        if path == '/json':
            self.send_body(json_body)
            return
        if path == '/exact':
            self.send_body(b'a' * 10000)
            return
        if path == '/chinese':
            self.send_body(chinese)
            return
        if path == '/reset':
            self.send_response(200)
            self.send_header('Content-Length', '999999999')
            self.end_headers()
            self.wfile.write(b'partial response')
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_RDWR)
            self.connection.close()
            self.close_connection = True
            return
        if path in ('/large', '/drip'):
            self.send_response(200)
            self.send_header('Content-Length', str(128 * 1024 * 1024))
            self.end_headers()
            piece = b'a' * 16384 if path == '/large' else b'x'
            try:
                until = time.monotonic() + 2
                while state['sent'] < 128 * 1024 * 1024 and time.monotonic() < until:
                    self.wfile.write(piece)
                    self.wfile.flush()
                    state['sent'] += len(piece)
                    time.sleep(0.002 if path == '/large' else 0.01)
            except (BrokenPipeError, ConnectionError, OSError):
                pass
            finally:
                state['closed'] = True
                self.close_connection = True
            return
        self.send_body(b'synthetic fixture')


class HttpReceiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
        cls.server.daemon_threads = True
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f'http://127.0.0.1:{cls.server.server_address[1]}'
        # Disable inherited proxy settings: these fixtures never leave loopback.
        cls.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        cls.no_proxy = mock.patch.object(engine.urllib.request, 'urlopen', cls.opener.open)
        cls.no_proxy.start()

    @classmethod
    def tearDownClass(cls):
        cls.no_proxy.stop()
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def call(self, path, **kwargs):
        return asyncio.run(engine.http(self.base + path, **kwargs))

    def test_large_stream_stops_early_with_truthful_unknown_full_length(self):
        result = self.call('/large', timeout=1)
        self.assertEqual(result['status'], 200)
        self.assertEqual(result['body'], 'a' * 10000)
        self.assertEqual(result['bodyBytes'], 10000)
        self.assertEqual(result['receivedBytes'], 10001)
        self.assertTrue(result['truncated'])
        self.assertFalse(result['complete'])
        self.assertIsNone(result['bodyLength'])
        self.assertEqual(result['bodyLengthAtLeast'], 10001)
        time.sleep(0.04)
        self.assertTrue(states['/large']['closed'])
        self.assertLess(states['/large']['sent'], 1024 * 1024)

    def test_chinese_preview_uses_bytes_and_drops_only_the_boundary_fragment(self):
        result = self.call('/chinese', timeout=1)
        self.assertEqual(result['body'], '中' * 3333)
        self.assertEqual(result['bodyBytes'], 9999)
        self.assertTrue(result['truncated'])
        self.assertNotIn('\uFFFD', result['body'])

    def test_exact_limit_eof_is_complete(self):
        result = self.call('/exact', timeout=1)
        self.assertFalse(result['truncated'])
        self.assertTrue(result['complete'])
        self.assertEqual(result['bodyLength'], 10000)
        self.assertEqual(result['bodyBytes'], 10000)

    def test_json_remains_original_text(self):
        result = self.call('/json', timeout=1)
        self.assertEqual(result['body'], json_body.decode('utf-8'))
        self.assertEqual(result['bodyLength'], len(json_body))
        self.assertFalse(result['truncated'])

    def test_request_body_headers_and_method_are_preserved(self):
        result = self.call('/echo', method='POST', body={'fixture': '中文'},
                           headers={'Authorization': 'Bearer synthetic-fixture'}, timeout=1)
        echoed = json.loads(result['body'])
        self.assertEqual(echoed['method'], 'POST')
        self.assertEqual(json.loads(echoed['body']), {'fixture': '中文'})
        self.assertEqual(echoed['authorization'], 'Bearer synthetic-fixture')
        self.assertEqual(echoed['contentType'], 'application/json')

    def test_head_advertised_length_is_not_a_received_body(self):
        result = self.call('/head', method='HEAD', timeout=1)
        self.assertEqual(result['body'], '')
        self.assertEqual(result['bodyLength'], 0)
        self.assertFalse(result['truncated'])

    def test_slow_drips_obey_the_absolute_receive_deadline(self):
        started = time.monotonic()
        result = self.call('/drip', timeout=0.08)
        self.assertEqual(result['code'], 'HTTP_TIMEOUT')
        self.assertEqual(result['status'], 0)
        self.assertFalse(result['complete'])
        self.assertLess(time.monotonic() - started, 1)
        time.sleep(0.04)
        self.assertTrue(states['/drip']['closed'])

    def test_premature_eof_is_not_a_healthy_short_response(self):
        result = self.call('/reset', timeout=1)
        self.assertEqual(result['code'], 'HTTP_RESPONSE_INCOMPLETE')
        self.assertEqual(result['status'], 0)
        self.assertFalse(result['complete'])

    def test_chunk_reads_never_request_unbounded_bytes_and_decode_split_utf8(self):
        class SplitResponse:
            def __init__(self):
                self.data = io.BytesIO('中文🙂'.encode('utf-8'))
            def read(self, count):
                self_outer.assertGreater(count, 0)
                self_outer.assertLessEqual(count, 4096)
                return self.data.read(1)
        self_outer = self
        result = engine._read_bounded_http_body(SplitResponse())
        self.assertEqual(result['body'], '中文🙂')
        self.assertFalse(result['truncated'])

    def test_malformed_source_utf8_cannot_expand_the_emitted_budget(self):
        result = engine._read_bounded_http_body(io.BytesIO(b'\xff\xff\xff'), limit=4)
        self.assertEqual(result['body'], '\uFFFD')
        self.assertEqual(result['bodyBytes'], 3)
        self.assertTrue(result['truncated'])
        self.assertEqual(result['bodyLength'], 3, 'complete source length is known even if decoded text is limited')

    def test_error_messages_do_not_echo_secret_url_or_library_text(self):
        secret = 'synthetic-cookie-password'
        with mock.patch.object(engine.urllib.request, 'urlopen', side_effect=urllib.error.URLError(secret)):
            result = asyncio.run(engine.http('http://127.0.0.1/fixture'))
        self.assertNotIn(secret, json.dumps(result))
        self.assertEqual(result['code'], 'HTTP_REQUEST_FAILED')
        invalid = asyncio.run(engine.http('http://user:' + secret + '@['))
        self.assertNotIn(secret, json.dumps(invalid))
        self.assertEqual(invalid['status'], 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
