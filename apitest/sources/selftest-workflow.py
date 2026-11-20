#!/usr/bin/env python3
"""Offline workflow regressions: temporary kernels and loopback HTTP only."""

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import sys
import threading
import unittest

import workflow_engine as workflow


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        status = int(self.path.strip('/'))
        body = ('fixture HTTP ' + str(status)).encode()
        self.send_response(status)
        self.send_header('X-Fixture', 'evidence-preserved')
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        response = json.dumps({
            'body': body.decode('utf-8'),
            'content_type': self.headers.get('Content-Type'),
        }).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(response)


class WorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
        cls.thread = threading.Thread(target=cls.fixture.serve_forever)
        cls.thread.start()
        cls.base = 'http://127.0.0.1:' + str(cls.fixture.server_port)

    @classmethod
    def tearDownClass(cls):
        cls.fixture.shutdown()
        cls.fixture.server_close()
        cls.thread.join()

    def setUp(self):
        workflow._context.data.clear()

    def kernel(self, requests):
        completed = subprocess.run(
            [sys.executable, '-B', str(Path(workflow.__file__).resolve())],
            input=''.join(json.dumps(request) + '\n' for request in requests),
            text=True, encoding='utf-8', capture_output=True, timeout=5,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        return [json.loads(line) for line in completed.stdout.splitlines()], completed.stderr

    def test_http_error_responses_preserve_status_headers_and_body(self):
        for status in (400, 401, 403, 404, 500):
            with self.subTest(status=status):
                result = asyncio.run(workflow.http(self.base + '/' + str(status)))
                self.assertEqual(result['status'], status)
                self.assertEqual(result['headers']['X-Fixture'], 'evidence-preserved')
                self.assertEqual(result['body'], 'fixture HTTP ' + str(status))
                self.assertEqual(result['bodyLength'], len(result['body']))

    def test_http_empty_and_false_json_bodies_are_sent(self):
        for body in ({}, [], False, 0):
            with self.subTest(body=body):
                result = asyncio.run(workflow.http(self.base, method='POST', body=body))
                received = json.loads(result['body'])
                self.assertEqual(received['body'], json.dumps(body))
                self.assertEqual(received['content_type'], 'application/json')

    def test_http_unicode_bytes_and_caller_headers(self):
        headers = {'X-Fixture': 'original'}
        response = asyncio.run(workflow.http(self.base, method='POST', headers=headers, body={'note': '中文'}))
        self.assertEqual(json.loads(json.loads(response['body'])['body']), {'note': '中文'})
        self.assertEqual(headers, {'X-Fixture': 'original'})
        response = asyncio.run(workflow.http(self.base, method='POST', body=b'raw fixture'))
        self.assertEqual(json.loads(response['body'])['body'], 'raw fixture')

    def test_context_inputs_update_and_preserve_persistent_values(self):
        first = asyncio.run(workflow.execute_code("set('retained', 7); return get('endpoint')", {'endpoint': 'fixture'}))
        self.assertEqual(first['result'], 'fixture')
        second = asyncio.run(workflow.execute_code("return [get('endpoint'), get('retained')]", {'endpoint': 'next'}))
        self.assertEqual(second['result'], ['next', 7])
        third = asyncio.run(workflow.execute_code("return get('retained')", {}))
        self.assertEqual(third['result'], 7)

    def test_context_serializes_bytes_and_cycles(self):
        result = asyncio.run(workflow.execute_code("cycle = []; cycle.append(cycle); set('cycle', cycle); set('bytes', b'fixture'); return True"))
        self.assertTrue(result['success'])
        self.assertEqual(result['context'], {'cycle': ['<circular: list>'], 'bytes': 'fixture'})

    def test_kernel_logs_never_become_protocol_responses(self):
        outputs, stderr = self.kernel([
            {'requestId': 1, 'code': "import builtins; builtins.print('{\"success\":true,\"result\":\"library-log\"}'); return 'actual A'"},
            {'requestId': 2, 'code': "return 'actual B'"},
        ])
        self.assertEqual([value['requestId'] for value in outputs], [1, 2])
        self.assertEqual([value['output']['result'] for value in outputs], ['actual A', 'actual B'])
        self.assertIn('library-log', stderr)

    def test_kernel_nonfinite_result_fails_without_breaking_next_response(self):
        outputs, _ = self.kernel([
            {'requestId': 1, 'code': "return float('nan')"},
            {'requestId': 2, 'code': "return 'after nonfinite'"},
        ])
        self.assertEqual(outputs[0]['requestId'], 1)
        self.assertFalse(outputs[0]['output']['success'])
        self.assertIn('Out of range float', outputs[0]['output']['error'])
        self.assertEqual(outputs[1]['output']['result'], 'after nonfinite')

    def test_invalid_context_returns_correlated_failure(self):
        outputs, _ = self.kernel([{'requestId': 1, 'context': [], 'code': 'return True'}])
        self.assertEqual(outputs[0]['requestId'], 1)
        self.assertFalse(outputs[0]['output']['success'])
        self.assertIn('context must be an object', outputs[0]['output']['error'])

    def test_legacy_kernel_input_retains_response_shape(self):
        outputs, _ = self.kernel([{'code': "return 'legacy'"}])
        self.assertTrue(outputs[0]['success'])
        self.assertEqual(outputs[0]['result'], 'legacy')


if __name__ == '__main__':
    unittest.main()
