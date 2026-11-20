import asyncio
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest

from aiohttp import web

from race_probe import race_condition_test
from signature_vectors import canonical, sign_hmac, sign_request


HERE = Path(__file__).resolve().parent


class SignatureExamples(unittest.TestCase):
    def node_vector(self, v):
        run = subprocess.run(['node', str(HERE / 'signature_vectors.mjs')], input=json.dumps(v),
                             text=True, encoding='utf-8', capture_output=True, check=True)
        return json.loads(run.stdout)

    def test_fixed_scalar_array_unicode_vector(self):
        params = {'isVip': False, 'ids': [1, 2, None], 'label': '中文', 'empty': None}
        text = 'empty=null&ids=1,2,&isVip=false&label=中文'
        self.assertEqual(canonical(params), text)
        py = sign_request(params, 'test-key')
        self.assertEqual(py['signature'], hashlib.md5((text+'test-key').encode()).hexdigest())
        self.assertEqual(py, self.node_vector({'mode': 'md5', 'params': params, 'secret': 'test-key'}))
        self.assertEqual(bytes.fromhex(py['input_hex']).decode('utf-8'), text)
        self.assertNotIn('test-key'.encode().hex(), py['input_hex'])
        # The old Python str() serialization is observably a different input.
        legacy = '&'.join(f'{k}={params[k]}' for k in sorted(params))
        self.assertNotEqual(py['signature'], hashlib.md5((legacy+'test-key').encode()).hexdigest())

    def test_hmac_preserves_exact_body_and_dynamic_fields(self):
        vector = {'mode': 'hmac', 'body': '{ "ids": [1,2], "isVip":false }',
                  'secret': 'test-secret', 'timestamp': '1700000000123', 'nonce': 'fixed-nonce'}
        py = sign_hmac(vector['body'], vector['secret'], vector['timestamp'], vector['nonce'])
        self.assertEqual(py, self.node_vector(vector))
        self.assertNotEqual(py['signature'], sign_hmac(vector['body'], vector['secret'], vector['timestamp'], 'other')['signature'])
        compact = json.dumps(json.loads(vector['body']), separators=(',', ':'))
        self.assertNotEqual(py['signature'], sign_hmac(compact, vector['secret'], vector['timestamp'], vector['nonce'])['signature'])

    def test_unsupported_serialization_is_explicit(self):
        for params in ({'x': {}}, {'x': 0.1}, {'x': 9007199254740992}):
            with self.assertRaises(ValueError):
                sign_request(params, 'test')
            run = subprocess.run(['node', str(HERE / 'signature_vectors.mjs')], input=json.dumps({'mode': 'md5', 'params': params, 'secret': 'test'}),
                                 text=True, capture_output=True)
            self.assertNotEqual(run.returncode, 0)


class RaceExamples(unittest.IsolatedAsyncioTestCase):
    async def run_fixture(self, guarded):
        state = {'claimed': False, 'count': 0, 'calls': 0, 'active': 0, 'max_active': 0, 'bad_object': 0}
        lock = asyncio.Lock()

        async def claim(request):
            body = await request.json()
            if body != {'couponId': 'controlled-canary'}:
                state['bad_object'] += 1
                return web.json_response({'code': 400})
            state['calls'] += 1
            state['active'] += 1
            state['max_active'] = max(state['max_active'], state['active'])
            async def mutate():
                seen = state['claimed']
                await asyncio.sleep(0.08)
                if seen:
                    return web.json_response({'code': 409, 'message': 'already claimed'})
                state['claimed'] = True
                state['count'] += 1
                return web.json_response({'code': 0, 'claimId': state['count']})
            try:
                if guarded:
                    async with lock:
                        return await mutate()
                return await mutate()
            finally:
                state['active'] -= 1

        app = web.Application()
        app.router.add_post('/claim', claim)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, '127.0.0.1', 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        try:
            result = await race_condition_test(f'http://127.0.0.1:{port}/claim', {}, {'couponId': 'controlled-canary'}, count=5)
            self.assertEqual(state['calls'], 5)  # No consuming warmup.
            self.assertGreater(state['max_active'], 1)
            self.assertEqual(state['bad_object'], 0)
            self.assertEqual(state['active'], 0)
            self.assertTrue(all(r['status'] == 200 for r in result))
            return state['count'], sum(json.loads(r['body'])['code'] == 0 for r in result)
        finally:
            await runner.cleanup()

    async def test_vulnerable_overlaps_and_mutates_more_than_once(self):
        self.assertEqual(await self.run_fixture(False), (5, 5))

    async def test_locked_normal_control_has_one_effect_despite_200(self):
        self.assertEqual(await self.run_fixture(True), (1, 1))

    async def test_invalid_budget_sends_nothing(self):
        with self.assertRaises(ValueError):
            await race_condition_test('http://127.0.0.1:1/claim', {}, {}, count=0)

    async def test_fixture_never_accepts_external_or_hostname_targets(self):
        for url in ('https://example.invalid/claim', 'http://example.invalid/claim',
                    'http://localhost/claim', 'http://user:pass@127.0.0.1/claim'):
            with self.assertRaises(ValueError):
                await race_condition_test(url, {}, {}, count=2)


if __name__ == '__main__':
    unittest.main()
