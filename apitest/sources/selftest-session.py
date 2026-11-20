#!/usr/bin/env python3
"""Offline session regressions. All credentials are synthetic; all files temporary."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import session_manager as storage
import workflow_engine as workflow


HERE = Path(__file__).resolve().parent


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='apitest-session-')
        self.directory = Path(self.temp.name) / '会话 sessions'
        self.environment = patch.dict(os.environ, {
            'APITEST_SESSION_DIR': str(self.directory),
            'PYTHONIOENCODING': 'utf-8',
        })
        self.environment.start()

    def tearDown(self):
        self.environment.stop()
        self.temp.cleanup()

    def execute(self, code):
        return asyncio.run(workflow.execute_code(code))

    def kernel(self, code):
        result = subprocess.run(
            [sys.executable, '-B', str(HERE / 'workflow_engine.py')],
            input=json.dumps({'code': code}, ensure_ascii=False) + '\n',
            text=True, encoding='utf-8', capture_output=True, timeout=15,
            cwd=self.temp.name,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, '')
        return json.loads(result.stdout)

    def test_persists_across_kernel_restart_with_chinese_and_exact_targets(self):
        target = 'https://example.invalid/甲'
        saved = self.kernel("return saveSession(" + repr(target) + ", {'cookies': {'sid': 'fixture-cookie'}, 'tokens': {'access_token': 'fixture-token'}, 'note': '审核记录'})")
        self.assertTrue(saved['success'])
        self.assertTrue(saved['result']['saved'])
        self.assertNotIn('fixture-', json.dumps(saved))
        loaded = self.kernel('return loadSession(' + repr(target) + ')')
        self.assertTrue(loaded['success'])
        self.assertEqual(loaded['result']['note'], '审核记录')
        self.assertEqual(loaded['result']['tokens']['access_token'], 'fixture-token')
        # Same host does not imply the same identity or workspace target.
        for other in ('https://example.invalid/乙', 'https://example.invalid', 'HTTPS://example.invalid/甲'):
            self.assertEqual(storage.SessionManager(other).load_session(), {})

    def test_workflow_helpers_aliases_and_headers(self):
        result = self.execute("""
setCookies('fixture', {'sid': 'cookie-value'})
setTokens('fixture', {'accessToken': 'token-value', 'tokenType': 'Bearer'})
assert getCookies('fixture') == {'sid': 'cookie-value'}
assert getTokens('fixture')['accessToken'] == 'token-value'
assert buildHeaders('fixture') == buildAuthHeaders('fixture')
assert sessionStatus('fixture')['server_validated'] is False
assert getSessionStatus('fixture')['server_validated'] is False
assert isSessionValid('fixture') is True
return buildHeaders('fixture', {'authorization': 'Basic explicit', 'X-Trace': 'fixture'})
""")
        self.assertTrue(result['success'], result)
        self.assertEqual(result['result'], {'Cookie': 'sid=cookie-value', 'authorization': 'Basic explicit', 'X-Trace': 'fixture'})
        manager = storage.SessionManager('fixture')
        manager.save_tokens({'Authorization': 'Custom fixture'})
        self.assertEqual(manager.build_headers()['Authorization'], 'Custom fixture')
        manager.save_cookies({})
        self.assertNotIn('Cookie', manager.build_headers())
        manager.save_tokens({})
        self.assertFalse(manager.is_session_valid())

    def test_status_redacts_credentials_and_local_ttl(self):
        manager = storage.SessionManager('fixture')
        self.assertFalse(manager.get_status()['exists'])
        with patch.object(storage.time, 'time', return_value=1000):
            manager.save_tokens({'token': 'sensitive-fixture', 'refresh_token': 'refresh-fixture'})
        with patch.object(storage.time, 'time', return_value=1001):
            self.assertTrue(manager.is_session_valid(1001))
            self.assertFalse(manager.is_session_valid(1000))
            self.assertFalse(manager.is_session_valid(0))
            status = manager.get_status()
            self.assertFalse(status['server_validated'])
            self.assertNotIn('sensitive-fixture', json.dumps(status))
            self.assertNotIn('refresh-fixture', json.dumps(status))
        with patch.object(storage.time, 'time', return_value=999):
            self.assertFalse(manager.is_session_valid())
        for invalid in (-1, True, '1000', float('nan'), float('inf'), 10 ** 1000):
            with self.assertRaises(storage.SessionStoreError):
                manager.is_session_valid(invalid)
        manager.save_tokens({'refresh_token': 'refresh-only'})
        self.assertFalse(manager.is_session_valid(), 'a refresh token is not an outgoing access credential')

    def test_path_targets_are_hashes_inside_store(self):
        for target in ('../../outside', '..\\..\\outside', 'C:\\other\\file', '中文/项目?account=甲'):
            manager = storage.SessionManager(target)
            manager.save_session({'note': target})
            self.assertEqual(manager.path.parent, self.directory.resolve())
            self.assertRegex(manager.path.name, r'^[a-f0-9]{64}\.json$')
            self.assertEqual(manager.load_session(), {'note': target})
            if os.name != 'nt':
                self.assertEqual(stat.S_IMODE(manager.path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(manager.root.stat().st_mode), 0o700)
        self.assertEqual(len(list(self.directory.glob('*.json'))), 4)
        self.assertEqual(list(Path(self.temp.name).glob('outside*')), [])

    def test_invalid_input_and_error_messages_exclude_values(self):
        for target in ('', ' ', None, 1, ' padded', 'padded ', 'bad\ntarget', '\ud800'):
            with self.assertRaises(storage.SessionStoreError):
                storage.SessionManager(target)
        manager = storage.SessionManager('fixture')
        for invalid in ([], {'cookies': []}, {'tokens': {'token': 123}}, {'x': float('nan')}, {'note': 'secret-value\ud800'}, {'cookies': {'bad;name': 'secret-value'}}, {'tokens': {'token': 'secret-value\r\nInjected: yes'}}):
            with self.assertRaises(storage.SessionStoreError) as caught:
                manager.save_session(invalid)
            self.assertNotIn('secret-value', str(caught.exception))
        manager.save_tokens({'token': 'secret-value'})
        with self.assertRaises(storage.SessionStoreError):
            manager.build_headers({'Authorization': 'secret-value\r\nInjected: yes'})
        self.assertEqual(manager.load_tokens(), {'token': 'secret-value'})

    def test_corrupt_and_mismatched_record_fail_without_overwrite(self):
        manager = storage.SessionManager('fixture')
        manager.save_tokens({'token': 'fixture'})
        for contents in ('secret-value invalid JSON', json.dumps({'version': 1, 'target': 'other', 'updated_at_ms': 1, 'data': {}})):
            manager.path.write_text(contents, encoding='utf-8')
            failed = self.execute("return loadSession('fixture')")
            self.assertFalse(failed['success'])
            self.assertEqual(failed['type'], 'SessionStoreError')
            self.assertNotIn('secret-value', json.dumps(failed))
            with self.assertRaises(storage.SessionStoreError):
                manager.save_cookies({'sid': 'new-value'})
            self.assertEqual(manager.path.read_text(encoding='utf-8'), contents)

    def test_failed_atomic_replace_keeps_original_and_reports_failure(self):
        manager = storage.SessionManager('fixture')
        manager.save_tokens({'token': 'before'})
        with patch.object(storage.os, 'replace', side_effect=PermissionError('fixture-write-failure')):
            with self.assertRaises(storage.SessionStoreError):
                manager.save_tokens({'token': 'after'})
        self.assertEqual(manager.load_tokens(), {'token': 'before'})
        self.assertEqual(list(self.directory.glob('*.tmp')), [])
        blocked = Path(self.temp.name) / 'regular-file'
        blocked.write_text('fixture', encoding='utf-8')
        with patch.dict(os.environ, {'APITEST_SESSION_DIR': str(blocked)}):
            for call in ("setCookies('fixture', {})", "getTokens('fixture')", "buildHeaders('fixture')", "isSessionValid('fixture')"):
                result = self.execute('return ' + call)
                self.assertFalse(result['success'])
                self.assertEqual(result['type'], 'SessionStoreError')

    @unittest.skipUnless(os.name == 'nt', 'Windows ACL regression')
    def test_windows_rejects_existing_broad_acl_without_changing_it(self):
        self.directory.mkdir()
        marker = self.directory / 'existing.txt'
        marker.write_text('non-session fixture', encoding='utf-8')

        def acl(path, *arguments):
            result = subprocess.run(['icacls', str(path), *arguments], capture_output=True,
                                    creationflags=subprocess.CREATE_NO_WINDOW, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout

        # An ordinary temp directory inherits ACL entries for administrators.
        # Verify the store rejects it without changing permissions or content.
        before = acl(self.directory)
        result = self.execute("return setTokens('fixture', {'token': 'sensitive-fixture'})")
        self.assertFalse(result['success'])
        self.assertEqual(result['type'], 'SessionStoreError')
        self.assertNotIn('sensitive-fixture', json.dumps(result))
        self.assertEqual(acl(self.directory), before)
        self.assertEqual(list(self.directory.iterdir()), [marker])

        private = Path(self.temp.name) / 'private-fixture'
        with patch.dict(os.environ, {'APITEST_SESSION_DIR': str(private)}):
            manager = storage.SessionManager('fixture')
            manager.save_tokens({'token': 'fixture'})
            acl(manager.path, '/grant', '*S-1-1-0:R')  # broaden a synthetic file only
            before = acl(manager.path)
            with self.assertRaises(storage.SessionStoreError):
                manager.load_tokens()
            with self.assertRaises(storage.SessionStoreError):
                manager.save_tokens({'token': 'changed'})
            self.assertEqual(acl(manager.path), before)

    def test_concurrent_process_updates_preserve_distinct_fields(self):
        def update(index):
            return self.kernel("return saveSession('parallel', {'field" + str(index) + "': " + str(index) + '})')
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(update, range(16)))
        self.assertTrue(all(result['success'] for result in results), results)
        manager = storage.SessionManager('parallel')
        self.assertEqual(manager.load_session(), {'field' + str(i): i for i in range(16)})
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(self.kernel, "return setCookies('parallel', {'sid': 'cookie'})"),
                       pool.submit(self.kernel, "return setTokens('parallel', {'token': 'token'})")]
            self.assertTrue(all(future.result()['success'] for future in futures))
        self.assertEqual(manager.load_cookies(), {'sid': 'cookie'})
        self.assertEqual(manager.load_tokens(), {'token': 'token'})
        self.assertEqual(len(manager.load_session()), 18)

    def test_os_lock_releases_after_process_exit(self):
        code = "import os; from session_manager import SessionManager\nwith SessionManager('crashed')._locked(): os._exit(0)"
        crashed = subprocess.run([sys.executable, '-B', '-c', code], cwd=HERE, capture_output=True, timeout=15)
        self.assertEqual(crashed.returncode, 0, crashed.stderr)
        started = time.monotonic()
        self.assertTrue(storage.SessionManager('crashed').save_tokens({'token': 'fixture'})['saved'])
        self.assertLess(time.monotonic() - started, 5)

    @unittest.skipUnless(os.name == 'nt', 'Windows byte-lock regression')
    def test_empty_lock_file_can_already_be_locked_by_another_process(self):
        import msvcrt
        manager = storage.SessionManager('empty-lock')
        storage._ensure_windows_private_dir(manager.root)
        descriptor = os.open(manager.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        worker = None
        try:
            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            self.assertEqual(os.fstat(descriptor).st_size, 0)
            worker = subprocess.Popen([sys.executable, '-B', str(HERE / 'workflow_engine.py')],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      text=True, encoding='utf-8', creationflags=subprocess.CREATE_NO_WINDOW)
            code = "log('EMPTY_LOCK_WORKER_READY'); return setTokens('empty-lock', {'token': 'fixture'})"
            worker.stdin.write(json.dumps({'code': code}) + '\n')
            worker.stdin.close()
            worker.stdin = None
            self.assertIn('EMPTY_LOCK_WORKER_READY', worker.stderr.readline())
            time.sleep(0.2)  # give the ready worker time to contend with the held empty lock
            msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)
            output, errors = worker.communicate(timeout=15)
            result = json.loads(output)
            self.assertTrue(result['success'], result)
            self.assertTrue(result['result']['saved'])
            self.assertEqual(errors, '')
        finally:
            os.close(descriptor)
            if worker is not None and worker.poll() is None:
                worker.kill()
                worker.communicate(timeout=5)

    @unittest.skipUnless(os.name == 'nt', 'Windows record metadata synchronization')
    def test_record_acl_is_not_read_while_another_operation_holds_lock(self):
        manager = storage.SessionManager('metadata-lock')
        manager.save_tokens({'token': 'fixture'})
        directory_checked = threading.Event()
        record_checked = threading.Event()
        allow_record_check = threading.Event()

        def read():
            # Observe the actual ACL read boundary, and hold it open so the
            # regression does not depend on an unusually slow OS metadata call.
            def observe(frame, event, argument):
                if frame.f_code.co_name == 'verify_acl':
                    if event == 'return' and frame.f_locals.get('directory') is True:
                        directory_checked.set()
                    if event == 'call' and frame.f_locals.get('path') == manager.path:
                        record_checked.set()
                        if not allow_record_check.wait(5):
                            raise AssertionError('metadata reader was not released')
            sys.setprofile(observe)
            try:
                return storage.SessionManager('metadata-lock').load_tokens()
            finally:
                sys.setprofile(None)

        with ThreadPoolExecutor(max_workers=1) as pool:
            try:
                with manager._locked():
                    reader = pool.submit(read)
                    self.assertTrue(directory_checked.wait(5), 'reader did not reach directory validation')
                    inspected_while_locked = record_checked.wait(0.2)
            finally:
                allow_record_check.set()
            self.assertEqual(reader.result(timeout=10), {'token': 'fixture'})
            self.assertFalse(inspected_while_locked, 'record ACL access must wait for the target lock')
            self.assertTrue(record_checked.is_set())


if __name__ == '__main__':
    unittest.main(verbosity=2)
