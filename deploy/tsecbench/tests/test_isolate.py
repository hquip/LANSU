"""Linux/root tests using only synthetic temporary workspaces.

Run in the release image: python3 -m unittest discover -s /src/deploy/tsecbench/tests -p test_isolate.py -v
"""
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


if sys.platform != "linux":
    raise unittest.SkipTest("Linux required for isolate workspace and chroot tests")

HELPER = Path(__file__).resolve().parents[1] / "isolate.py"
spec = importlib.util.spec_from_file_location("lansu_isolate", HELPER)
isolate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(isolate)


class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="isolate-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"
        self.source.mkdir()

    def test_confined_links_and_executable_modes_survive(self):
        (self.source / "sub").mkdir()
        (self.source / "sub" / "tool").write_text("test")
        (self.source / "sub" / "tool").chmod(0o6755)
        (self.source / "link").symlink_to("sub/tool")
        (self.source / "dangling").symlink_to("sub/missing")
        target = self.root / "copy"
        isolate.workspace_copy(self.source, target)
        self.assertEqual(os.readlink(target / "link"), "sub/tool")
        self.assertEqual(os.readlink(target / "dangling"), "sub/missing")
        self.assertEqual(stat.S_IMODE((target / "sub" / "tool").stat().st_mode), 0o755)

    def test_escape_and_chained_escape_rejected_before_sync(self):
        original = self.root / "original"
        original.mkdir()
        (original / "keep").write_text("unchanged")
        for link in ("../outside", "/etc/passwd"):
            with self.subTest(link=link):
                (self.source / "escape").symlink_to(link)
                with self.assertRaisesRegex(RuntimeError, "symlink escapes"):
                    isolate.workspace_copy(self.source, self.root / ("copy" + str(len(link))))
                (self.source / "escape").unlink()
                self.assertEqual((original / "keep").read_text(), "unchanged")
        (self.source / "a").symlink_to("b")
        (self.source / "b").symlink_to("../outside")
        with self.assertRaisesRegex(RuntimeError, "symlink escapes"):
            isolate.workspace_copy(self.source, self.root / "chain")

    def test_sync_replaces_types_and_does_not_follow_destination_links(self):
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "keep").write_text("outside")
        target = self.root / "target"
        target.mkdir()
        (target / "directory").symlink_to(outside, target_is_directory=True)
        (target / "file").mkdir()
        (target / "file" / "old").write_text("old")
        (target / "deleted").write_text("deleted")
        (self.source / "directory").mkdir()
        (self.source / "directory" / "new").write_text("new")
        (self.source / "file").write_text("replaced")
        (self.source / "link").symlink_to("file")
        snapshot = self.root / "snapshot"
        isolate.workspace_copy(self.source, snapshot)
        isolate.workspace_sync(snapshot, target)
        self.assertEqual((target / "directory" / "new").read_text(), "new")
        self.assertEqual((target / "file").read_text(), "replaced")
        self.assertEqual((outside / "keep").read_text(), "outside")
        self.assertFalse((outside / "new").exists())
        self.assertFalse((target / "deleted").exists())
        self.assertEqual(os.readlink(target / "link"), "file")

    def test_special_files_and_directory_counts_are_bounded(self):
        os.mkfifo(self.source / "fifo")
        with self.assertRaisesRegex(RuntimeError, "special files"):
            isolate.workspace_copy(self.source, self.root / "special")
        (self.source / "fifo").unlink()
        for name in ("a", "b", "c"):
            (self.source / name).mkdir()
        with mock.patch.object(isolate, "MAX_FILES", 2):
            with self.assertRaisesRegex(RuntimeError, "file count"):
                isolate.workspace_copy(self.source, self.root / "count")

    def test_regular_file_race_cannot_follow_symlink(self):
        secret = self.root / "outside"
        secret.write_text("outside")
        (self.source / "file").write_text("workspace")
        real_open = os.open

        def race_open(path, flags, *args, **kwargs):
            if path == "file":
                (self.source / "file").unlink()
                (self.source / "file").symlink_to(secret)
            return real_open(path, flags, *args, **kwargs)

        with mock.patch.object(isolate.os, "open", side_effect=race_open):
            with self.assertRaises(OSError):
                isolate.workspace_copy(self.source, self.root / "race")
        self.assertFalse((self.root / "race" / "file").exists())


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "dedicated Linux root container required")
class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="isolate-runtime-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.workspace = self.root / "workspace"
        self.workspace.mkdir()
        self.worker = self.root / "worker"

    def launch(self, script, probe=False):
        self.worker.write_text("#!/bin/sh\n" + script)
        self.worker.chmod(0o755)
        command = [sys.executable, str(HELPER), "--worker", str(self.worker), "--workspace", str(self.workspace)]
        if probe:
            command.append("--probe")
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env={**os.environ, "LANSU_TEST_SECRET": "synthetic"})
        self.addCleanup(lambda: process.kill() if process.poll() is None else None)
        if not probe:
            process.stdin.write(b'{"readonly":false}\n')
            process.stdin.flush()
        return process

    def finish(self, process, timeout=120):
        # Keep stdin open until the helper exits: EOF means cancellation.
        process.wait(timeout=timeout)
        output = process.stdout.read()
        error = process.stderr.read()
        process.stdin.close()
        process.stdout.close()
        process.stderr.close()
        self.assertEqual(process.returncode, 0, error.decode())
        return output

    def test_runtime_identity_devices_temp_environment_and_sync(self):
        script = """read -r request
python3 - <<'PY'
import ctypes,json,os,pathlib,tempfile
pathlib.Path('/workspace/created').write_text('updated')
with tempfile.TemporaryFile() as f: f.write(b'ok')
with open('/dev/null','w') as f: f.write('ok')
print(json.dumps({'uid':os.getuid(),'no_new_privileges':ctypes.CDLL(None).prctl(39,0,0,0,0),
 'app':os.path.exists('/app'),'proc':os.path.exists('/proc'),
 'secret':'LANSU_TEST_SECRET' in os.environ}),flush=True)
PY
"""
        output = json.loads(self.finish(self.launch(script)))
        self.assertIn(output.pop("uid"), (65534, 60000, 60001, 60002, 60003))
        self.assertEqual(output, {"no_new_privileges": 1, "app": False, "proc": False, "secret": False})
        self.assertEqual((self.workspace / "created").read_text(), "updated")

    def test_probe_builds_real_runtime(self):
        script = """test "$1" = --probe || exit 10
test -x /bin/sh && test -w /tmp && test -w /dev/null || exit 11
echo xbai-worker-v1
"""
        started = time.monotonic()
        self.assertEqual(self.finish(self.launch(script, probe=True)), b"xbai-worker-v1\n")
        print("isolated runtime probe elapsed: %.2fs" % (time.monotonic() - started), file=sys.stderr)

    def test_eof_kills_ignoring_worker_without_syncing(self):
        process = self.launch("read -r request\necho changed >/workspace/changed\ntrap '' TERM\necho ready\nexec sleep 60\n")
        self.assertEqual(process.stdout.readline(), b"ready\n")
        started = time.monotonic()
        process.stdin.close()
        process.wait(timeout=4)
        self.assertLess(time.monotonic() - started, 3)
        self.assertNotEqual(process.returncode, 0)
        self.assertFalse((self.workspace / "changed").exists())
        process.stdout.close()
        process.stderr.close()

    def test_detached_descendants_are_killed_before_sync(self):
        script = """read -r request
python3 - <<'PY'
import os,time
pid=os.fork()
if pid == 0:
 os.setsid()
 time.sleep(60)
 os._exit(0)
print(pid,flush=True)
PY
"""
        pid = int(self.finish(self.launch(script)))
        with self.assertRaises(ProcessLookupError):
            os.kill(pid, 0)

    @unittest.skipUnless(Path('/opt/lansu-isolate-pool/pool.json').exists(), 'prebuilt pool required')
    def test_pool_reuse_clears_temporary_files_and_uses_separate_uids(self):
        first = self.launch("read -r request\nid -u\necho ready\nsleep 30\n")
        uid_one = int(first.stdout.readline())
        self.assertEqual(first.stdout.readline(), b'ready\n')
        second = self.launch("read -r request\nid -u\ntest ! -e /tmp/from-previous-command\necho temp > /tmp/from-previous-command\n")
        uid_two = int(self.finish(second))
        self.assertNotEqual(uid_one, uid_two)
        self.assertTrue(60000 <= uid_one <= 60003 and 60000 <= uid_two <= 60003)
        first.stdin.close()
        first.wait(timeout=4)
        first.stdout.close()
        first.stderr.close()
        third = self.launch("read -r request\ntest ! -e /tmp/from-previous-command\necho clean\n")
        self.assertEqual(self.finish(third), b'clean\n')

    @unittest.skipUnless(Path('/opt/lansu-isolate-pool/pool.json').exists(), 'prebuilt pool required')
    def test_pool_recovers_orphans_after_helper_crash(self):
        script = """read -r request
python3 - <<'PY'
import os,time
pid=os.fork()
if pid == 0:
 os.setsid()
 while True:
  open('/tmp/orphan-live','w').write('live')
  time.sleep(0.05)
print(pid,flush=True)
time.sleep(60)
PY
"""
        process = self.launch(script)
        pid = int(process.stdout.readline())
        process.kill()
        process.wait(timeout=3)
        process.stdin.close()
        process.stdout.close()
        process.stderr.close()
        recovered = self.launch("read -r request\ntest ! -e /tmp/orphan-live\necho recovered\n")
        self.assertEqual(self.finish(recovered), b'recovered\n')
        status = Path('/proc') / str(pid) / 'status'
        if status.exists():
            self.assertIn('State:\tZ', status.read_text())


if __name__ == "__main__":
    unittest.main()
