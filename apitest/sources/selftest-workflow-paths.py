#!/usr/bin/env python3
"""Real local file-helper regressions in disposable task/workspace directories.

No target requests, browsers, existing task files or real session state are used.
UNC syntax is checked without connecting to a remote share.
"""
import asyncio
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
engine_path = Path(os.environ.get('WORKFLOW_ENGINE_TEST_PATH', HERE / 'workflow_engine.py'))
spec = importlib.util.spec_from_file_location('_workflow_path_fixture', engine_path)
workflow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(workflow)


class WorkflowPathTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='workflow-file-paths-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.workspace = self.root / 'framework' / 'work-space'
        self.desktop = self.root / 'synthetic-profile' / 'Desktop'
        self.task = self.root / '显式任务'
        self.workspace.mkdir(parents=True)
        self.desktop.mkdir(parents=True)
        self.task.mkdir()
        self.workspace_patch = patch.object(workflow, '_WORKSPACE_DIR', str(self.workspace))
        self.workspace_patch.start()
        self.addCleanup(self.workspace_patch.stop)
        self.env_patch = patch.dict(os.environ, {'USERPROFILE': str(self.desktop.parent)})
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)
        if hasattr(workflow, '_bind_file_task_root'):
            workflow._bind_file_task_root(None)
        self.context_patch = patch.object(workflow._context, 'data', {})
        self.context_patch.start()
        self.addCleanup(self.context_patch.stop)

    def execute(self, code, context=None):
        return asyncio.run(workflow.execute_code(code, context))

    def test_default_desktop_absolute_write_reaches_requested_real_file(self):
        target = self.desktop / '中文_SRC' / 'evidence' / '复核.json'
        result = workflow.write_file(str(target), {'marker': '真实路径'})
        self.assertEqual(Path(result['path']), target)
        self.assertEqual(json.loads(target.read_text(encoding='utf-8')), {'marker': '真实路径'})
        self.assertFalse((self.workspace / 'C').exists())
        self.assertFalse((self.workspace / 'D').exists())

    def test_default_desktop_reads_existing_file_without_shadow_lookup(self):
        target = self.desktop / '已有记录.md'
        target.write_text('现有记录', encoding='utf-8')
        self.assertEqual(workflow.read_file(str(target)), '现有记录')
        self.assertTrue(workflow.file_exists(str(target)))
        self.assertIn(target.name, workflow.list_dir(str(self.desktop)))

    def test_explicit_taskroot_round_trip_through_execute_code(self):
        target = self.task / '证据' / 'one.txt'
        code = 'saved = writeFile(get("target"), "常量A")\nappendFile(get("target"), "常量B")\nreturn {"saved":saved,"text":readFile(get("target")),"exists":exists(get("target")),"files":ls(get("folder"))}'
        result = self.execute(code, {'taskRoot': str(self.task), 'target': str(target), 'folder': str(target.parent)})
        self.assertTrue(result['success'], result)
        self.assertEqual(Path(result['result']['saved']['path']), target)
        self.assertEqual(target.read_text(encoding='utf-8'), '常量A常量B')
        self.assertEqual(result['result']['text'], '常量A常量B')
        self.assertTrue(result['result']['exists'])
        self.assertEqual(result['result']['files'], ['one.txt'])

    def test_absolute_path_outside_roots_fails_without_creating_shadow(self):
        target = self.task / 'outside.txt'
        with self.assertRaises(ValueError):
            workflow.write_file(str(target), 'must not write')
        self.assertFalse(target.exists())
        self.assertEqual(list(self.workspace.iterdir()), [])

    def test_taskroot_is_not_inherited_by_an_omitted_context(self):
        target = self.task / 'first.txt'
        first = self.execute('return writeFile(get("target"), "first")', {'taskRoot': str(self.task), 'target': str(target)})
        self.assertTrue(first['success'], first)
        later = self.execute('return writeFile(get("target"), "must not overwrite")', {})
        self.assertFalse(later['success'])
        self.assertEqual(later['type'], 'ValueError')
        self.assertEqual(target.read_text(encoding='utf-8'), 'first')

    def test_switch_taskroot_revokes_old_external_root(self):
        other = self.root / '另一个任务'
        other.mkdir()
        target = self.task / 'first.txt'
        self.execute('return writeFile(get("target"), "first")', {'taskRoot': str(self.task), 'target': str(target)})
        later = self.execute('return writeFile(get("target"), "must not overwrite")', {'taskRoot': str(other)})
        self.assertFalse(later['success'])
        self.assertEqual(target.read_text(encoding='utf-8'), 'first')

    def test_relative_paths_stay_in_workspace_even_with_taskroot(self):
        result = self.execute('return writeFile("relative/记录.txt", "workspace")', {'taskRoot': str(self.task)})
        self.assertTrue(result['success'], result)
        self.assertEqual(Path(result['result']['path']), self.workspace / 'relative' / '记录.txt')
        self.assertFalse((self.task / 'relative').exists())

    def test_historical_workspace_prefix_is_supported(self):
        for spelling in ['work-space/one.txt', 'work-space\\two.txt']:
            result = workflow.write_file(spelling, 'marker')
            self.assertEqual(Path(result['path']).parent, self.workspace)

    def test_dot_sequences_in_names_are_preserved(self):
        target = self.workspace / '版..本.txt'
        workflow.write_file(target.name, 'marker')
        self.assertEqual(target.read_text(encoding='utf-8'), 'marker')
        self.assertFalse((self.workspace / '版本.txt').exists())

    def test_parent_segment_is_normalized_only_when_still_inside_root(self):
        workflow.write_file('folder/../normal.txt', 'marker')
        self.assertEqual((self.workspace / 'normal.txt').read_text(encoding='utf-8'), 'marker')
        self.assertFalse((self.workspace / 'folder' / 'normal.txt').exists())

    def test_relative_parent_escape_is_rejected(self):
        for path in ['../escape.txt', 'work-space/../../escape.txt']:
            with self.assertRaises(ValueError):
                workflow.write_file(path, 'must not write')
        self.assertEqual(list(self.workspace.iterdir()), [])

    def test_absolute_parent_escape_is_rejected(self):
        target = str(self.desktop / '..' / 'escape.txt')
        with self.assertRaises(ValueError):
            workflow.write_file(target, 'must not write')
        self.assertFalse((self.desktop.parent / 'escape.txt').exists())

    def test_similar_root_prefix_does_not_grant_access(self):
        target = Path(str(self.workspace) + '-other') / 'escape.txt'
        with self.assertRaises(ValueError):
            workflow.write_file(target, 'must not write')
        self.assertFalse(target.parent.exists())

    def test_exists_does_not_hide_invalid_path_as_missing(self):
        with self.assertRaises(ValueError):
            workflow.file_exists(str(self.task / 'outside.txt'))

    def test_ls_does_not_hide_invalid_path_as_empty(self):
        with self.assertRaises(ValueError):
            workflow.list_dir(str(self.task))

    def test_ls_reports_non_directory_instead_of_empty_success(self):
        file = self.desktop / 'not-a-directory.txt'
        file.write_text('marker', encoding='utf-8')
        result = self.execute('return ls(get("target"))', {'target': str(file)})
        self.assertFalse(result['success'])
        self.assertEqual(result['type'], 'NotADirectoryError')

    def test_append_can_create_requested_parent_directories(self):
        target = self.desktop / 'append' / 'new.txt'
        result = workflow.append_file(str(target), 'marker')
        self.assertEqual(Path(result['path']), target)
        self.assertEqual(target.read_text(encoding='utf-8'), 'marker')

    def test_allowed_missing_paths_keep_existing_none_false_empty_semantics(self):
        target = self.desktop / 'missing'
        self.assertIsNone(workflow.read_file(target))
        self.assertFalse(workflow.file_exists(target))
        self.assertEqual(workflow.list_dir(target), [])

    def test_invalid_taskroot_stops_code_before_side_effects(self):
        for taskroot in ['', 'relative/task', None, 17]:
            result = self.execute('return writeFile("should-not-write.txt", "marker")', {'taskRoot': taskroot})
            self.assertFalse(result['success'], result)
        self.assertFalse((self.workspace / 'should-not-write.txt').exists())

    def test_invalid_file_values_are_not_stringified_to_names(self):
        for value in ['', None, 17, 'with\x00nul']:
            with self.assertRaises(ValueError):
                workflow.write_file(value, 'must not write')
        self.assertEqual(list(self.workspace.iterdir()), [])

    @unittest.skipUnless(os.name == 'nt', 'Windows path semantics')
    def test_drive_relative_and_unqualified_rooted_paths_fail(self):
        for value in ['C:relative.txt', '\\rooted.txt', '/rooted.txt']:
            with self.assertRaises(ValueError):
                workflow.write_file(value, 'must not write')

    @unittest.skipUnless(os.name == 'nt', 'Windows path semantics')
    def test_device_and_alternate_stream_paths_fail(self):
        for value in ['\\\\?\\C:\\marker.txt', '\\\\.\\NUL', '//?/C:/marker.txt', '//./NUL', str(self.desktop / 'one.txt') + ':stream', str(self.desktop / 'trailing.')]:
            with self.assertRaises(ValueError):
                workflow._resolve_safe_path(value)

    @unittest.skipUnless(os.name == 'nt', 'Windows path semantics')
    def test_unc_without_explicit_root_is_rejected_without_network_lookup(self):
        with patch.object(os.path, 'realpath', side_effect=AssertionError('no remote filesystem lookup')):
            with self.assertRaises(ValueError):
                workflow._resolve_safe_path('\\\\server.invalid\\share\\记录.txt')

    @unittest.skipUnless(os.name == 'nt', 'Windows path semantics')
    def test_explicit_unc_spelling_is_preserved_without_share_access(self):
        workflow._bind_file_task_root({'taskRoot': '\\\\server.invalid\\share'})
        expected = '\\\\server.invalid\\share\\记录.txt'
        with patch.object(workflow, '_path_is_within', return_value=True) as checked:
            self.assertEqual(workflow._resolve_safe_path(expected), expected)
        self.assertEqual(checked.call_args.args, (expected, '\\\\server.invalid\\share'))

    def test_existing_link_cannot_escape_storage_root(self):
        link = self.workspace / 'external-link'
        try:
            link.symlink_to(self.task, target_is_directory=True)
        except OSError:
            if os.name != 'nt':
                raise
            import subprocess
            created = subprocess.run(['cmd', '/c', 'mklink', '/J', str(link), str(self.task)], capture_output=True, check=False)
            if created.returncode != 0:
                self.skipTest('No permission to create a disposable filesystem link')
        self.addCleanup(lambda: os.rmdir(link) if link.exists() else None)
        with self.assertRaises(ValueError):
            workflow.write_file('external-link/escape.txt', 'must not write')
        self.assertFalse((self.task / 'escape.txt').exists())


if __name__ == '__main__':
    unittest.main()
