# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import setup_app as setup


def create_application_files(app_dir):
    for name in (setup.GUI_NAME, setup.CORE_NAME):
        (app_dir / name).touch()


class FingerprintAndMarkerTests(unittest.TestCase):
    def test_requirements_fingerprint_is_stable_and_changes_with_content(self):
        with tempfile.TemporaryDirectory() as temporary:
            requirements = Path(temporary) / setup.REQUIREMENTS_NAME
            requirements.write_text('Pillow>=10,<14\n', encoding='utf-8')

            first = setup.requirements_fingerprint(requirements)
            second = setup.requirements_fingerprint(requirements)
            requirements.write_text(
                'Pillow>=10,<14\npypdfium2>=5.15,<6\n', encoding='utf-8')
            changed = setup.requirements_fingerprint(requirements)

        self.assertEqual(first, second)
        self.assertEqual(len(first), 64)
        self.assertNotEqual(first, changed)

    def test_atomic_marker_round_trip(self):
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / setup.MARKER_NAME
            expected = {'schema': setup.SETUP_SCHEMA, 'value': '日本語'}

            setup.atomic_write_json(marker, expected)

            self.assertEqual(
                json.loads(marker.read_text(encoding='utf-8')), expected)
            self.assertEqual(
                list(marker.parent.glob(f'.{marker.name}.*.tmp')), [])

    def test_atomic_marker_failure_preserves_old_file_and_cleans_temporary(self):
        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / setup.MARKER_NAME
            marker.write_text('{"old": true}\n', encoding='utf-8')

            with (mock.patch.object(
                    setup.os, 'replace', side_effect=OSError('replace failed')),
                  self.assertRaises(setup.SetupError)):
                setup.atomic_write_json(marker, {'old': False})

            self.assertEqual(marker.read_text(encoding='utf-8'), '{"old": true}\n')
            self.assertEqual(
                list(marker.parent.glob(f'.{marker.name}.*.tmp')), [])

    def test_marker_match_requires_schema_hash_and_python_version(self):
        marker = {
            'schema': setup.SETUP_SCHEMA,
            'state': 'ready',
            'requirements_sha256': 'digest',
            'python_version': '3.12.1',
        }

        self.assertTrue(setup.marker_matches(marker, 'digest', '3.12.1'))
        self.assertFalse(setup.marker_matches(marker, 'other', '3.12.1'))
        self.assertFalse(setup.marker_matches(marker, 'digest', None))
        self.assertFalse(setup.marker_matches(
            {**marker, 'state': 'installing'}, 'digest', '3.12.1'))


class EnvironmentPathAndOwnershipTests(unittest.TestCase):
    def test_platform_specific_venv_python_paths(self):
        root = Path('/application')

        self.assertEqual(
            setup.venv_python_path(root, 'nt'),
            root / '.venv' / 'Scripts' / 'python.exe')
        self.assertEqual(
            setup.venv_python_path(root, 'posix'),
            root / '.venv' / 'bin' / 'python')
        self.assertEqual(
            setup.venv_gui_python_path(root, 'nt'),
            root / '.venv' / 'Scripts' / 'pythonw.exe')

    def test_child_environment_is_isolated_without_mutating_parent(self):
        parent = {
            'KEEP': 'yes',
            'PYTHONHOME': 'unsafe-home',
            'PYTHONPATH': 'unsafe-path',
        }

        child = setup.child_environment(parent)

        self.assertEqual(parent['PYTHONHOME'], 'unsafe-home')
        self.assertEqual(parent['PYTHONPATH'], 'unsafe-path')
        self.assertEqual(child['KEEP'], 'yes')
        self.assertNotIn('PYTHONHOME', child)
        self.assertNotIn('PYTHONPATH', child)
        self.assertEqual(child['PYTHONNOUSERSITE'], '1')
        self.assertEqual(child['PYTHONUTF8'], '1')

    def test_new_venv_directory_gets_an_owner_sentinel(self):
        with tempfile.TemporaryDirectory() as temporary:
            app_dir = Path(temporary)

            environment = setup.ensure_owned_venv_directory(app_dir)

            self.assertEqual(environment, app_dir / setup.VENV_NAME)
            self.assertTrue(
                setup.valid_owner_sentinel(environment / setup.OWNER_NAME))

    def test_unknown_existing_venv_is_not_modified(self):
        with tempfile.TemporaryDirectory() as temporary:
            app_dir = Path(temporary)
            environment = app_dir / setup.VENV_NAME
            environment.mkdir()
            user_file = environment / 'user-owned.txt'
            user_file.write_text('keep', encoding='utf-8')

            with self.assertRaisesRegex(
                    setup.SetupError, 'could not be verified as owned'):
                setup.ensure_owned_venv_directory(app_dir)

            self.assertEqual(user_file.read_text(encoding='utf-8'), 'keep')

    def test_symlinked_venv_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            app_dir = Path(temporary) / 'app'
            outside = Path(temporary) / 'outside'
            app_dir.mkdir()
            outside.mkdir()
            try:
                (app_dir / setup.VENV_NAME).symlink_to(
                    outside, target_is_directory=True)
            except OSError as exc:
                self.skipTest(f'symlink unavailable: {exc}')

            with self.assertRaisesRegex(setup.SetupError, 'not a regular folder'):
                setup.ensure_owned_venv_directory(app_dir)

    def test_failed_owner_setup_removes_only_new_empty_venv(self):
        with tempfile.TemporaryDirectory() as temporary:
            app_dir = Path(temporary)
            with (mock.patch.object(
                    setup, 'create_owner_sentinel',
                    side_effect=setup.SetupError('owner failed')),
                  self.assertRaisesRegex(setup.SetupError, 'owner failed')):
                setup.ensure_owned_venv_directory(app_dir)

            self.assertFalse((app_dir / setup.VENV_NAME).exists())


class CommandAndOrchestrationTests(unittest.TestCase):
    def test_preflight_rejects_missing_core_before_environment_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            app_dir = Path(temporary)
            (app_dir / setup.GUI_NAME).touch()
            with (mock.patch.object(setup, 'ensure_supported_bootstrap'),
                  mock.patch.object(setup, 'ensure_venv') as ensure_venv,
                  self.assertRaisesRegex(setup.SetupError, setup.CORE_NAME)):
                setup.setup_application(app_dir)

            ensure_venv.assert_not_called()

    def test_run_checked_uses_argv_fixed_cwd_and_no_shell(self):
        app_dir = Path('/app with spaces & symbols')
        completed = SimpleNamespace(returncode=0)

        with mock.patch.object(
                setup.subprocess, 'run', return_value=completed) as runner:
            setup.run_checked(['/python', '-m', 'pip', 'check'], app_dir)

        call = runner.call_args
        self.assertEqual(call.args[0], ['/python', '-m', 'pip', 'check'])
        self.assertEqual(call.kwargs['cwd'], app_dir)
        self.assertIs(call.kwargs['shell'], False)
        self.assertIs(call.kwargs['stdin'], subprocess.DEVNULL)

    def test_launch_uses_fixed_argv_and_no_shell(self):
        with tempfile.TemporaryDirectory() as temporary:
            app_dir = Path(temporary)
            interpreter = setup.venv_gui_python_path(app_dir)
            interpreter.parent.mkdir(parents=True)
            interpreter.touch()
            gui_script = app_dir / setup.GUI_NAME
            gui_script.touch()

            with mock.patch.object(setup.subprocess, 'Popen') as launcher:
                setup.launch_gui(app_dir)

        call = launcher.call_args
        self.assertEqual(
            call.args[0], [str(interpreter), str(gui_script)])
        self.assertEqual(call.kwargs['cwd'], app_dir)
        self.assertIs(call.kwargs['shell'], False)
        self.assertIs(call.kwargs['stdin'], subprocess.DEVNULL)

    def test_install_uses_isolated_binary_pip_then_dependency_check(self):
        python = Path(r'C:\アプリ & 写真\.venv\Scripts\python.exe')
        app_dir = Path(r'C:\アプリ & 写真')

        with mock.patch.object(setup, 'run_checked') as run_checked:
            setup.install_requirements(python, app_dir)

        install = run_checked.call_args_list[0].args[0]
        self.assertEqual(install[:3], [str(python), '-m', 'pip'])
        self.assertIn('--isolated', install)
        self.assertIn('--disable-pip-version-check', install)
        self.assertIn('install', install)
        self.assertIn('--only-binary=:all:', install)
        self.assertEqual(
            install[install.index('--requirement') + 1],
            str(app_dir / setup.REQUIREMENTS_NAME))
        self.assertEqual(
            run_checked.call_args_list[1].args[0],
            [str(python), '-m', 'pip', '--isolated',
             '--disable-pip-version-check', 'check'])

    def test_matching_marker_and_probe_skip_pip_and_marker_write(self):
        with tempfile.TemporaryDirectory() as temporary:
            app_dir = Path(temporary)
            create_application_files(app_dir)
            python = app_dir / setup.VENV_NAME / 'Scripts' / 'python.exe'
            marker = {
                'schema': setup.SETUP_SCHEMA,
                'state': 'ready',
                'requirements_sha256': 'fingerprint',
                'python_version': '3.12.1',
            }
            with (mock.patch.object(setup, 'ensure_supported_bootstrap'),
                  mock.patch.object(
                      setup, 'setup_lock', return_value=contextlib.nullcontext()),
                  mock.patch.object(
                      setup, 'requirements_fingerprint',
                      return_value='fingerprint'),
                  mock.patch.object(setup, 'ensure_venv', return_value=python),
                  mock.patch.object(
                      setup, 'probe_environment', return_value='3.12.1'),
                  mock.patch.object(
                      setup, 'read_json_control', return_value=marker),
                  mock.patch.object(setup, 'install_requirements') as install,
                  mock.patch.object(setup, 'atomic_write_json') as write_marker,
                  mock.patch.object(setup, 'print_ollama_guidance')):
                result = setup.setup_application(app_dir)

        self.assertEqual(result, python)
        install.assert_not_called()
        write_marker.assert_not_called()

    def test_mismatch_installs_then_writes_ready_marker(self):
        with tempfile.TemporaryDirectory() as temporary:
            app_dir = Path(temporary)
            create_application_files(app_dir)
            python = app_dir / setup.VENV_NAME / 'Scripts' / 'python.exe'
            with (mock.patch.object(setup, 'ensure_supported_bootstrap'),
                  mock.patch.object(
                      setup, 'setup_lock', return_value=contextlib.nullcontext()),
                  mock.patch.object(
                      setup, 'requirements_fingerprint', return_value='new-hash'),
                  mock.patch.object(setup, 'ensure_venv', return_value=python),
                  mock.patch.object(
                      setup, 'probe_environment',
                      side_effect=['3.12.1', '3.12.1']),
                  mock.patch.object(
                      setup, 'read_json_control', return_value=None),
                  mock.patch.object(setup, 'install_requirements') as install,
                  mock.patch.object(setup, 'atomic_write_json') as write_marker,
                  mock.patch.object(setup, 'print_ollama_guidance')):
                result = setup.setup_application(app_dir)

        self.assertEqual(result, python)
        install.assert_called_once_with(python, app_dir.resolve())
        self.assertEqual(write_marker.call_count, 2)
        installing_data = write_marker.call_args_list[0].args[1]
        marker_data = write_marker.call_args_list[1].args[1]
        self.assertEqual(installing_data['state'], 'installing')
        self.assertEqual(marker_data['schema'], setup.SETUP_SCHEMA)
        self.assertEqual(marker_data['state'], 'ready')
        self.assertEqual(marker_data['requirements_sha256'], 'new-hash')
        self.assertEqual(marker_data['python_version'], '3.12.1')

    def test_install_failure_leaves_non_ready_marker_for_next_retry(self):
        with tempfile.TemporaryDirectory() as temporary:
            app_dir = Path(temporary)
            create_application_files(app_dir)
            python = app_dir / setup.VENV_NAME / 'Scripts' / 'python.exe'
            marker_path = app_dir / setup.VENV_NAME / setup.MARKER_NAME
            marker_path.parent.mkdir()
            marker_path.write_text('{"previous": true}\n', encoding='utf-8')
            with (mock.patch.object(setup, 'ensure_supported_bootstrap'),
                  mock.patch.object(
                      setup, 'setup_lock', return_value=contextlib.nullcontext()),
                  mock.patch.object(
                      setup, 'requirements_fingerprint', return_value='hash'),
                  mock.patch.object(setup, 'ensure_venv', return_value=python),
                  mock.patch.object(setup, 'probe_environment', return_value=None),
                  mock.patch.object(
                      setup, 'install_requirements',
                      side_effect=setup.SetupError('pip failed')),
                  mock.patch.object(setup, 'print_ollama_guidance'),
                  self.assertRaisesRegex(setup.SetupError, 'pip failed')):
                setup.setup_application(app_dir)

            marker = json.loads(marker_path.read_text(encoding='utf-8'))
            self.assertEqual(marker['state'], 'installing')
            self.assertFalse(setup.marker_matches(marker, 'hash', '3.12.1'))

    def test_post_install_probe_prints_bounded_diagnostic(self):
        failed = SimpleNamespace(
            returncode=1, stdout='', stderr='prefix-' + ('x' * 9000))
        output = io.StringIO()

        with (mock.patch.object(
                setup.subprocess, 'run', return_value=failed),
              contextlib.redirect_stderr(output)):
            result = setup.probe_environment(
                Path('/venv/python'), Path('/app'), show_error=True)

        self.assertIsNone(result)
        self.assertIn('Failed to import required features', output.getvalue())
        self.assertNotIn('prefix-', output.getvalue())
        self.assertLess(len(output.getvalue()), 8200)

    def test_main_does_not_launch_after_setup_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            with (mock.patch.object(
                    setup, 'setup_application',
                    side_effect=setup.SetupError('failed')),
                  mock.patch.object(setup, 'launch_gui') as launch,
                  contextlib.redirect_stderr(io.StringIO())):
                result = setup.main([
                    '--app-dir', temporary, '--launch'])

        self.assertEqual(result, 1)
        launch.assert_not_called()


class ImportBehaviorTests(unittest.TestCase):
    def test_import_has_no_setup_or_subprocess_side_effect(self):
        root = Path(__file__).resolve().parents[1]
        code = (
            'import subprocess, venv\n'
            'def forbidden(*args, **kwargs):\n'
            '    raise AssertionError("startup side effect")\n'
            'subprocess.run = forbidden\n'
            'venv.EnvBuilder.create = forbidden\n'
            'import setup_app\n'
            'print("imported")\n'
        )

        completed = subprocess.run(
            [sys.executable, '-c', code], cwd=root,
            capture_output=True, text=True, check=False,
            env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.strip(), 'imported')


if __name__ == '__main__':
    unittest.main()
