# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import io
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

import sort_photos_ai_gui as gui


class TranslationCatalogTests(unittest.TestCase):
    def test_all_languages_have_complete_nonempty_matching_catalogs(self):
        reference = gui.UI_TEXTS[gui.DEFAULT_UI_LANGUAGE]

        self.assertEqual(set(gui.UI_TEXTS), {'ja', 'en', 'zh-CN'})
        self.assertEqual(
            list(gui.UI_LANGUAGE_NAMES), ['en', 'ja', 'zh-CN'])
        for language, catalog in gui.UI_TEXTS.items():
            with self.subTest(language=language):
                self.assertEqual(set(catalog), set(reference))
                self.assertTrue(all(catalog.values()))
                for key, value in catalog.items():
                    self.assertEqual(
                        gui._format_fields(value),
                        gui._format_fields(reference[key]))

    def test_translate_formats_messages_and_rejects_unknown_values(self):
        self.assertEqual(
            gui.translate('en', 'status_completed', task='Sorting'),
            'Sorting completed.')
        self.assertEqual(
            gui.translate('zh-CN', 'folder_zh_cn'),
            '简体中文文件夹名')
        self.assertEqual(
            gui.translate('zh-CN', 'log_exit_code', code=3),
            '===== 处理结束，退出代码：3 =====\n')
        with self.assertRaisesRegex(ValueError, 'Unsupported UI language'):
            gui.translate('fr', 'ready')
        with self.assertRaisesRegex(KeyError, 'Unknown UI text key'):
            gui.translate('en', 'missing-key')

    def test_user_facing_start_errors_do_not_require_python_knowledge(self):
        for language in gui.UI_TEXTS:
            with self.subTest(language=language):
                message = gui.translate(
                    language, 'error_python_start', error='test error')
                self.assertNotIn('Python', message)
                self.assertNotIn('python', message)


class GuiSettingsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.source = self.root / '検索元 写真'
        self.source.mkdir()

    def tearDown(self):
        self.temporary.cleanup()

    def settings(self, **overrides):
        values = {
            'source': self.source,
            'destination': self.root / '新しい 振り分け先',
            'model': ' qwen3.8:27b ',
            'folder_language': 'ja',
        }
        values.update(overrides)
        return gui.GuiSettings(**values)

    def test_language_defaults_are_english(self):
        settings = gui.GuiSettings(self.source, self.root / 'destination')

        self.assertEqual(gui.DEFAULT_UI_LANGUAGE, 'en')
        self.assertEqual(gui.DEFAULT_FOLDER_LANGUAGE, 'en')
        self.assertEqual(settings.folder_language, 'en')
        self.assertEqual(
            gui.APP_TITLE, 'Easy Photo, Video, and PDF Organizer')

    def test_valid_settings_are_normalized_and_allow_new_destination(self):
        validated = gui.validate_settings(self.settings(), 'prepare')

        self.assertEqual(validated.source, self.source.resolve())
        self.assertEqual(
            validated.destination,
            (self.root / '新しい 振り分け先').resolve())
        self.assertEqual(validated.model, 'qwen3.8:27b')
        self.assertEqual(validated.folder_language, 'ja')
        self.assertFalse(validated.destination.exists())

    def test_simplified_chinese_folder_language_is_accepted(self):
        validated = gui.validate_settings(
            self.settings(folder_language='zh-CN'), 'prepare')

        self.assertEqual(validated.folder_language, 'zh-CN')

    def test_destination_inside_source_is_allowed(self):
        destination = self.source / '整理結果'

        validated = gui.validate_settings(
            self.settings(destination=destination), 'run')

        self.assertEqual(validated.destination, destination.resolve())

    def test_source_same_as_or_inside_destination_is_rejected(self):
        with self.subTest('same directory'):
            with self.assertRaisesRegex(gui.SettingsError, 'same as the source'):
                gui.validate_settings(
                    self.settings(destination=self.source), 'run')

        destination = self.root / '親の振り分け先'
        nested_source = destination / '検索元'
        nested_source.mkdir(parents=True)
        with self.subTest('destination is source parent'):
            with self.assertRaisesRegex(gui.SettingsError, 'parent of the source'):
                gui.validate_settings(
                    self.settings(
                        source=nested_source, destination=destination),
                    'run')

    def test_missing_or_non_directory_source_is_rejected(self):
        missing = self.root / 'missing'
        with self.subTest('missing'):
            with self.assertRaisesRegex(gui.SettingsError, 'was not found'):
                gui.validate_settings(self.settings(source=missing), 'run')

        source_file = self.root / 'source.jpg'
        source_file.write_bytes(b'image')
        with self.subTest('file'):
            with self.assertRaisesRegex(gui.SettingsError, 'was not found'):
                gui.validate_settings(self.settings(source=source_file), 'run')

    def test_existing_file_cannot_be_destination(self):
        destination = self.root / 'destination.txt'
        destination.write_text('not a directory', encoding='utf-8')

        with self.assertRaisesRegex(gui.SettingsError, 'not a folder'):
            gui.validate_settings(
                self.settings(destination=destination), 'run')

    def test_blank_required_values_and_unknown_language_are_rejected(self):
        with self.assertRaises(gui.SettingsError) as raised:
            gui.validate_settings(gui.GuiSettings(
                source='', destination='', model='   ',
                folder_language='fr'), 'run')

        message = str(raised.exception)
        self.assertIn('Select a source folder', message)
        self.assertIn('Select a destination folder', message)
        self.assertIn('Ollama model name', message)
        self.assertIn(
            'Choose English, Japanese, or Simplified Chinese', message)

    def test_unknown_mode_is_rejected(self):
        with self.assertRaisesRegex(
                gui.SettingsError, 'selected operation is invalid'):
            gui.validate_settings(self.settings(), 'unknown')

    def test_validation_errors_follow_the_selected_ui_language(self):
        invalid = gui.GuiSettings(
            source='', destination='', model=' ',
            folder_language='invalid')

        with self.assertRaises(gui.SettingsError) as english:
            gui.validate_settings(invalid, 'prepare', ui_language='en')
        self.assertIn('Select a source folder', str(english.exception))
        self.assertIn(
            'Choose English, Japanese, or Simplified Chinese',
            str(english.exception))

        with self.assertRaises(gui.SettingsError) as chinese:
            gui.validate_settings(invalid, 'prepare', ui_language='zh-CN')
        self.assertIn('请选择源目录', str(chinese.exception))
        self.assertIn('请选择英文、日文或简体中文', str(chinese.exception))

        with self.assertRaises(gui.SettingsError) as japanese:
            gui.validate_settings(invalid, 'prepare', ui_language='ja')
        self.assertIn('検索元フォルダ', str(japanese.exception))
        self.assertIn('英語、日本語、簡体字中国語', str(japanese.exception))


class CommandConstructionTests(unittest.TestCase):
    def test_prepare_command_preserves_special_values_as_argv_items(self):
        settings = gui.GuiSettings(
            source=r'C:\写真 & 動画\春休み',
            destination=r'E:\AI 整理先 (家族)',
            model='vision model & local',
            folder_language='ja',
        )

        command = gui.build_command(
            settings, 'prepare',
            python_executable=r'C:\Program Files\Python\python.exe',
            script_path=r'C:\仕分けアプリ\sort_photos_ai_v2.py')

        self.assertEqual(command, [
            r'C:\Program Files\Python\python.exe',
            r'C:\仕分けアプリ\sort_photos_ai_v2.py',
            '--source', r'C:\写真 & 動画\春休み',
            '--dest', r'E:\AI 整理先 (家族)',
            '--model', 'vision model & local',
            '--folder-language', 'ja',
            '--prepare',
        ])
        self.assertIsInstance(command, list)

    def test_run_command_uses_run_mode(self):
        settings = gui.GuiSettings(
            source='/source', destination='/destination',
            model='vision', folder_language='zh-CN')

        command = gui.build_command(
            settings, 'run', python_executable='/python',
            script_path='/app/sort_photos_ai_v2.py')

        self.assertEqual(command[-1], '--run')
        self.assertNotIn('--prepare', command)
        self.assertEqual(
            command[command.index('--folder-language') + 1], 'zh-CN')

    def test_packaged_command_invokes_worker_without_python_or_script(self):
        settings = gui.GuiSettings(
            source=r'C:\Photos', destination=r'E:\Organized',
            model='vision', folder_language='en')

        command = gui.build_command(
            settings, 'run',
            worker_executable=r'C:\Program Files\EasySort\EasySortWorker.exe')

        self.assertEqual(
            command[0], r'C:\Program Files\EasySort\EasySortWorker.exe')
        self.assertEqual(command[-1], '--run')
        self.assertFalse(any(value.endswith('.py') for value in command))
        self.assertFalse(any('python' in value.lower() for value in command))

    def test_unknown_command_mode_is_rejected(self):
        settings = gui.GuiSettings('/source', '/destination')
        with self.assertRaisesRegex(
                gui.SettingsError, 'selected operation is invalid'):
            gui.build_command(
                settings, 'invalid', python_executable='/python',
                script_path='/app/core.py')

    def test_windows_privacy_document_uses_notepad_without_shell(self):
        path = Path(r'C:\Program Files\EasySort\PRIVACY.md')
        with (mock.patch.object(gui.os, 'name', 'nt'),
              mock.patch.object(gui.subprocess, 'Popen') as popen):
            gui.open_text_document(path)

        self.assertEqual(
            popen.call_args.args[0], ['notepad.exe', str(path)])
        self.assertFalse(popen.call_args.kwargs['shell'])

    def test_child_environment_is_copied_and_forces_utf8_streaming(self):
        original = {
            'EXISTING': 'kept',
            'PYTHONHOME': r'C:\foreign-python',
            'PYTHONPATH': r'C:\foreign-packages',
            'PYTHONUNBUFFERED': '0',
            'PYTHONIOENCODING': 'latin-1',
        }

        child = gui.build_child_environment(original)

        self.assertEqual(original['PYTHONUNBUFFERED'], '0')
        self.assertEqual(original['PYTHONIOENCODING'], 'latin-1')
        self.assertEqual(child['EXISTING'], 'kept')
        self.assertNotIn('PYTHONHOME', child)
        self.assertNotIn('PYTHONPATH', child)
        self.assertEqual(child['PYTHONNOUSERSITE'], '1')
        self.assertEqual(child['PYTHONUNBUFFERED'], '1')
        self.assertEqual(child['PYTHONIOENCODING'], 'utf-8')
        self.assertEqual(child[gui.BUILD_PROFILE_ENV], gui.BUILD_PROFILE)
        self.assertIsNot(child, original)

    def test_default_core_script_exists_next_to_gui(self):
        self.assertEqual(
            gui.core_script_path(),
            Path(gui.__file__).resolve().with_name('sort_photos_ai_v2.py'))
        self.assertTrue(gui.core_script_path().is_file())

    def test_packaged_paths_use_the_executable_directory(self):
        executable = (
            Path.cwd() / 'packaged-test' / 'EasySort.exe')
        executable_directory = executable.resolve().parent
        with (mock.patch.object(gui.sys, 'frozen', True, create=True),
              mock.patch.object(
                  gui.sys, 'executable', str(executable))):
            self.assertEqual(
                gui.application_directory(), executable_directory)
            self.assertEqual(
                gui.packaged_worker_path(),
                executable_directory / 'EasySortWorker.exe')


class ImportBehaviorTests(unittest.TestCase):
    def test_import_does_not_create_tk_window_or_start_process(self):
        root = Path(__file__).resolve().parents[1]
        code = (
            'import subprocess, tkinter\n'
            'def forbidden(*args, **kwargs):\n'
            '    raise AssertionError("startup side effect")\n'
            'tkinter.Tk = forbidden\n'
            'subprocess.Popen = forbidden\n'
            'import sort_photos_ai_gui\n'
            'print("imported")\n'
        )

        completed = subprocess.run(
            [sys.executable, '-c', code], cwd=root,
            capture_output=True, text=True, check=False,
            env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.strip(), 'imported')


class SessionLogTests(unittest.TestCase):
    def test_windows_log_directory_uses_local_app_data(self):
        path = gui.default_log_directory(
            {'LOCALAPPDATA': r'C:\Users\test\AppData\Local'},
            platform_name='nt', home=r'C:\Users\test')

        self.assertEqual(
            path,
            Path(r'C:\Users\test\AppData\Local') / 'EasySort' / 'logs')

    def test_log_directory_has_safe_fallbacks(self):
        windows = gui.default_log_directory(
            {}, platform_name='nt', home=Path('/home/test'))
        posix = gui.default_log_directory(
            {}, platform_name='posix', home=Path('/home/test'))
        configured_posix = gui.default_log_directory(
            {'XDG_STATE_HOME': '/state'}, platform_name='posix',
            home=Path('/home/test'))

        self.assertEqual(
            windows, Path('/home/test/AppData/Local/EasySort/logs'))
        self.assertEqual(
            posix, Path('/home/test/.local/state/EasySort/logs'))
        self.assertEqual(configured_posix, Path('/state/EasySort/logs'))

    def test_session_log_is_unique_utf8_and_line_buffered(self):
        with tempfile.TemporaryDirectory() as temporary:
            path, stream = gui.open_session_log(
                temporary, now=datetime(2026, 11, 14, 9, 8, 7, 654321),
                process_id=4321)
            try:
                stream.write('日本語のログ\n')
                stream.flush()
                self.assertEqual(
                    path.name, 'easy-sort_20261114_090807_654321_4321.log')
                self.assertEqual(
                    path.read_text(encoding='utf-8'), '日本語のログ\n')
            finally:
                stream.close()

    def test_bootstrap_failure_is_persisted_without_a_gui_console(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = gui.write_bootstrap_error(
                'startup traceback details\n', temporary)

            self.assertIsNotNone(path)
            contents = path.read_text(encoding='utf-8')
            self.assertIn('EasySort startup failure', contents)
            self.assertIn('startup traceback details', contents)

    def test_old_session_logs_are_pruned_but_protected_log_is_kept(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            logs = []
            for index in range(5):
                path = directory / f'easy-sort_2026010{index}_000000_000000_1.log'
                path.write_text(str(index), encoding='utf-8')
                logs.append(path)

            gui.prune_session_logs(directory, keep=2, protected=logs[0])

            self.assertEqual(
                {path.name for path in directory.iterdir()},
                {logs[0].name, logs[3].name, logs[4].name})

    def test_log_initialization_failure_does_not_stop_the_gui(self):
        application = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
        application.session_log_path = None
        application._session_log_stream = None
        application._session_log_error = None

        with mock.patch.object(
                gui, 'open_session_log', side_effect=OSError('read only')):
            application._initialize_session_log()

        self.assertIsNone(application.session_log_path)
        self.assertIsNone(application._session_log_stream)
        self.assertEqual(application._session_log_error, 'read only')

    def test_append_log_writes_the_display_and_persistent_file(self):
        application = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
        application._session_log_stream = io.StringIO()
        application._session_log_error = None
        application.log = mock.Mock()
        application.log.index.return_value = '2.0'

        application._append_log('worker output\n')

        self.assertEqual(
            application._session_log_stream.getvalue(), 'worker output\n')
        application.log.insert.assert_called_once_with('end', 'worker output\n')
        application.log.see.assert_called_once_with('end')

    def test_clear_only_clears_the_display_and_retains_file_log(self):
        application = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
        application._session_log_stream = io.StringIO('existing output\n')
        application._session_log_stream.seek(0, io.SEEK_END)
        application._session_log_error = None
        application.log = mock.Mock()

        application._clear_log()

        application.log.delete.assert_called_once_with('1.0', 'end')
        contents = application._session_log_stream.getvalue()
        self.assertIn('existing output', contents)
        self.assertIn('file log retained', contents)

    def test_save_log_copies_the_live_session_log(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / 'session.log'
            destination = root / 'saved.log'
            source.write_text('support details\n', encoding='utf-8')
            application = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
            application.root = object()
            application.ui_language = 'en'
            application.session_log_path = source
            application._session_log_stream = source.open(
                'a', encoding='utf-8', buffering=1)
            application._session_log_error = None
            try:
                with (mock.patch.object(
                          gui.filedialog, 'asksaveasfilename',
                          return_value=str(destination)),
                      mock.patch.object(gui.messagebox, 'showinfo') as showinfo):
                    application._save_log()
            finally:
                application._close_session_log()

            self.assertIn(
                'support details', destination.read_text(encoding='utf-8'))
            showinfo.assert_called_once()

    def test_open_log_folder_opens_the_persistent_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'session.log'
            path.write_text('', encoding='utf-8')
            application = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
            application.root = object()
            application.ui_language = 'en'
            application.session_log_path = path
            application._session_log_error = None

            with mock.patch.object(gui, 'open_folder') as open_folder:
                application._open_log_folder()

            open_folder.assert_called_once_with(path.parent)

    def test_privacy_button_opens_the_bundled_policy(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            policy = root / 'PRIVACY.md'
            policy.write_text('privacy', encoding='utf-8')
            application = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
            application.root = object()
            application.ui_language = 'en'

            with (mock.patch.object(
                    gui, 'application_directory', return_value=root),
                  mock.patch.object(
                      gui, 'open_text_document') as open_text_document):
                application._open_privacy_policy()

            open_text_document.assert_called_once_with(policy)

    def test_licenses_button_opens_the_bundled_source_index(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_index = root / 'SOURCE_CODE.md'
            source_index.write_text('licenses and source', encoding='utf-8')
            application = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
            application.root = object()
            application.ui_language = 'en'

            with (mock.patch.object(
                    gui, 'application_directory', return_value=root),
                  mock.patch.object(
                      gui, 'open_text_document') as open_text_document):
                application._open_licenses_source()

            open_text_document.assert_called_once_with(source_index)


class UiLanguageBehaviorTests(unittest.TestCase):
    class FakeVar:
        def __init__(self, value=''):
            self.value = value

        def get(self):
            return self.value

        def set(self, value):
            self.value = value

    class FakeWidget:
        def __init__(self):
            self.options = {}

        def configure(self, **options):
            self.options.update(options)

    class FakeRoot:
        def __init__(self):
            self.window_title = ''
            self.protocol_handler = None
            self.after_request = None

        def title(self, value):
            self.window_title = value

        def protocol(self, name, handler):
            self.protocol_handler = (name, handler)

        def after(self, delay, handler):
            self.after_request = (delay, handler)

    def test_application_initial_state_defaults_to_english(self):
        root = self.FakeRoot()
        with (mock.patch.object(gui.tk, 'StringVar', self.FakeVar),
              mock.patch.object(gui.OrganizerGUI, '_initialize_session_log'),
              mock.patch.object(gui.OrganizerGUI, '_configure_window'),
              mock.patch.object(gui.OrganizerGUI, '_build_widgets')):
            application = gui.OrganizerGUI(root)

        self.assertEqual(application.ui_language, 'en')
        self.assertEqual(application.ui_language_var.get(), 'English')
        self.assertEqual(application.language_var.get(), 'en')
        self.assertEqual(
            application.status_var.get(),
            'Ready. First select the source and destination folders.')
        self.assertEqual(root.protocol_handler[0], 'WM_DELETE_WINDOW')
        self.assertEqual(root.after_request[0], 100)

    def test_switch_updates_text_without_changing_sort_settings(self):
        application = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
        application.root = self.FakeRoot()
        application.process = None
        application.ui_language = 'ja'
        application.ui_language_var = self.FakeVar('English')
        application.status_var = self.FakeVar('')
        application.source_var = self.FakeVar(r'C:\photos')
        application.destination_var = self.FakeVar(r'E:\organized')
        application.model_var = self.FakeVar('vision:7b')
        application.language_var = self.FakeVar('zh-CN')
        run_button = self.FakeWidget()
        application.localized_widgets = [(run_button, 'run_button')]
        application._configure_fonts = lambda: None

        application._on_ui_language_changed()

        self.assertEqual(application.ui_language, 'en')
        self.assertEqual(
            application.root.window_title,
            'Easy Photo, Video, and PDF Organizer')
        self.assertEqual(run_button.options['text'], '② Start sorting')
        self.assertEqual(application.status_var.get(), gui.UI_TEXTS['en']['ready'])
        self.assertEqual(application.source_var.get(), r'C:\photos')
        self.assertEqual(application.destination_var.get(), r'E:\organized')
        self.assertEqual(application.model_var.get(), 'vision:7b')
        self.assertEqual(application.language_var.get(), 'zh-CN')

        application.ui_language_var.set('简体中文')
        application._on_ui_language_changed()
        self.assertEqual(application.ui_language, 'zh-CN')
        self.assertEqual(run_button.options['text'], '② 开始分类')
        self.assertEqual(application.language_var.get(), 'zh-CN')

        command = gui.build_command(
            gui.GuiSettings('/source', '/destination',
                            folder_language=application.language_var.get()),
            'run', python_executable='/python', script_path='/app/core.py',
            ui_language=application.ui_language)
        self.assertEqual(
            command[command.index('--folder-language') + 1], 'zh-CN')

    def test_ui_language_selector_is_disabled_only_while_running(self):
        application = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
        input_widget = self.FakeWidget()
        application.input_widgets = [input_widget]
        application.prepare_button = self.FakeWidget()
        application.run_button = self.FakeWidget()
        application.open_button = self.FakeWidget()
        application.stop_button = self.FakeWidget()
        application.ui_language_selector = self.FakeWidget()

        class FakeProgress:
            def __init__(self):
                self.started = False

            def start(self, _interval):
                self.started = True

            def stop(self):
                self.started = False

        application.progress = FakeProgress()

        application._set_running(True)
        self.assertEqual(
            application.ui_language_selector.options['state'], 'disabled')
        self.assertTrue(application.progress.started)

        application._set_running(False)
        self.assertEqual(
            application.ui_language_selector.options['state'], 'readonly')
        self.assertFalse(application.progress.started)

    def test_english_success_messages_are_wired_through_finish_process(self):
        application = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
        process = object()
        application.root = self.FakeRoot()
        application.process = process
        application.running_mode = 'run'
        application.stop_requested = False
        application.close_when_finished = False
        application.ui_language = 'en'
        application.status_var = self.FakeVar()
        running_states = []
        log_messages = []
        application._set_running = running_states.append
        application._append_log = log_messages.append

        with mock.patch.object(gui.messagebox, 'showinfo') as showinfo:
            application._finish_process(process, 'run', 0)

        self.assertEqual(running_states, [False])
        self.assertEqual(application.status_var.get(), 'Sorting completed.')
        self.assertEqual(log_messages, ['===== Sorting completed =====\n'])
        showinfo.assert_called_once_with(
            'Completed', 'Sorting completed.', parent=application.root)

    def test_chinese_failure_messages_are_wired_through_finish_process(self):
        application = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
        process = object()
        application.root = self.FakeRoot()
        application.process = process
        application.running_mode = 'prepare'
        application.stop_requested = False
        application.close_when_finished = False
        application.ui_language = 'zh-CN'
        application.status_var = self.FakeVar()
        running_states = []
        log_messages = []
        application._set_running = running_states.append
        application._append_log = log_messages.append

        with mock.patch.object(gui.messagebox, 'showerror') as showerror:
            application._finish_process(process, 'prepare', 7)

        self.assertEqual(running_states, [False])
        self.assertEqual(
            application.status_var.get(),
            '有部分项目未能完成。请检查日志末尾和 results.csv。')
        self.assertEqual(
            log_messages, ['===== 处理结束，退出代码：7 =====\n'])
        title, body = showerror.call_args.args
        self.assertEqual(title, '需要检查')
        self.assertIn('处理过程中发生错误', body)
        self.assertIn('无法分类文件夹', body)
        self.assertEqual(showerror.call_args.kwargs['parent'], application.root)

    def test_chinese_open_destination_prompt_uses_selected_language(self):
        application = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
        application.root = self.FakeRoot()
        application.ui_language = 'zh-CN'
        application.destination_var = self.FakeVar('')

        with mock.patch.object(gui.messagebox, 'showinfo') as showinfo:
            application._open_destination()

        showinfo.assert_called_once_with(
            '请选择目标目录', '请先选择目标目录。', parent=application.root)


class EventPollingTests(unittest.TestCase):
    def test_event_polling_is_bounded_to_keep_the_gui_responsive(self):
        class FakeRoot:
            def __init__(self):
                self.delays = []

            def after(self, delay, _callback):
                self.delays.append(delay)

        application = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
        application.root = FakeRoot()
        application.events = gui.queue.Queue()
        received = []
        application._append_log = received.append
        application._finish_process = lambda *_args: None
        for index in range(gui.MAX_EVENTS_PER_POLL + 25):
            application.events.put(('line', f'{index}\n'))

        application._poll_events()

        self.assertEqual(len(received), gui.MAX_EVENTS_PER_POLL)
        self.assertEqual(application.events.qsize(), 25)
        self.assertEqual(application.root.delays[-1], 1)

        application._poll_events()

        self.assertEqual(len(received), gui.MAX_EVENTS_PER_POLL + 25)
        self.assertTrue(application.events.empty())
        self.assertEqual(application.root.delays[-1], 100)


class ProcessLifecycleTests(unittest.TestCase):
    def test_packaged_start_uses_hidden_console_worker(self):
        application = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
        application.process = None
        application.ui_language = 'en'
        application.events = gui.queue.Queue()
        application.status_var = mock.Mock()
        application._settings = mock.Mock(return_value=gui.GuiSettings(
            source=r'C:\Photos', destination=r'E:\Organized',
            model='vision', folder_language='en'))
        application._write_session_log = mock.Mock()
        application._set_running = mock.Mock()
        application._task_name = mock.Mock(return_value='Sorting')
        application._append_log = mock.Mock()
        worker = Path('/app/EasySortWorker.exe')
        process = mock.Mock()
        reader_thread = mock.Mock()

        with (mock.patch.object(gui, 'is_packaged_application', return_value=True),
              mock.patch.object(gui, 'packaged_worker_path', return_value=worker),
              mock.patch.object(
                  gui, 'application_directory', return_value=Path('/app')),
              mock.patch.object(Path, 'is_file', return_value=True),
              mock.patch.object(gui.os, 'name', 'nt'),
              mock.patch.object(
                  gui.subprocess, 'CREATE_NO_WINDOW', 0x08000000, create=True),
              mock.patch.object(gui.subprocess, 'Popen', return_value=process) as popen,
              mock.patch.object(gui.threading, 'Thread', return_value=reader_thread)):
            application._start('run')

        command = popen.call_args.args[0]
        self.assertEqual(command[0], str(worker))
        self.assertFalse(any(value.endswith('.py') for value in command))
        self.assertEqual(popen.call_args.kwargs['creationflags'], 0x08000000)
        self.assertFalse(popen.call_args.kwargs['shell'])
        reader_thread.start.assert_called_once_with()

    def test_unexpected_log_reader_error_is_reported_and_process_is_reaped(self):
        class BrokenOutput:
            def __iter__(self):
                return self

            def __next__(self):
                raise RuntimeError('reader failed')

            def close(self):
                pass

        class FakeProcess:
            stdout = BrokenOutput()

            def wait(self):
                return 7

        application = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
        application.events = gui.queue.Queue()
        process = FakeProcess()

        application._read_process(process, 'run', 'en')

        events = []
        while not application.events.empty():
            events.append(application.events.get_nowait())
        self.assertTrue(any(
            kind == 'line' and 'reader failed' in str(payload)
            for kind, payload in events))
        self.assertIn(('done', (process, 'run', 7)), events)

    def test_windows_stop_is_nonblocking_and_escalates_to_kill(self):
        class FakeRoot:
            def __init__(self):
                self.scheduled = []

            def after(self, delay, callback):
                self.scheduled.append((delay, callback))

        class FakeStatus:
            def __init__(self):
                self.value = ''

            def set(self, value):
                self.value = value

        class FakeProcess:
            def __init__(self):
                self.terminated = False
                self.killed = False

            def poll(self):
                return None

            def terminate(self):
                self.terminated = True

            def kill(self):
                self.killed = True

        application = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
        process = FakeProcess()
        application.root = FakeRoot()
        application.process = process
        application.stop_requested = False
        application.status_var = FakeStatus()
        application._append_log = lambda _text: None

        with mock.patch.object(gui.os, 'name', 'nt'):
            application._stop_process(process)

        self.assertTrue(process.terminated)
        self.assertFalse(process.killed)
        self.assertEqual(application.root.scheduled[0][0], 5000)
        self.assertIn(
            'Waiting for processing to stop', application.status_var.value)

        application.root.scheduled[0][1]()

        self.assertTrue(process.killed)

    def test_stopped_process_is_reaped_before_a_requested_close(self):
        class FakeRoot:
            def __init__(self):
                self.destroyed = False

            def destroy(self):
                self.destroyed = True

        class FakeStatus:
            def __init__(self):
                self.value = ''

            def set(self, value):
                self.value = value

        process = object()
        application = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
        application.root = FakeRoot()
        application.process = process
        application.running_mode = 'run'
        application.stop_requested = True
        application.close_when_finished = True
        application.status_var = FakeStatus()
        application._append_log = lambda _text: None
        running_states = []
        application._set_running = running_states.append

        application._finish_process(process, 'run', 1)

        self.assertIsNone(application.process)
        self.assertEqual(running_states, [False])
        self.assertIn('resume', application.status_var.value)
        self.assertTrue(application.root.destroyed)


if __name__ == '__main__':
    unittest.main()
