# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import ast
import io
import os
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

import sort_photos_ai_gui as gui

layout = gui


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / 'EasySort.gui.manifest'

ASM1 = 'urn:schemas-microsoft-com:asm.v1'
ASM3 = 'urn:schemas-microsoft-com:asm.v3'
COMPAT = 'urn:schemas-microsoft-com:compatibility.v1'
WS2005 = 'http://schemas.microsoft.com/SMI/2005/WindowsSettings'
WS2016 = 'http://schemas.microsoft.com/SMI/2016/WindowsSettings'


def tag(namespace, name):
    return f'{{{namespace}}}{name}'


def signature(element):
    """Compare XML meaning independently of indentation and prefixes."""
    return (
        element.tag,
        dict(element.attrib),
        (element.text or '').strip(),
        [signature(child) for child in element],
    )


class ManifestTests(unittest.TestCase):
    def test_only_dpi_settings_are_added_to_pinned_manifest(self):
        root = ET.parse(MANIFEST).getroot()
        settings = root.find(
            f'{tag(ASM3, "application")}/{tag(ASM3, "windowsSettings")}')
        self.assertIsNotNone(settings)

        legacy = settings.findall(tag(WS2005, 'dpiAware'))
        modern = settings.findall(tag(WS2016, 'dpiAwareness'))
        self.assertEqual(len(legacy), 1)
        self.assertEqual(len(modern), 1)
        self.assertEqual(
            signature(legacy[0]),
            (tag(WS2005, 'dpiAware'), {}, 'true/pm', []))
        self.assertEqual(
            signature(modern[0]),
            (tag(WS2016, 'dpiAwareness'), {}, 'PerMonitorV2', []))

        settings.remove(legacy[0])
        settings.remove(modern[0])

        baseline = ET.fromstring(
            """<assembly xmlns="urn:schemas-microsoft-com:asm.v1"
                          manifestVersion="1.0">
              <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
                <security>
                  <requestedPrivileges>
                    <requestedExecutionLevel level="asInvoker"
                                             uiAccess="false"/>
                  </requestedPrivileges>
                </security>
              </trustInfo>
              <compatibility
                  xmlns="urn:schemas-microsoft-com:compatibility.v1">
                <application>
                  <supportedOS Id="{e2011457-1546-43c5-a5fe-008deee3d3f0}"/>
                  <supportedOS Id="{35138b9a-5d96-4fbd-8e2d-a2440225f93a}"/>
                  <supportedOS Id="{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}"/>
                  <supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/>
                  <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
                </application>
              </compatibility>
              <application xmlns="urn:schemas-microsoft-com:asm.v3">
                <windowsSettings>
                  <longPathAware
                    xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings"
                    >true</longPathAware>
                </windowsSettings>
              </application>
              <dependency>
                <dependentAssembly>
                  <assemblyIdentity type="win32"
                    name="Microsoft.Windows.Common-Controls"
                    version="6.0.0.0" processorArchitecture="*"
                    publicKeyToken="6595b64144ccf1df" language="*"/>
                </dependentAssembly>
              </dependency>
            </assembly>""")
        self.assertEqual(signature(root), signature(baseline))

    def test_manifest_is_only_attached_to_gui_executable(self):
        tree = ast.parse(
            (ROOT / 'EasySort.spec').read_text(encoding='utf-8'))

        executables = {}
        for statement in tree.body:
            if not isinstance(statement, ast.Assign):
                continue
            value = statement.value
            if not (
                    isinstance(value, ast.Call)
                    and isinstance(value.func, ast.Name)
                    and value.func.id == 'EXE'):
                continue
            self.assertEqual(len(statement.targets), 1)
            target = statement.targets[0]
            self.assertIsInstance(target, ast.Name)
            executables[target.id] = {
                keyword.arg: keyword.value for keyword in value.keywords}

        self.assertEqual(set(executables), {'gui_exe', 'worker_exe'})
        gui_exe = executables['gui_exe']
        worker_exe = executables['worker_exe']

        self.assertEqual(ast.literal_eval(gui_exe['name']), 'EasySort')
        self.assertFalse(ast.literal_eval(gui_exe['console']))
        self.assertEqual(
            ast.literal_eval(worker_exe['name']), 'EasySortWorker')
        self.assertTrue(ast.literal_eval(worker_exe['console']))
        self.assertNotIn('manifest', worker_exe)

        expected = ast.parse(
            "str(project_dir / 'EasySort.gui.manifest')",
            mode='eval').body
        self.assertEqual(
            ast.dump(gui_exe['manifest']), ast.dump(expected))

        all_manifest_arguments = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.keyword) and node.arg == 'manifest']
        self.assertEqual(len(all_manifest_arguments), 1)

    def test_store_wrapper_still_delegates_to_standard_spec(self):
        source = (ROOT / 'EasySortStore.spec').read_text(encoding='utf-8')
        tree = ast.parse(source)
        strings = {
            node.value for node in ast.walk(tree)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, str)}
        self.assertIn('EasySort.spec', strings)
        self.assertIn('store-no-heif', strings)
        self.assertNotIn('EasySort.gui.manifest', strings)
        self.assertFalse(any(
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == 'EXE'
            for node in ast.walk(tree)))

    def test_gui_has_no_process_dpi_setter_or_window_subclass(self):
        forbidden = {
            'SetProcessDPIAware',
            'SetProcessDpiAwareness',
            'SetProcessDpiAwarenessContext',
            'SetThreadDpiAwarenessContext',
            'SetWindowLongPtrW',
            'SetWindowLongW',
            'SetWindowSubclass',
        }
        for filename in ('sort_photos_ai_gui.py',):
            with self.subTest(filename=filename):
                tree = ast.parse(
                    (ROOT / filename).read_text(encoding='utf-8'))
                names = {
                    node.attr for node in ast.walk(tree)
                    if isinstance(node, ast.Attribute)}
                names.update(
                    node.id for node in ast.walk(tree)
                    if isinstance(node, ast.Name))
                names.update(
                    node.value for node in ast.walk(tree)
                    if isinstance(node, ast.Constant)
                    and isinstance(node.value, str))
                self.assertFalse(forbidden.intersection(names))


class GeometryTests(unittest.TestCase):
    def test_unconstrained_sizes_at_supported_dpi_values(self):
        scenarios = (
            (96, (900, 720), (780, 650)),
            (120, (1125, 900), (975, 813)),
            (144, (1350, 1080), (1170, 975)),
            (192, (1800, 1440), (1560, 1300)),
        )
        for dpi, initial, minimum in scenarios:
            with self.subTest(dpi=dpi):
                display = layout.Display(dpi, 3840, 2100, 24, 64)
                self.assertEqual(display.initial, initial)
                self.assertEqual(display.minimum, minimum)

    def test_1080p_work_area_includes_taskbar_and_decorations(self):
        scenarios = (
            (96, (900, 720), (780, 650)),
            (120, (1125, 900), (975, 813)),
            (144, (1350, 960), (1170, 960)),
            (192, (1800, 960), (1560, 960)),
        )
        for dpi, initial, minimum in scenarios:
            with self.subTest(dpi=dpi):
                display = layout.Display(
                    dpi, work_width=1920, work_height=1000,
                    frame_width=16, frame_height=40)
                self.assertEqual(display.available, (1904, 960))
                self.assertEqual(display.initial, initial)
                self.assertEqual(display.minimum, minimum)
                for width, height in (display.initial, display.minimum):
                    self.assertLessEqual(width + 16, 1920)
                    self.assertLessEqual(height + 40, 1000)

    def test_small_work_area_caps_both_dimensions(self):
        display = layout.Display(
            192, 1280, 680, 32, 72,
            work_left=-1280, work_top=40, native=True)
        self.assertEqual(display.available, (1248, 608))
        self.assertEqual(display.initial, (1248, 608))
        self.assertEqual(display.minimum, (1248, 608))

    def test_normal_user_resize_is_preserved(self):
        display = layout.Display(96, 1920, 1040, 16, 40)
        self.assertEqual(display.resized((1130, 850)), (1130, 850))
        self.assertEqual(display.resized((820, 670)), (820, 670))
        self.assertEqual(display.resized((400, 300)), (780, 650))
        self.assertEqual(display.resized((2200, 1300)), (1904, 1000))

    def test_monitor_transition_keeps_a_size_that_still_fits(self):
        first = layout.Display(96, 1920, 1040, 16, 40)
        second = layout.Display(
            144, 2560, 1380, 24, 60, work_left=1920)
        user_size = (1250, 1000)
        self.assertEqual(first.resized(user_size), user_size)
        self.assertEqual(second.resized(user_size), user_size)

    def test_geometry_never_produces_nonpositive_dimensions(self):
        display = layout.Display(192, 12, 20, 32, 64)
        self.assertEqual(display.minimum, (1, 1))
        self.assertEqual(display.initial, (1, 1))

    def test_unchanged_display_does_not_reset_user_geometry(self):
        form = layout.ScrolledForm.__new__(layout.ScrolledForm)
        form.root = mock.Mock()
        form.root.winfo_ismapped.return_value = True
        form.root.state.return_value = 'normal'
        form._display = layout.Display(96, 1920, 1040, 16, 40)
        form._window_pending = True

        with mock.patch.object(
                layout, 'current_display', return_value=form._display):
            form._fit_window()

        form.root.geometry.assert_not_called()
        form.root.minsize.assert_not_called()
        self.assertFalse(form._window_pending)

    def test_initial_geometry_preserves_negative_monitor_origin(self):
        form = layout.ScrolledForm.__new__(layout.ScrolledForm)
        form.root = mock.Mock()
        form.root.winfo_ismapped.return_value = True
        form.root.state.return_value = 'normal'
        form.root.winfo_width.return_value = 900
        form.root.winfo_height.return_value = 720
        form._display = None
        form._window_pending = True
        form.refresh = mock.Mock()

        display = layout.Display(
            192, 1280, 680, 32, 72,
            work_left=-1280, work_top=40, native=True)

        with mock.patch.object(
                layout, 'current_display', return_value=display):
            form._fit_window()

        form.root.minsize.assert_called_once_with(1248, 608)
        form.root.geometry.assert_called_once_with(
            '1248x608+-1280+40')
        form.refresh.assert_called_once_with()

    def test_maximized_window_is_not_reset(self):
        form = layout.ScrolledForm.__new__(layout.ScrolledForm)
        form.root = mock.Mock()
        form.root.winfo_ismapped.return_value = True
        form.root.state.return_value = 'zoomed'
        form._window_pending = True

        with mock.patch.object(layout, 'current_display') as read_display:
            form._fit_window()

        read_display.assert_not_called()
        form.root.geometry.assert_not_called()
        form.root.minsize.assert_not_called()


class ResponsiveLayoutTests(unittest.TestCase):
    def test_primary_buttons_use_their_measured_widths(self):
        self.assertEqual(layout.flow_columns((340, 170), 520, 10), 2)
        self.assertEqual(layout.flow_columns((340, 170), 519, 10), 1)
        self.assertEqual(layout.flow_columns((680, 340), 1040, 20), 2)
        self.assertEqual(layout.flow_columns((680, 340), 900, 20), 1)

    def test_four_footer_buttons_reflow_to_two_or_one_columns(self):
        widths = (180, 100, 130, 170)
        self.assertEqual(layout.flow_columns(widths, 604), 4)
        self.assertEqual(layout.flow_columns(widths, 400), 2)
        self.assertEqual(layout.flow_columns(widths, 350), 1)

    def test_grid_uses_maximum_width_in_each_shared_column(self):
        widths = (180, 60, 110, 170)
        # Two columns require max(180, 110) + max(60, 170) + 8.
        # Three columns require 180 + 60 + 110 + 16.
        self.assertEqual(layout.flow_columns(widths, 357), 1)
        self.assertEqual(layout.flow_columns(widths, 358), 2)
        self.assertEqual(layout.flow_columns(widths, 365), 2)
        self.assertEqual(layout.flow_columns(widths, 366), 3)

    def test_three_columns_can_fit_when_two_columns_do_not(self):
        widths = (180, 60, 50, 170)
        self.assertEqual(layout.flow_columns(widths, 305), 1)
        self.assertEqual(layout.flow_columns(widths, 306), 3)
        self.assertEqual(layout.flow_columns(widths, 357), 3)
        self.assertEqual(layout.flow_columns(widths, 358), 3)

    def test_radio_rows_use_available_content_width(self):
        widths = (165, 175, 260)
        self.assertEqual(layout.flow_columns(widths, 616), 3)
        self.assertEqual(layout.flow_columns(widths, 450), 2)
        self.assertEqual(layout.flow_columns(widths, 390), 1)
        self.assertEqual(layout.flow_columns((), 100), 0)

    def test_focus_below_viewport_is_revealed(self):
        result = layout.reveal_top(0, 300, 1000, 625, 660)
        self.assertEqual(result, 366)
        self.assertGreaterEqual(625, result)
        self.assertLessEqual(660, result + 300)

    def test_reverse_tab_reveals_control_above_viewport(self):
        self.assertEqual(
            layout.reveal_top(600, 300, 1000, 120, 150), 114)

    def test_visible_focus_does_not_move_scroll_position(self):
        self.assertEqual(
            layout.reveal_top(300, 300, 1000, 350, 380), 300)

    def test_scroll_limits_and_oversized_controls(self):
        self.assertEqual(
            layout.reveal_top(0, 300, 1000, 970, 1000), 700)
        self.assertEqual(
            layout.reveal_top(400, 300, 1000, 0, 35), 0)
        self.assertEqual(
            layout.reveal_top(0, 300, 200, 100, 140), 0)
        self.assertEqual(
            layout.reveal_top(0, 100, 1000, 400, 600), 394)


class LanguageIndependenceTests(unittest.TestCase):
    class Variable:
        def __init__(self, value):
            self.value = value

        def get(self):
            return self.value

        def set(self, value):
            self.value = value

    def test_live_language_sequence_preserves_destination_language(self):
        app = gui.OrganizerGUI.__new__(gui.OrganizerGUI)
        app.root = mock.Mock()
        app.process = None
        app.ui_language = 'en'
        app.ui_language_var = self.Variable('English')
        app.language_var = self.Variable('ja')
        app.source_var = self.Variable('synthetic-source')
        app.destination_var = self.Variable('synthetic-destination')
        app.model_var = self.Variable('synthetic-model')
        app.status_var = self.Variable('')
        app.log = mock.Mock()
        app._layout = mock.Mock()
        app._configure_fonts = mock.Mock()
        button = mock.Mock()
        app.localized_widgets = [(button, 'run_button')]

        for language in ('en', 'ja', 'zh-CN'):
            with self.subTest(language=language):
                app.ui_language_var.set(gui.UI_LANGUAGE_NAMES[language])
                app._on_ui_language_changed()
                self.assertEqual(app.ui_language, language)
                self.assertEqual(app.language_var.get(), 'ja')
                self.assertEqual(app.source_var.get(), 'synthetic-source')
                self.assertEqual(
                    app.destination_var.get(), 'synthetic-destination')
                self.assertEqual(app.model_var.get(), 'synthetic-model')
                self.assertEqual(
                    app.status_var.get(), gui.translate(language, 'ready'))
                button.configure.assert_called_with(
                    text=gui.translate(language, 'run_button'))
                app.log.configure.assert_called_with(
                    font=(gui.UI_FONT_FAMILIES[language], 9))

                settings = gui.GuiSettings(
                    app.source_var.get(), app.destination_var.get(),
                    app.model_var.get(), app.language_var.get())
                command = gui.build_command(
                    settings, 'run',
                    python_executable='synthetic-python',
                    script_path='synthetic-script',
                    ui_language=language)
                self.assertEqual(
                    command[command.index('--folder-language') + 1], 'ja')

        self.assertEqual(app._layout.refresh.call_count, 3)
        app.root.geometry.assert_not_called()
        app.root.minsize.assert_not_called()


@unittest.skipUnless(
    os.environ.get('EASYSORT_TEST_TK') == '1',
    'Set EASYSORT_TEST_TK=1 for the interactive Tk entry-point test')
class TkEntryPointTests(unittest.TestCase):
    """Exercise main() with real Tk widgets and synthetic application data."""

    def setUp(self):
        if os.name == 'nt':
            import ctypes
            if ctypes.windll.shell32.IsUserAnAdmin():
                self.skipTest('Run the Tk smoke test as a standard user')

    def test_standard_entry_point(self):
        self._exercise_main('standard')

    def test_store_entry_point(self):
        self._exercise_main(gui.STORE_NO_HEIF_PROFILE)

    def test_simulated_1080p_scale_language_matrix(self):
        """Simulate client sizing and Tk point scaling; never change OS DPI."""
        for dpi in (96, 120, 144, 192):
            with self.subTest(dpi=dpi):
                root = gui.tk.Tk()
                display = layout.Display(
                    dpi, 1920, 1000, 16, 40)
                stream = io.StringIO()
                app = None
                try:
                    root.withdraw()
                    root.tk.call('tk', 'scaling', dpi / 72)
                    self.assertAlmostEqual(
                        float(root.tk.call('tk', 'scaling')),
                        dpi / 72, delta=0.10)
                    with (
                        mock.patch.object(gui, 'current_display',
                                          return_value=display),
                        mock.patch.object(gui, 'BUILD_PROFILE',
                                          gui.STORE_NO_HEIF_PROFILE),
                        mock.patch.object(gui, 'open_session_log',
                                          return_value=(Path('synthetic.log'), stream)),
                        mock.patch.object(gui, 'open_text_document'),
                        mock.patch.object(gui.subprocess, 'Popen') as popen,
                    ):
                        app = gui.OrganizerGUI(root)
                        callback_errors = []
                        root.report_callback_exception = (
                            lambda *exc: callback_errors.append(exc))
                        root.deiconify()

                        def settle():
                            root.update_idletasks()
                            root.update()
                            root.update_idletasks()

                        settle()
                        self.assertEqual(app._layout._display, display)
                        self.assertLessEqual(
                            root.winfo_width(), display.available[0])
                        self.assertLessEqual(
                            root.winfo_height(), display.available[1])
                        app.language_var.set('ja')

                        def localized(key):
                            return [
                                widget for widget, widget_key
                                in app.localized_widgets
                                if widget_key == key]

                        for language in ('en', 'ja', 'zh-CN'):
                            with self.subTest(dpi=dpi, language=language):
                                app.ui_language_var.set(
                                    gui.UI_LANGUAGE_NAMES[language])
                                app.ui_language_selector.event_generate(
                                    '<<ComboboxSelected>>')
                                settle()
                                self.assertEqual(app.ui_language, language)
                                self.assertEqual(app.language_var.get(), 'ja')
                                self._check_button_bounds(app, localized)
                                self.assertEqual(
                                    len(localized('store_no_heif_notice')), 1)
                                for key in ('intro', 'rerun_hint',
                                            'store_no_heif_notice'):
                                    for label in localized(key):
                                        wrap = label.winfo_pixels(
                                            label.cget('wraplength'))
                                        self.assertGreater(wrap, 0)
                                        self.assertLessEqual(
                                            wrap, label.winfo_width())
                        popen.assert_not_called()
                        self.assertEqual(callback_errors, [])
                finally:
                    if app is not None:
                        app._close_session_log()
                    for timer_id in root.tk.splitlist(
                            root.tk.call('after', 'info')):
                        root.after_cancel(timer_id)
                    root.destroy()


    def _exercise_main(self, profile):
        original_gui = gui.OrganizerGUI
        errors = []
        completed = []
        callback_errors = []
        stream = io.StringIO()

        def build(root):
            app = original_gui(root)

            def callback_error(exc_type, exc, tb):
                callback_errors.append((exc_type, exc, tb))

            root.report_callback_exception = callback_error

            def exercise():
                try:
                    self._exercise_widgets(root, app, profile)
                    completed.append(True)
                except BaseException as exc:
                    errors.append(exc)
                finally:
                    app._close_session_log()
                    try:
                        pending = root.tk.splitlist(
                            root.tk.call('after', 'info'))
                        for timer_id in pending:
                            root.after_cancel(timer_id)
                    finally:
                        root.destroy()

            root.after(150, exercise)
            return app

        with (
                mock.patch.object(gui, 'BUILD_PROFILE', profile),
                mock.patch.object(gui, 'OrganizerGUI', side_effect=build),
                mock.patch.object(
                    gui, 'open_session_log',
                    return_value=(Path('synthetic-session.log'), stream)),
                mock.patch.object(
                    gui, 'write_bootstrap_error', return_value=None) as bootstrap,
                mock.patch.object(gui, 'show_bootstrap_error'),
                mock.patch.object(gui.messagebox, 'showerror') as showerror,
                mock.patch.object(gui.messagebox, 'showinfo') as showinfo,
                mock.patch.object(gui, 'open_folder') as open_folder,
                mock.patch.object(
                    gui, 'open_text_document') as open_document,
                mock.patch.object(gui.subprocess, 'Popen') as popen,
                mock.patch.object(original_gui, '_start') as start):
            result = gui.main()

        if errors:
            raise errors[0]
        if callback_errors:
            _exc_type, exc, tb = callback_errors[0]
            raise exc.with_traceback(tb)

        self.assertEqual(
            result, 0,
            bootstrap.call_args.args[0] if bootstrap.called else '')
        self.assertEqual(completed, [True])
        bootstrap.assert_not_called()
        showerror.assert_not_called()
        showinfo.assert_not_called()
        open_folder.assert_not_called()
        open_document.assert_not_called()
        popen.assert_not_called()
        start.assert_not_called()

    def _exercise_widgets(self, root, app, profile):
        def settle():
            root.update_idletasks()
            root.update()
            root.update_idletasks()

        def localized(key):
            return [
                widget for widget, widget_key in app.localized_widgets
                if widget_key == key]

        settle()
        self.assertTrue(root.winfo_ismapped())
        self.assertIsNotNone(app._layout._display)
        self.assertEqual(app.ui_language, 'en')
        self.assertEqual(app.language_var.get(), 'en')
        self.assertEqual(
            len(localized('store_no_heif_notice')),
            int(profile == gui.STORE_NO_HEIF_PROFILE))

        app.language_var.set('ja')
        app.source_var.set('synthetic-source')
        app.destination_var.set('synthetic-destination')
        app.model_var.set('synthetic-model')

        canvas = app._layout.canvas
        page = app._layout.page
        initial_width = root.winfo_width()

        # A smaller test-only client height exercises the vertical fallback
        # without changing Windows scaling, theme, or desktop configuration.
        root.minsize(1, 1)
        root.geometry(f'{initial_width}x320')
        settle()
        self.assertGreater(page.winfo_height(), canvas.winfo_height())

        for language in ('en', 'ja', 'zh-CN'):
            with self.subTest(profile=profile, language=language):
                before = (root.winfo_width(), root.winfo_height())
                app.ui_language_var.set(gui.UI_LANGUAGE_NAMES[language])
                app.ui_language_selector.event_generate(
                    '<<ComboboxSelected>>')
                settle()

                self.assertEqual(app.ui_language, language)
                self.assertEqual(app.language_var.get(), 'ja')
                self.assertEqual(app.source_var.get(), 'synthetic-source')
                self.assertEqual(
                    app.destination_var.get(), 'synthetic-destination')
                self.assertEqual(app.model_var.get(), 'synthetic-model')
                self.assertEqual(
                    root.title(), gui.translate(language, 'window_title'))
                self.assertEqual(
                    (root.winfo_width(), root.winfo_height()), before)
                self.assertEqual(
                    str(app.run_button.cget('text')),
                    gui.translate(language, 'run_button'))

                for key in ('intro', 'rerun_hint', 'store_no_heif_notice'):
                    for label in localized(key):
                        wrap = label.winfo_pixels(label.cget('wraplength'))
                        self.assertGreater(wrap, 0)
                        self.assertLessEqual(wrap, label.winfo_width())

                self._check_button_bounds(app, localized)
                self._check_tab_reveal(root, app, localized, settle)

        # Preserve the independently selected folder naming language
        # through a real radio widget action and a further UI change.
        localized('folder_zh_cn')[0].invoke()
        self.assertEqual(app.language_var.get(), 'zh-CN')
        app.ui_language_var.set(gui.UI_LANGUAGE_NAMES['en'])
        app.ui_language_selector.event_generate('<<ComboboxSelected>>')
        settle()
        self.assertEqual(app.language_var.get(), 'zh-CN')

        browse = localized('browse')
        self.assertEqual(len(browse), 2)
        with mock.patch.object(
                gui.filedialog, 'askdirectory',
                side_effect=[
                    'synthetic-new-source', '',
                    'synthetic-new-destination', '',
                ]) as chooser:
            browse[0].invoke()
            self.assertEqual(app.source_var.get(), 'synthetic-new-source')
            browse[0].invoke()
            self.assertEqual(app.source_var.get(), 'synthetic-new-source')
            browse[1].invoke()
            self.assertEqual(
                app.destination_var.get(), 'synthetic-new-destination')
            browse[1].invoke()
            self.assertEqual(
                app.destination_var.get(), 'synthetic-new-destination')
            settle()

        self.assertEqual(chooser.call_count, 4)
        for call in chooser.call_args_list:
            self.assertIs(call.kwargs['parent'], root)
            self.assertTrue(call.kwargs['mustexist'])
        self.assertEqual(
            chooser.call_args_list[1].kwargs['initialdir'],
            'synthetic-new-source')
        self.assertEqual(
            chooser.call_args_list[3].kwargs['initialdir'],
            'synthetic-new-destination')

        # Resize after localization. Choose a width that can still contain
        # the widest individual button in this Tk runtime.
        widest = max(
            widget.winfo_reqwidth()
            for widget, _key in app.localized_widgets
            if isinstance(widget, (gui.ttk.Button, gui.ttk.Radiobutton)))
        narrow = max(widest + 110, round(initial_width * 0.70))
        if narrow < initial_width:
            root.geometry(f'{narrow}x360')
            settle()
            self.assertEqual(root.winfo_width(), narrow)
            self._check_button_bounds(app, localized)
            self._check_tab_reveal(root, app, localized, settle)

        root.geometry(f'{initial_width}x480')
        settle()
        self.assertEqual(root.winfo_width(), initial_width)
        self.assertEqual(root.winfo_height(), 480)
        self.assertEqual(app.language_var.get(), 'zh-CN')
        self.assertEqual(str(app.log.cget('state')), 'disabled')

    def _check_button_bounds(self, app, localized):
        keys = (
            'prepare_button', 'run_button', 'stop_button', 'open_button',
            'clear_log', 'licenses_source', 'privacy_policy',
            'save_log', 'open_log_folder', 'browse',
            'folder_en', 'folder_ja', 'folder_zh_cn',
        )
        canvas = app._layout.canvas
        left = canvas.winfo_rootx()
        right = left + canvas.winfo_width()

        for key in keys:
            for button in localized(key):
                with self.subTest(button=key):
                    self.assertTrue(button.winfo_ismapped())
                    self.assertGreaterEqual(
                        button.winfo_width(), button.winfo_reqwidth())
                    self.assertGreaterEqual(button.winfo_rootx(), left)
                    self.assertLessEqual(
                        button.winfo_rootx() + button.winfo_width(), right)

    def _check_tab_reveal(self, root, app, localized, settle):
        keys = (
            'prepare_button', 'run_button', 'licenses_source',
            'privacy_policy', 'save_log', 'open_log_folder',
        )
        required = {
            str(localized(key)[0]): key for key in keys}
        seen = set()
        canvas = app._layout.canvas
        canvas.yview_moveto(0)
        app.ui_language_selector.focus_force()
        settle()

        for _ in range(40):
            focused = root.focus_get()
            self.assertIsNotNone(focused)
            focused.event_generate('<KeyPress-Tab>')
            settle()
            focused = root.focus_get()
            self.assertIsNotNone(focused)
            key = required.get(str(focused))
            if key is None:
                continue

            with self.subTest(focused=key):
                top = focused.winfo_rooty() - canvas.winfo_rooty()
                bottom = top + focused.winfo_height()
                self.assertGreaterEqual(top, 0)
                self.assertLessEqual(bottom, canvas.winfo_height())
            seen.add(key)
            if seen == set(keys):
                break

        self.assertEqual(seen, set(keys))
        self.assertGreater(canvas.yview()[0], 0)

        # Returning focus to the top must reveal the selector again.
        app.ui_language_selector.focus_set()
        settle()
        top = (
            app.ui_language_selector.winfo_rooty()
            - canvas.winfo_rooty())
        self.assertGreaterEqual(top, 0)
        self.assertLessEqual(
            top + app.ui_language_selector.winfo_height(),
            canvas.winfo_height())


if __name__ == '__main__':
    unittest.main()
