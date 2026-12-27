# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

"""Beginner-friendly Tkinter front end for sort_photos_ai_v2.py."""

from __future__ import annotations

import os
import queue
import shutil
import signal
import subprocess
import sys
import threading
import traceback
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from string import Formatter
from types import TracebackType
from typing import Literal, TextIO

import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

from build_profile import (
    BUILD_PROFILE, BUILD_PROFILE_ENV, STORE_NO_HEIF_PROFILE,
)


Mode = Literal['prepare', 'run']
UiLanguage = Literal['ja', 'en', 'zh-CN']

DEFAULT_MODEL = 'qwen3.8:27b'
DEFAULT_UI_LANGUAGE: UiLanguage = 'en'
DEFAULT_FOLDER_LANGUAGE = 'en'
MAX_LOG_LINES = 4000
MAX_EVENTS_PER_POLL = 200
MAX_SESSION_LOGS = 20
PACKAGED_WORKER_NAME = 'EasySortWorker.exe'

UI_LANGUAGE_NAMES: dict[UiLanguage, str] = {
    'en': 'English', 'ja': '日本語', 'zh-CN': '简体中文',
}
UI_LANGUAGE_CODES = {name: code for code, name in UI_LANGUAGE_NAMES.items()}
UI_FONT_FAMILIES: dict[UiLanguage, str] = {
    'ja': 'Yu Gothic UI', 'en': 'Segoe UI', 'zh-CN': 'Microsoft YaHei UI',
}

# Each row is Japanese, English, and Simplified Chinese in that order.
_TEXT_ROWS: dict[str, tuple[str, str, str]] = {
    'window_title': (
        '写真・動画・PDF かんたん仕分け',
        'Easy Photo, Video, and PDF Organizer',
        '照片、视频和 PDF 轻松分类'),
    'ui_language_label': (
        '表示言語 / UI language / 界面语言',
        '表示言語 / UI language / 界面语言',
        '表示言語 / UI language / 界面语言'),
    'intro': (
        '元ファイルは削除せず、選んだフォルダへコピーします。完全に同じファイルはコピーを増やしません。安全に読み取れる失敗ファイルは、選択したフォルダ言語の振り分け不能フォルダへ保存します。',
        'Source files are never deleted; they are copied to the selected destination. Exact duplicates do not create extra copies. Failed files that can be read safely are saved in the unsorted folder for the selected folder-name language.',
        '不会删除源文件，而是将其复制到所选目标目录。完全相同的文件不会增加副本。可安全读取但分类失败的文件会保存到所选文件夹名称语言对应的无法分类文件夹。'),
    'store_no_heif_notice': (
        'Microsoft Store版では、HEIC / HEIFファイルは対象外です。これらのファイルは読み込まずにスキップします。JPEG、PNGなどへ変換してから追加してください。',
        'This Microsoft Store edition does not support HEIC or HEIF files. They are skipped without being opened. Convert them to JPEG, PNG, or another supported format first.',
        '此 Microsoft Store 版本不支持 HEIC 或 HEIF 文件。这些文件不会被打开，而是会被跳过。请先将其转换为 JPEG、PNG 或其他受支持的格式。'),
    'ready': (
        '準備できました。まず検索元と振り分け先を選んでください。',
        'Ready. First select the source and destination folders.',
        '准备就绪。请先选择源目录和目标目录。'),
    'step_folders': ('1. フォルダを選ぶ', '1. Select folders', '1. 选择文件夹'),
    'source_label': (
        '検索元（写真・動画・PDFがある場所）',
        'Source (photos, videos, and PDFs)',
        '源目录（照片、视频和 PDF 所在位置）'),
    'browse': ('選ぶ…', 'Browse...', '选择…'),
    'destination_label': (
        '振り分け先（コピーの保存場所）',
        'Destination (where organized copies are saved)',
        '目标目录（分类副本的保存位置）'),
    'step_settings': ('2. 設定を確認する', '2. Review settings', '2. 确认设置'),
    'model_label': ('Ollamaモデル名', 'Ollama model name', 'Ollama 模型名称'),
    'folder_language_label': (
        'フォルダ名の言語', 'Folder-name language', '文件夹名称语言'),
    'folder_ja': ('日本語のフォルダ名', 'Japanese folder names', '日文文件夹名'),
    'folder_en': ('英語のフォルダ名', 'English folder names', '英文文件夹名'),
    'folder_zh_cn': (
        '簡体字中国語のフォルダ名',
        'Simplified Chinese folder names',
        '简体中文文件夹名'),
    'step_actions': ('3. 実行する', '3. Run', '3. 执行'),
    'prepare_button': (
        '① 初回設定を作る（最初の1回）',
        '① Prepare categories (first time only)',
        '① 创建首次设置（仅第一次）'),
    'run_button': ('② 振り分けを開始', '② Start sorting', '② 开始分类'),
    'rerun_hint': (
        'すでに初回設定を作った場合や、新しいファイルを追加した場合は、②だけで続けられます。',
        'If categories are already prepared or you added new files, continue with step ② only.',
        '如果已创建首次设置或添加了新文件，只需继续执行步骤②。'),
    'stop_button': ('処理を停止', 'Stop processing', '停止处理'),
    'open_button': ('振り分け先を開く', 'Open destination', '打开目标目录'),
    'save_log': ('ログを保存…', 'Save log...', '保存日志…'),
    'open_log_folder': (
        'ログフォルダを開く', 'Open log folder', '打开日志文件夹'),
    'privacy_policy': (
        'プライバシー', 'Privacy', '隐私政策'),
    'licenses_source': (
        'ライセンスとソース',
        'Licenses & source',
        '许可证与源代码'),
    'clear_log': ('画面を消す', 'Clear display', '清除显示内容'),
    'log_frame': (
        '処理状況（問題があれば最後の行を確認）',
        'Processing log (check the last line if there is a problem)',
        '处理日志（如有问题，请检查最后一行）'),
    'source_dialog': ('検索元フォルダを選んでください', 'Select the source folder', '请选择源目录'),
    'destination_dialog': (
        '振り分け先フォルダを選んでください', 'Select the destination folder', '请选择目标目录'),
}

_TEXT_ROWS.update({
    'error_invalid_mode': (
        '実行方法が不正です。', 'The selected operation is invalid.', '执行方式无效。'),
    'error_source_required': (
        '検索元フォルダを選んでください。', 'Select a source folder.', '请选择源目录。'),
    'error_destination_required': (
        '振り分け先フォルダを選んでください。', 'Select a destination folder.', '请选择目标目录。'),
    'error_model_required': (
        'Ollamaのモデル名を入力してください。', 'Enter the Ollama model name.', '请输入 Ollama 模型名称。'),
    'error_folder_language': (
        'フォルダ名の言語は英語、日本語、簡体字中国語から選んでください。',
        'Choose English, Japanese, or Simplified Chinese for folder names.',
        '文件夹名称语言请选择英文、日文或简体中文。'),
    'error_source_missing': (
        '検索元フォルダが見つかりません。\n{path}',
        'The source folder was not found.\n{path}',
        '找不到源目录。\n{path}'),
    'error_destination_not_directory': (
        '振り分け先がフォルダではありません。\n{path}',
        'The destination is not a folder.\n{path}',
        '目标位置不是文件夹。\n{path}'),
    'error_relationship': (
        '振り分け先は検索元と同じ場所、または検索元の親にはできません。',
        'The destination cannot be the same as the source or a parent of the source.',
        '目标目录不能与源目录相同，也不能是源目录的上级目录。'),
    'error_core_missing': (
        '処理に必要なファイルが見つかりません。アプリを再インストールしてください。\n{path}',
        'A required processing component was not found. Reinstall the application.\n{path}',
        '找不到所需的处理组件。请重新安装应用程序。\n{path}'),
    'dialog_input_title': ('入力を確認してください', 'Check your entries', '请检查输入内容'),
    'dialog_start_failed_title': ('開始できませんでした', 'Could not start', '无法开始'),
    'error_python_start': (
        '処理コンポーネントを開始できませんでした。\n\n{error}',
        'The processing component could not be started.\n\n{error}',
        '无法启动处理组件。\n\n{error}'),
    'task_prepare': ('初回設定の作成', 'Category preparation', '首次设置'),
    'task_run': ('振り分け', 'Sorting', '文件分类'),
    'status_running': (
        '{task}を実行中です。この画面は閉じないでください。',
        '{task} is running. Keep this window open.',
        '正在进行{task}。请勿关闭此窗口。'),
    'log_started': (
        '\n===== {task}を開始しました =====\n',
        '\n===== Started {task} =====\n',
        '\n===== 已开始{task} =====\n'),
    'error_log_read': (
        'ログの読み取りに失敗しました: {error}\n',
        'Could not read the process log: {error}\n',
        '无法读取处理日志：{error}\n'),
    'status_stopped': (
        '処理を停止しました。同じ設定でもう一度実行すると続きから再開できます。',
        'Processing stopped. Run again with the same settings to resume from the saved progress.',
        '处理已停止。使用相同设置再次执行即可从已保存的进度继续。'),
    'log_stopped': (
        '===== 停止しました。次回は安全に再確認して再開します =====\n',
        '===== Stopped. The next run will safely verify and resume =====\n',
        '===== 已停止。下次执行时将安全检查并继续 =====\n'),
    'status_completed': ('{task}が完了しました。', '{task} completed.', '{task}已完成。'),
    'log_completed': (
        '===== {task}が完了しました =====\n',
        '===== {task} completed =====\n',
        '===== {task}已完成 =====\n'),
    'dialog_completed_title': ('完了', 'Completed', '完成'),
    'dialog_completed_body': ('{task}が完了しました。', '{task} completed.', '{task}已完成。'),
    'status_failed': (
        '完了できない項目がありました。ログの最後と results.csv を確認してください。',
        'Some items could not be completed. Check the end of the log and results.csv.',
        '有部分项目未能完成。请检查日志末尾和 results.csv。'),
    'log_exit_code': (
        '===== 終了コード {code} で終了しました =====\n',
        '===== Finished with exit code {code} =====\n',
        '===== 处理结束，退出代码：{code} =====\n'),
    'dialog_failed_title': ('確認が必要です', 'Review required', '需要检查'),
    'dialog_failed_body': (
        '処理中にエラーがありました。\n\nこの画面のログの最後と、振り分け先の results.csv を確認してください。\n安全に読み取れる失敗ファイルは、選択したフォルダ言語の振り分け不能フォルダへコピーされ、次回の実行で再試行されます。\n\nよくある原因：Ollamaが停止している、モデル名が違う、初回設定が未作成、以前とフォルダ言語が違う。',
        'An error occurred during processing.\n\nCheck the end of this log and results.csv in the destination.\nFailed files that can be read safely are copied to the unsorted folder for the selected folder-name language and retried on the next run.\n\nCommon causes: Ollama is stopped, the model name is wrong, category preparation has not been completed, or the folder-name language differs from the prepared configuration.',
        '处理过程中发生错误。\n\n请检查此画面日志的末尾和目标目录中的 results.csv。\n可安全读取的失败文件会复制到所选文件夹名称语言对应的无法分类文件夹，并在下次执行时重试。\n\n常见原因：Ollama 已停止、模型名称错误、尚未创建首次设置，或文件夹名称语言与首次设置时不同。'),
    'dialog_stop_title': ('処理を停止しますか？', 'Stop processing?', '要停止处理吗？'),
    'dialog_stop_body': (
        '途中で停止しても、完了済みの記録は残ります。\n次回、同じ設定で再開できます。',
        'Completed progress is kept if you stop now.\nYou can resume later with the same settings.',
        '即使中途停止，已完成的记录也会保留。\n下次可使用相同设置继续。'),
    'status_waiting_stop': ('停止を待っています…', 'Waiting for processing to stop...', '正在等待处理停止…'),
    'log_stop_requested': (
        '停止を要求しました。処理の終了を待っています…\n',
        'Stop requested. Waiting for processing to finish...\n',
        '已请求停止。正在等待处理结束…\n'),
    'log_stop_request_failed': (
        '停止要求に失敗しました: {error}\n',
        'Could not request a stop: {error}\n',
        '停止请求失败：{error}\n'),
    'log_force_stop': (
        '終了を待てなかったため、処理を強制停止します。\n',
        'Processing did not stop in time and will be forced to stop.\n',
        '未能等待正常结束，将强制停止处理。\n'),
    'log_force_stop_failed': (
        '強制停止に失敗しました: {error}\n',
        'Could not force processing to stop: {error}\n',
        '强制停止失败：{error}\n'),
    'dialog_destination_required_title': (
        '振り分け先を選んでください', 'Select a destination', '请选择目标目录'),
    'dialog_destination_required_body': (
        '先に振り分け先フォルダを選んでください。',
        'Select the destination folder first.',
        '请先选择目标目录。'),
    'dialog_destination_missing_title': (
        'フォルダがまだありません', 'The folder does not exist yet', '文件夹尚不存在'),
    'dialog_destination_missing_body': (
        '振り分けを開始すると、振り分け先フォルダが作成されます。',
        'The destination folder will be created when sorting starts.',
        '开始分类时会创建目标目录。'),
    'dialog_open_failed_title': (
        'フォルダを開けませんでした', 'Could not open the folder', '无法打开文件夹'),
    'dialog_open_failed_body': ('{error}', '{error}', '{error}'),
    'save_log_dialog': (
        'トラブルシューティングログを保存',
        'Save troubleshooting log',
        '保存故障排除日志'),
    'log_file_type': ('ログファイル', 'Log files', '日志文件'),
    'all_file_type': ('すべてのファイル', 'All files', '所有文件'),
    'dialog_log_saved_title': ('ログを保存しました', 'Log saved', '日志已保存'),
    'dialog_log_saved_body': (
        '次の場所にログを保存しました。\n{path}',
        'The log was saved here:\n{path}',
        '日志已保存到：\n{path}'),
    'dialog_log_unavailable_title': (
        'ログを利用できません', 'Log unavailable', '日志不可用'),
    'dialog_log_unavailable_body': (
        'ログファイルを作成できませんでした。画面に表示されている処理状況は確認できます。\n\n{error}',
        'The log file could not be created. You can still review the processing information shown on screen.\n\n{error}',
        '无法创建日志文件。您仍可查看屏幕上显示的处理信息。\n\n{error}'),
    'dialog_log_save_failed_title': (
        'ログを保存できませんでした', 'Could not save the log', '无法保存日志'),
    'dialog_log_save_failed_body': ('{error}', '{error}', '{error}'),
    'dialog_unexpected_error_title': (
        '予期しないエラー', 'Unexpected error', '意外错误'),
    'dialog_unexpected_error_body': (
        '予期しないエラーが発生しました。画面のログを確認し、必要に応じて「ログを保存…」で保存してください。',
        'An unexpected error occurred. Review the on-screen log and use "Save log..." if support needs a copy.',
        '发生意外错误。请查看屏幕日志；如需提供给支持人员，请使用“保存日志…”。'),
    'dialog_close_title': ('処理中です', 'Processing is running', '正在处理'),
    'dialog_close_body': (
        '画面を閉じると現在の処理を停止します。\n停止して閉じますか？',
        'Closing this window will stop the current process.\nStop processing and close the window?',
        '关闭此窗口将停止当前处理。\n是否停止处理并关闭窗口？'),
    'gui_start_failed': (
        'GUIを開始できませんでした: {error}',
        'Could not start the GUI: {error}',
        '无法启动 GUI：{error}'),
})

_LANGUAGE_ORDER: tuple[UiLanguage, ...] = ('ja', 'en', 'zh-CN')
UI_TEXTS: dict[UiLanguage, dict[str, str]] = {
    language: {
        key: values[index] for key, values in _TEXT_ROWS.items()
    }
    for index, language in enumerate(_LANGUAGE_ORDER)
}


def _format_fields(template: str) -> set[str]:
    return {
        field_name for _literal, field_name, _format_spec, _conversion
        in Formatter().parse(template) if field_name is not None
    }


def validate_translation_catalogs() -> None:
    """Fail fast when one UI language is incomplete or cannot be formatted."""
    reference = UI_TEXTS[DEFAULT_UI_LANGUAGE]
    reference_keys = set(reference)
    for language, catalog in UI_TEXTS.items():
        if set(catalog) != reference_keys:
            raise RuntimeError(f'Incomplete UI catalog: {language}')
        for key, value in catalog.items():
            if not value or _format_fields(value) != _format_fields(reference[key]):
                raise RuntimeError(f'Invalid UI text: {language}.{key}')


validate_translation_catalogs()


def translate(language: UiLanguage | str, key: str, **values: object) -> str:
    """Return one formatted GUI-owned message in the selected language."""
    if language not in UI_TEXTS:
        raise ValueError(f'Unsupported UI language: {language}')
    try:
        template = UI_TEXTS[language][key]  # type: ignore[index]
    except KeyError as exc:
        raise KeyError(f'Unknown UI text key: {key}') from exc
    return template.format(**values)


APP_TITLE = translate(DEFAULT_UI_LANGUAGE, 'window_title')


class SettingsError(ValueError):
    """Raised when a GUI setting cannot safely be passed to the CLI."""


@dataclass(frozen=True)
class GuiSettings:
    source: Path | str
    destination: Path | str
    model: str = DEFAULT_MODEL
    folder_language: str = DEFAULT_FOLDER_LANGUAGE


def application_directory() -> Path:
    """Return the source directory or packaged executable directory."""
    if is_packaged_application():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def is_packaged_application() -> bool:
    """Return whether the GUI is running from a frozen distribution."""
    return bool(getattr(sys, 'frozen', False))


def core_script_path() -> Path:
    return application_directory() / 'sort_photos_ai_v2.py'


def packaged_worker_path() -> Path:
    """Return the processing executable shipped beside the packaged GUI."""
    return application_directory() / PACKAGED_WORKER_NAME


def child_python_executable(current: str | os.PathLike[str] | None = None) -> str:
    """Prefer python.exe over pythonw.exe so redirected output is reliable."""
    executable = Path(current or sys.executable)
    if os.name == 'nt' and executable.name.lower() == 'pythonw.exe':
        console_python = executable.with_name('python.exe')
        if console_python.is_file():
            return str(console_python)
    return str(executable)


def validate_settings(
        settings: GuiSettings, mode: Mode, *,
        ui_language: UiLanguage | str = DEFAULT_UI_LANGUAGE) -> GuiSettings:
    """Validate and normalize values before starting the worker process."""
    if mode not in {'prepare', 'run'}:
        raise SettingsError(translate(ui_language, 'error_invalid_mode'))

    source_text = os.fspath(settings.source).strip()
    destination_text = os.fspath(settings.destination).strip()
    model = settings.model.strip()
    errors: list[str] = []

    if not source_text:
        errors.append(translate(ui_language, 'error_source_required'))
    if not destination_text:
        errors.append(translate(ui_language, 'error_destination_required'))
    if not model:
        errors.append(translate(ui_language, 'error_model_required'))
    if settings.folder_language not in {'en', 'ja', 'zh-CN'}:
        errors.append(translate(ui_language, 'error_folder_language'))
    if errors:
        raise SettingsError('\n'.join(errors))

    source = Path(source_text).expanduser().resolve()
    destination = Path(destination_text).expanduser().resolve()
    if not source.is_dir():
        errors.append(translate(ui_language, 'error_source_missing', path=source))
    if destination.exists() and not destination.is_dir():
        errors.append(translate(
            ui_language, 'error_destination_not_directory', path=destination))
    if source == destination or source.is_relative_to(destination):
        errors.append(translate(ui_language, 'error_relationship'))
    if errors:
        raise SettingsError('\n\n'.join(errors))

    return GuiSettings(
        source=source,
        destination=destination,
        model=model,
        folder_language=settings.folder_language,
    )


def build_command(
        settings: GuiSettings, mode: Mode, *,
        python_executable: str | os.PathLike[str] | None = None,
        script_path: str | os.PathLike[str] | None = None,
        worker_executable: str | os.PathLike[str] | None = None,
        ui_language: UiLanguage | str = DEFAULT_UI_LANGUAGE) -> list[str]:
    """Build an argv list without invoking a command shell."""
    if worker_executable is None:
        script = Path(script_path) if script_path is not None else core_script_path()
        command = [
            os.fspath(python_executable or child_python_executable()),
            os.fspath(script),
        ]
    else:
        command = [os.fspath(worker_executable)]
    command.extend([
        '--source', os.fspath(settings.source),
        '--dest', os.fspath(settings.destination),
        '--model', settings.model,
        '--folder-language', settings.folder_language,
    ])
    if mode == 'prepare':
        command.append('--prepare')
    elif mode == 'run':
        command.append('--run')
    else:
        raise SettingsError(translate(ui_language, 'error_invalid_mode'))
    return command


def build_child_environment(
        base: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return an isolated environment with immediate UTF-8 output."""
    environment = dict(os.environ if base is None else base)
    environment.pop('PYTHONHOME', None)
    environment.pop('PYTHONPATH', None)
    environment['PYTHONNOUSERSITE'] = '1'
    environment['PYTHONUNBUFFERED'] = '1'
    environment['PYTHONIOENCODING'] = 'utf-8'
    # Preserve the capability profile selected before the frozen GUI started.
    # In particular, never allow the Store worker to re-enable an excluded
    # codec through its inherited environment.
    environment[BUILD_PROFILE_ENV] = BUILD_PROFILE
    return environment


def default_log_directory(
        environment: Mapping[str, str] | None = None, *,
        platform_name: str | None = None,
        home: str | os.PathLike[str] | None = None) -> Path:
    """Return a per-user directory for persistent troubleshooting logs."""
    values = os.environ if environment is None else environment
    selected_platform = os.name if platform_name is None else platform_name
    home_directory = Path.home() if home is None else Path(home)

    if selected_platform == 'nt':
        configured = values.get('LOCALAPPDATA', '').strip()
        base = Path(configured) if configured else (
            home_directory / 'AppData' / 'Local')
    else:
        configured = values.get('XDG_STATE_HOME', '').strip()
        base = (
            Path(configured) if configured
            else home_directory / '.local' / 'state')
    return base / 'EasySort' / 'logs'


def prune_session_logs(
        directory: Path, *, keep: int = MAX_SESSION_LOGS,
        protected: Path | None = None) -> None:
    """Best-effort removal of old app-owned logs without following links."""
    try:
        candidates = sorted(
            (path for path in directory.glob('easy-sort_*.log')
             if not path.is_symlink() and path.is_file()),
            key=lambda path: path.name, reverse=True)
    except OSError:
        return
    retained = set(candidates[:max(0, keep)])
    if protected is not None:
        retained.add(protected)
    for path in candidates:
        if path in retained:
            continue
        try:
            path.unlink()
        except OSError:
            pass


def open_session_log(
        directory: str | os.PathLike[str] | None = None, *,
        now: datetime | None = None,
        process_id: int | None = None) -> tuple[Path, TextIO]:
    """Create a uniquely named UTF-8 log and return its open stream."""
    log_directory = (
        default_log_directory() if directory is None else Path(directory))
    log_directory.mkdir(parents=True, exist_ok=True)
    timestamp = now or datetime.now()
    pid = os.getpid() if process_id is None else process_id
    filename = f'easy-sort_{timestamp:%Y%m%d_%H%M%S_%f}_{pid}.log'
    path = log_directory / filename
    stream = path.open('x', encoding='utf-8', buffering=1)
    prune_session_logs(log_directory, protected=path)
    return path, stream


def write_bootstrap_error(
        details: str,
        directory: str | os.PathLike[str] | None = None) -> Path | None:
    """Persist an error that occurs before the GUI log is fully available."""
    try:
        path, stream = open_session_log(directory)
        with stream:
            stream.write(
                'EasySort startup failure\n'
                f'Time: {datetime.now().astimezone().isoformat()}\n\n'
                f'{details}')
        return path
    except (OSError, ValueError):
        return None


def show_bootstrap_error(message: str, log_path: Path | None) -> None:
    """Show a startup failure even when the windowed app has no console."""
    if log_path is not None:
        message = f'{message}\n\nTroubleshooting log:\n{log_path}'
    if os.name == 'nt':
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(  # type: ignore[attr-defined]
                None, message, APP_TITLE, 0x10)
            return
        except (AttributeError, OSError, TypeError, ValueError):
            pass
    if sys.stderr is not None:
        print(message, file=sys.stderr)


def open_folder(path: Path) -> None:
    """Open a local file or directory with its operating-system handler."""
    if os.name == 'nt':
        os.startfile(path)  # type: ignore[attr-defined]
        return
    command = ['open', os.fspath(path)] if sys.platform == 'darwin' else [
        'xdg-open', os.fspath(path)]
    subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL, close_fds=True)


def open_text_document(path: Path) -> None:
    """Open a bundled text document without relying on a .md association."""
    if os.name == 'nt':
        subprocess.Popen(
            ['notepad.exe', os.fspath(path)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, close_fds=True, shell=False)
        return
    open_folder(path)


# DPI-aware window geometry and responsive Tk form layout.
Size = tuple[int, int]


@dataclass(frozen=True)
class Display:
    """Monitor work area and non-client dimensions in window pixels."""

    dpi: int
    work_width: int
    work_height: int
    frame_width: int = 0
    frame_height: int = 0
    work_left: int = 0
    work_top: int = 0
    native: bool = False

    def pixels(self, value: int) -> int:
        return max(1, (value * max(1, self.dpi) + 48) // 96)

    @property
    def available(self) -> Size:
        return (
            max(1, self.work_width - max(0, self.frame_width)),
            max(1, self.work_height - max(0, self.frame_height)),
        )

    def bounded(self, size: Size) -> Size:
        width, height = self.available
        return (
            min(max(1, size[0]), width),
            min(max(1, size[1]), height),
        )

    @property
    def initial(self) -> Size:
        return self.bounded((self.pixels(900), self.pixels(720)))

    @property
    def minimum(self) -> Size:
        return self.bounded((self.pixels(780), self.pixels(650)))

    def resized(self, current: Size) -> Size:
        """Keep the user's size within the new monitor's limits."""
        minimum_width, minimum_height = self.minimum
        return self.bounded((
            max(minimum_width, current[0]),
            max(minimum_height, current[1]),
        ))


def flow_columns(
        widths: Sequence[int], available: int, gap: int = 8) -> int:
    """Choose the widest grid whose natural column widths fit."""
    if not widths:
        return 0

    for count in range(len(widths), 0, -1):
        required = sum(
            max(widths[column::count]) for column in range(count))
        required += gap * (count - 1)
        if required <= available:
            return count
    return 1


def reveal_top(
        current: int, viewport: int, content: int,
        top: int, bottom: int, margin: int = 6) -> int:
    """Return a scroll position that exposes a focused widget."""
    viewport = max(1, viewport)
    limit = max(0, content - viewport)
    margin = max(0, min(margin, viewport // 4))

    if bottom - top + 2 * margin > viewport:
        target = top - margin
    elif top < current + margin:
        target = top - margin
    elif bottom > current + viewport - margin:
        target = bottom + margin - viewport
    else:
        target = current

    return max(0, min(limit, target))


def _windows_display(root: tk.Tk) -> Display | None:
    """Query the mapped top-level HWND without changing DPI awareness."""
    import ctypes
    from ctypes import wintypes

    class MonitorInfo(ctypes.Structure):
        _fields_ = [
            ('cbSize', wintypes.DWORD),
            ('rcMonitor', wintypes.RECT),
            ('rcWork', wintypes.RECT),
            ('dwFlags', wintypes.DWORD),
        ]

    user32 = ctypes.WinDLL('user32', use_last_error=True)

    get_ancestor = user32.GetAncestor
    get_ancestor.argtypes = [wintypes.HWND, wintypes.UINT]
    get_ancestor.restype = wintypes.HWND

    monitor_from_window = user32.MonitorFromWindow
    monitor_from_window.argtypes = [wintypes.HWND, wintypes.DWORD]
    monitor_from_window.restype = wintypes.HANDLE

    get_monitor_info = user32.GetMonitorInfoW
    get_monitor_info.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(MonitorInfo)]
    get_monitor_info.restype = wintypes.BOOL

    get_window_rect = user32.GetWindowRect
    get_window_rect.argtypes = [
        wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
    get_window_rect.restype = wintypes.BOOL

    get_client_rect = user32.GetClientRect
    get_client_rect.argtypes = [
        wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
    get_client_rect.restype = wintypes.BOOL

    child = root.winfo_id()
    hwnd = get_ancestor(child, 2) or child  # GA_ROOT
    monitor = monitor_from_window(hwnd, 2)  # MONITOR_DEFAULTTONEAREST
    if not monitor:
        return None

    info = MonitorInfo()
    info.cbSize = ctypes.sizeof(info)
    if not get_monitor_info(monitor, ctypes.byref(info)):
        return None

    window = wintypes.RECT()
    client = wintypes.RECT()
    if not (
            get_window_rect(hwnd, ctypes.byref(window))
            and get_client_rect(hwnd, ctypes.byref(client))):
        return None

    work = info.rcWork
    width = work.right - work.left
    height = work.bottom - work.top
    if width <= 0 or height <= 0:
        return None

    get_dpi = getattr(user32, 'GetDpiForWindow', None)
    dpi = 0
    if get_dpi is not None:
        get_dpi.argtypes = [wintypes.HWND]
        get_dpi.restype = wintypes.UINT
        dpi = get_dpi(hwnd)
    if not dpi:
        dpi = round(root.winfo_fpixels('1i'))

    return Display(
        dpi=max(1, dpi),
        work_width=width,
        work_height=height,
        frame_width=max(
            0, window.right - window.left
            - (client.right - client.left)),
        frame_height=max(
            0, window.bottom - window.top
            - (client.bottom - client.top)),
        work_left=work.left,
        work_top=work.top,
        native=True,
    )


def current_display(root: tk.Tk) -> Display:
    """Use native work-area measurements when available."""
    if os.name == 'nt':
        try:
            display = _windows_display(root)
            if display is not None:
                return display
        except (AttributeError, OSError, TypeError, ValueError, tk.TclError):
            pass

    # Tk-only fallback for other platforms or an unavailable native API.
    # Reserve space for window decorations and desktop panels.
    dpi = max(1, round(root.winfo_fpixels('1i')))
    return Display(
        dpi=dpi,
        work_width=root.winfo_screenwidth(),
        work_height=root.winfo_screenheight(),
        frame_width=round(24 * dpi / 96),
        frame_height=round(80 * dpi / 96),
    )


class ScrolledForm:
    """A width-constrained form with an expanding log and vertical fallback."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self._display: Display | None = None
        self._window_pending = False
        self._layout_pending = False
        self._reveal_pending = False
        self._page_size = (0, 0)
        self._layouts: list[Callable[[], None]] = []

        container = ttk.Frame(root)
        container.pack(fill='both', expand=True)
        container.rowconfigure(0, weight=1)
        container.columnconfigure(0, weight=1)

        self.canvas = tk.Canvas(
            container, width=1, height=1,
            highlightthickness=0, borderwidth=0, takefocus=False)
        self.canvas.grid(row=0, column=0, sticky='nsew')

        scrollbar = ttk.Scrollbar(
            container, orient='vertical', command=self.canvas.yview,
            takefocus=False)
        scrollbar.grid(row=0, column=1, sticky='ns')
        self.canvas.configure(yscrollcommand=scrollbar.set)

        self.page = ttk.Frame(self.canvas)
        self.page.columnconfigure(0, weight=1)
        self._window = self.canvas.create_window(
            0, 0, anchor='nw', window=self.page)

        self.body = ttk.Frame(self.page)
        self.body.grid(
            row=0, column=0, sticky='ew', padx=16, pady=(16, 0))

        self.canvas.bind('<Configure>', self._on_viewport)
        self.page.bind('<Configure>', self._on_page)
        self.body.bind('<Configure>', self._on_body)
        root.bind('<Map>', self._on_window, add='+')
        root.bind('<Configure>', self._on_window, add='+')
        root.bind('<FocusIn>', self._on_focus, add='+')
        root.bind('<MouseWheel>', self._on_wheel, add='+')
        root.bind('<<ThemeChanged>>', self._on_theme, add='+')

    def _on_window(self, event: tk.Event) -> None:
        if event.widget is not self.root or self._window_pending:
            return
        self._window_pending = True
        self.root.after_idle(self._fit_window)

    def _fit_window(self) -> None:
        self._window_pending = False
        if not self.root.winfo_ismapped() or self.root.state() != 'normal':
            return

        display = current_display(self.root)
        previous = self._display
        if display == previous:
            return

        self._display = display
        current = (self.root.winfo_width(), self.root.winfo_height())
        self.root.minsize(*display.minimum)

        if previous is None:
            width, height = display.initial
            geometry = f'{width}x{height}'
            if display.native:
                x = display.work_left + (
                    display.work_width - width - display.frame_width) // 2
                y = display.work_top + (
                    display.work_height - height - display.frame_height) // 2
                # Explicit positive-edge offsets also allow negative
                # virtual-desktop coordinates on left/upper monitors.
                geometry += f'+{x}+{y}'
            self.root.geometry(geometry)
        else:
            width, height = display.resized(current)
            if (width, height) != current:
                self.root.geometry(f'{width}x{height}')

        self.refresh()

    def _on_theme(self, event: tk.Event) -> None:
        if event.widget is self.root:
            self.refresh()

    def _on_viewport(self, event: tk.Event) -> None:
        self.canvas.itemconfigure(self._window, width=max(1, event.width))
        self._size_log()
        self.refresh()

    def _on_body(self, _event: tk.Event) -> None:
        self._size_log()

    def _size_log(self) -> None:
        # The log can grow to fill unused space. Its natural minimum is
        # retained when the rest of the form needs vertical scrolling.
        available = max(
            0, self.canvas.winfo_height() - self.body.winfo_height() - 16)
        self.page.rowconfigure(1, minsize=available)

    def _on_page(self, event: tk.Event) -> None:
        size = (event.width, event.height)
        if size == self._page_size:
            return
        self._page_size = size
        self.canvas.configure(
            scrollregion=(0, 0, event.width, event.height))
        self._queue_reveal()

    def _contains(self, widget: object) -> bool:
        while isinstance(widget, tk.Misc):
            if widget is self.page:
                return True
            widget = widget.master
        return False

    def _on_focus(self, event: tk.Event) -> None:
        if self._contains(event.widget):
            self._queue_reveal()

    def _queue_reveal(self) -> None:
        if not self._reveal_pending:
            self._reveal_pending = True
            self.root.after_idle(self._reveal_focus)

    def _reveal_focus(self) -> None:
        self._reveal_pending = False
        try:
            widget = self.root.focus_get()
        except (KeyError, tk.TclError):
            # A native dialog or combobox popdown can own focus.
            return
        if not self._contains(widget):
            return

        content = self.page.winfo_height()
        viewport = self.canvas.winfo_height()
        if content <= viewport:
            self.canvas.yview_moveto(0)
            return

        top = widget.winfo_rooty() - self.page.winfo_rooty()
        bottom = top + widget.winfo_height()
        current = round(self.canvas.canvasy(0))
        target = reveal_top(current, viewport, content, top, bottom)
        if target != current:
            self.canvas.yview_moveto(target / content)

    def _on_wheel(self, event: tk.Event) -> str | None:
        widget = event.widget
        if isinstance(widget, (tk.Text, ttk.Combobox, ttk.Scrollbar)):
            return None
        if widget is not self.canvas and not self._contains(widget):
            return None
        if not event.delta or self.page.winfo_height() <= self.canvas.winfo_height():
            return None
        units = max(1, abs(event.delta) // 120)
        self.canvas.yview_scroll(
            -units if event.delta > 0 else units, 'units')
        return 'break'

    def refresh(self) -> None:
        """Re-measure after Tk applies language, theme, or DPI changes."""
        if not self._layout_pending:
            self._layout_pending = True
            self.root.after_idle(self._refresh)

    def _refresh(self) -> None:
        self._layout_pending = False
        for layout in self._layouts:
            layout()
        self._size_log()
        self._queue_reveal()

    def wrap(
            self, label: ttk.Label, *,
            container: tk.Widget | None = None,
            inset: int = 6) -> None:
        """Wrap against the allocated width, including themed padding."""
        reference = label if container is None else container
        last_width = 0

        def layout() -> None:
            nonlocal last_width
            width = reference.winfo_width()
            if width <= 1:
                return
            width = max(1, width - inset)
            if width != last_width:
                last_width = width
                label.configure(wraplength=width)

        self._layouts.append(layout)
        reference.bind('<Configure>', lambda _event: layout(), add='+')

    def flow(
            self, parent: ttk.Frame, widgets: Sequence[tk.Widget], *,
            expand: bool = False, right: bool = False,
            gap: int = 8) -> None:
        """Lay out controls using their measured, localized widths."""
        previous = 0
        parent.grid_anchor('e' if right else 'w')

        def layout() -> None:
            nonlocal previous
            widths = [widget.winfo_reqwidth() for widget in widgets]
            columns = flow_columns(widths, parent.winfo_width(), gap)
            if columns == previous:
                return

            for column in range(max(previous, columns)):
                parent.columnconfigure(
                    column, weight=int(expand and column < columns))

            for index, widget in enumerate(widgets):
                row, column = divmod(index, columns)
                widget.grid(
                    row=row, column=column,
                    sticky='ew' if expand else 'w',
                    padx=(gap if column else 0, 0),
                    pady=(5 if row else 0, 0))
            previous = columns

        self._layouts.append(layout)
        parent.bind('<Configure>', lambda _event: layout(), add='+')
        layout()

    def fields(
            self, parent: ttk.Frame,
            pairs: Sequence[tuple[ttk.Label, tk.Widget]], *,
            choices: Sequence[tk.Widget] = ()) -> None:
        """Move labels above their controls when a shared row is too wide."""
        previous: bool | None = None
        last_width = 0

        def layout() -> None:
            nonlocal previous, last_width
            width = parent.winfo_width()
            if width > 1 and width != last_width:
                last_width = width
                for label, _control in pairs:
                    label.configure(wraplength=max(1, width - 6))

            label_width = max(label.winfo_reqwidth() for label, _ in pairs)
            control_width = max(
                control.winfo_reqwidth() for _, control in pairs)
            if choices:
                control_width = max(
                    control_width,
                    sum(widget.winfo_reqwidth() for widget in choices)
                    + 8 * (len(choices) - 1))

            stacked = label_width + 8 + control_width > width
            if stacked == previous:
                return

            parent.columnconfigure(0, weight=int(stacked))
            parent.columnconfigure(1, weight=int(not stacked))
            for index, (label, control) in enumerate(pairs):
                row = index * 2 if stacked else index
                label.grid(
                    row=row, column=0, sticky='w',
                    padx=(0, 0 if stacked else 8),
                    pady=(5, 0 if stacked else 5))
                control.grid(
                    row=row + int(stacked),
                    column=0 if stacked else 1,
                    sticky='ew', pady=(2 if stacked else 5, 5))
            previous = stacked

        self._layouts.append(layout)
        parent.bind('<Configure>', lambda _event: layout(), add='+')
        layout()


class OrganizerGUI:
    """Tk application that supervises the existing command-line program."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.process: subprocess.Popen[str] | None = None
        self.events: queue.Queue[tuple[str, object]] = queue.Queue()
        self.stop_requested = False
        self.close_when_finished = False
        self.running_mode: Mode | None = None
        self.input_widgets: list[tk.Widget] = []
        self.localized_widgets: list[tuple[tk.Widget, str]] = []
        self.ui_language: UiLanguage = DEFAULT_UI_LANGUAGE
        self.session_log_path: Path | None = None
        self._session_log_stream: TextIO | None = None
        self._session_log_error: str | None = None

        self.source_var = tk.StringVar()
        self.destination_var = tk.StringVar()
        self.model_var = tk.StringVar(value=DEFAULT_MODEL)
        self.language_var = tk.StringVar(value=DEFAULT_FOLDER_LANGUAGE)
        self.ui_language_var = tk.StringVar(
            value=UI_LANGUAGE_NAMES[DEFAULT_UI_LANGUAGE])
        self.status_var = tk.StringVar(value=self._t('ready'))

        self._initialize_session_log()
        self._configure_window()
        self._build_widgets()
        self.root.report_callback_exception = self._report_callback_exception
        self.root.protocol('WM_DELETE_WINDOW', self._on_close)
        self.root.after(100, self._poll_events)

    def _configure_window(self) -> None:
        self.root.title(self._t('window_title'))
        self._configure_fonts()
        # Give Tk a reasonable first-map size. ScrolledForm measures the
        # actual decorated HWND after mapping and applies the final limits.
        display = current_display(self.root)
        width, height = display.initial
        self.root.geometry(f'{width}x{height}')

    def _configure_fonts(self) -> None:
        family = UI_FONT_FAMILIES[self.ui_language]
        self.root.option_add('*Font', (family, 10))

        style = ttk.Style(self.root)
        style.configure('.', font=(family, 10))
        style.configure('Title.TLabel', font=(family, 18, 'bold'))
        style.configure('Step.TLabelframe.Label', font=(family, 11, 'bold'))
        style.configure('Primary.TButton', font=(family, 11, 'bold'))
        style.configure('Status.TLabel', foreground='#174a7e')
        style.configure('Warning.TLabel', foreground='#8a3b00')

    def _t(self, key: str, **values: object) -> str:
        return translate(
            getattr(self, 'ui_language', DEFAULT_UI_LANGUAGE), key, **values)

    def _localized(self, widget: tk.Widget, key: str) -> tk.Widget:
        self.localized_widgets.append((widget, key))
        return widget

    def _apply_ui_language(self, *, reset_status: bool = True) -> None:
        self.root.title(self._t('window_title'))
        self._configure_fonts()
        for widget, key in self.localized_widgets:
            widget.configure(text=self._t(key))
        if hasattr(self, 'log'):
            self.log.configure(font=(UI_FONT_FAMILIES[self.ui_language], 9))
        if reset_status and (
                self.process is None or self.process.poll() is not None):
            self.status_var.set(self._t('ready'))
        if hasattr(self, '_layout'):
            self._layout.refresh()

    def _on_ui_language_changed(self, _event: object | None = None) -> None:
        selected = UI_LANGUAGE_CODES.get(self.ui_language_var.get())
        if selected is None:
            self.ui_language_var.set(UI_LANGUAGE_NAMES[self.ui_language])
            return
        self.ui_language = selected
        self._apply_ui_language()

    def _build_widgets(self) -> None:
        self._layout = ScrolledForm(self.root)
        outer = self._layout.body

        language_row = ttk.Frame(outer)
        language_row.pack(fill='x')
        language_label = ttk.Label(
            language_row, text=self._t('ui_language_label'))
        self._localized(language_label, 'ui_language_label')
        self.ui_language_selector = ttk.Combobox(
            language_row, textvariable=self.ui_language_var,
            values=tuple(UI_LANGUAGE_NAMES.values()), state='readonly', width=14)
        self.ui_language_selector.bind(
            '<<ComboboxSelected>>', self._on_ui_language_changed)
        self._layout.flow(
            language_row, (language_label, self.ui_language_selector),
            right=True)
        self._layout.wrap(language_label, container=language_row)

        title_label = ttk.Label(
            outer, text=self._t('window_title'), style='Title.TLabel')
        self._localized(title_label, 'window_title')
        title_label.pack(fill='x', anchor='w')
        self._layout.wrap(title_label)

        intro_label = ttk.Label(outer, text=self._t('intro'))
        self._localized(intro_label, 'intro')
        intro_label.pack(fill='x', anchor='w', pady=(4, 4))
        self._layout.wrap(intro_label)
        if BUILD_PROFILE == STORE_NO_HEIF_PROFILE:
            codec_notice = ttk.Label(
                outer, text=self._t('store_no_heif_notice'),
                style='Warning.TLabel')
            self._localized(codec_notice, 'store_no_heif_notice')
            codec_notice.pack(fill='x', anchor='w', pady=(0, 12))
            self._layout.wrap(codec_notice)
        else:
            intro_label.pack_configure(pady=(4, 12))

        folders = ttk.LabelFrame(
            outer, text=self._t('step_folders'),
            style='Step.TLabelframe', padding=10)
        self._localized(folders, 'step_folders')
        folders.pack(fill='x')
        folder_fields = ttk.Frame(folders)
        folder_fields.pack(fill='x')

        source_label = ttk.Label(
            folder_fields, text=self._t('source_label'))
        self._localized(source_label, 'source_label')
        source_row = ttk.Frame(folder_fields)
        source_row.columnconfigure(0, weight=1)
        source_entry = ttk.Entry(source_row, textvariable=self.source_var)
        source_entry.grid(row=0, column=0, sticky='ew')
        source_button = ttk.Button(
            source_row, text=self._t('browse'), command=self._choose_source)
        self._localized(source_button, 'browse')
        source_button.grid(row=0, column=1, padx=(8, 0))

        destination_label = ttk.Label(
            folder_fields, text=self._t('destination_label'))
        self._localized(destination_label, 'destination_label')
        destination_row = ttk.Frame(folder_fields)
        destination_row.columnconfigure(0, weight=1)
        destination_entry = ttk.Entry(
            destination_row, textvariable=self.destination_var)
        destination_entry.grid(row=0, column=0, sticky='ew')
        destination_button = ttk.Button(
            destination_row, text=self._t('browse'),
            command=self._choose_destination)
        self._localized(destination_button, 'browse')
        destination_button.grid(row=0, column=1, padx=(8, 0))

        self._layout.fields(folder_fields, (
            (source_label, source_row),
            (destination_label, destination_row),
        ))
        self.input_widgets.extend([
            source_entry, source_button, destination_entry, destination_button])

        settings = ttk.LabelFrame(
            outer, text=self._t('step_settings'),
            style='Step.TLabelframe', padding=10)
        self._localized(settings, 'step_settings')
        settings.pack(fill='x', pady=(10, 0))
        setting_fields = ttk.Frame(settings)
        setting_fields.pack(fill='x')

        model_label = ttk.Label(
            setting_fields, text=self._t('model_label'))
        self._localized(model_label, 'model_label')
        model_entry = ttk.Entry(
            setting_fields, textvariable=self.model_var)

        folder_language_label = ttk.Label(
            setting_fields, text=self._t('folder_language_label'))
        self._localized(folder_language_label, 'folder_language_label')
        choices = ttk.Frame(setting_fields)
        english_radio = ttk.Radiobutton(
            choices, text=self._t('folder_en'),
            variable=self.language_var, value='en')
        self._localized(english_radio, 'folder_en')
        japanese_radio = ttk.Radiobutton(
            choices, text=self._t('folder_ja'),
            variable=self.language_var, value='ja')
        self._localized(japanese_radio, 'folder_ja')
        chinese_radio = ttk.Radiobutton(
            choices, text=self._t('folder_zh_cn'),
            variable=self.language_var, value='zh-CN')
        self._localized(chinese_radio, 'folder_zh_cn')

        radios = (english_radio, japanese_radio, chinese_radio)
        self._layout.flow(choices, radios)
        self._layout.fields(setting_fields, (
            (model_label, model_entry),
            (folder_language_label, choices),
        ), choices=radios)

        self.input_widgets.extend([
            model_entry, english_radio, japanese_radio, chinese_radio])

        actions = ttk.LabelFrame(
            outer, text=self._t('step_actions'),
            style='Step.TLabelframe', padding=10)
        self._localized(actions, 'step_actions')
        actions.pack(fill='x', pady=(10, 0))
        primary = ttk.Frame(actions)
        primary.pack(fill='x')

        self.prepare_button = ttk.Button(
            primary, text=self._t('prepare_button'), style='Primary.TButton',
            command=lambda: self._start('prepare'))
        self._localized(self.prepare_button, 'prepare_button')
        self.run_button = ttk.Button(
            primary, text=self._t('run_button'), style='Primary.TButton',
            command=lambda: self._start('run'))
        self._localized(self.run_button, 'run_button')
        self._layout.flow(
            primary, (self.prepare_button, self.run_button),
            expand=True, gap=10)

        rerun_hint = ttk.Label(actions, text=self._t('rerun_hint'))
        self._localized(rerun_hint, 'rerun_hint')
        rerun_hint.pack(fill='x', anchor='w', pady=(8, 0))
        self._layout.wrap(rerun_hint)

        utility = ttk.Frame(outer)
        utility.pack(fill='x', pady=(10, 0))
        self.stop_button = ttk.Button(
            utility, text=self._t('stop_button'),
            command=self._request_stop, state='disabled')
        self._localized(self.stop_button, 'stop_button')
        self.open_button = ttk.Button(
            utility, text=self._t('open_button'), command=self._open_destination)
        self._localized(self.open_button, 'open_button')
        clear_button = ttk.Button(
            utility, text=self._t('clear_log'), command=self._clear_log)
        self._localized(clear_button, 'clear_log')
        self._layout.flow(
            utility, (self.stop_button, self.open_button, clear_button))

        support_utility = ttk.Frame(outer)
        support_utility.pack(fill='x', pady=(6, 0))
        licenses_button = ttk.Button(
            support_utility, text=self._t('licenses_source'),
            command=self._open_licenses_source)
        self._localized(licenses_button, 'licenses_source')
        privacy_button = ttk.Button(
            support_utility, text=self._t('privacy_policy'),
            command=self._open_privacy_policy)
        self._localized(privacy_button, 'privacy_policy')
        save_log_button = ttk.Button(
            support_utility, text=self._t('save_log'), command=self._save_log)
        self._localized(save_log_button, 'save_log')
        open_log_button = ttk.Button(
            support_utility, text=self._t('open_log_folder'),
            command=self._open_log_folder)
        self._localized(open_log_button, 'open_log_folder')
        self._layout.flow(
            support_utility,
            (licenses_button, privacy_button, save_log_button, open_log_button),
            right=True)

        self.progress = ttk.Progressbar(outer, mode='indeterminate')
        self.progress.pack(fill='x', pady=(10, 4))
        status_label = ttk.Label(
            outer, textvariable=self.status_var, style='Status.TLabel')
        status_label.pack(fill='x', anchor='w', pady=(0, 6))
        self._layout.wrap(status_label)

        log_frame = ttk.LabelFrame(self._layout.page)
        log_frame.grid(
            row=1, column=0, sticky='nsew', padx=16, pady=(0, 16))
        log_heading = ttk.Label(log_frame, text=self._t('log_frame'))
        self._localized(log_heading, 'log_frame')
        log_frame.configure(labelwidget=log_heading)
        self._layout.wrap(log_heading, container=log_frame, inset=24)

        self.log = scrolledtext.ScrolledText(
            log_frame, width=1, height=3, wrap='word', state='disabled',
            font=('Consolas', 9))
        self.log.pack(fill='both', expand=True, padx=6, pady=6)
        self._layout.refresh()

    def _choose_source(self) -> None:
        selected = filedialog.askdirectory(
            parent=self.root, title=self._t('source_dialog'),
            initialdir=self.source_var.get() or None, mustexist=True)
        if selected:
            self.source_var.set(selected)

    def _choose_destination(self) -> None:
        selected = filedialog.askdirectory(
            parent=self.root, title=self._t('destination_dialog'),
            initialdir=self.destination_var.get() or None, mustexist=True)
        if selected:
            self.destination_var.set(selected)

    def _settings(self, mode: Mode) -> GuiSettings:
        return validate_settings(GuiSettings(
            source=self.source_var.get(),
            destination=self.destination_var.get(),
            model=self.model_var.get(),
            folder_language=self.language_var.get(),
        ), mode, ui_language=self.ui_language)

    def _start(self, mode: Mode) -> None:
        if self.process is not None and self.process.poll() is None:
            return
        try:
            settings = self._settings(mode)
            if is_packaged_application():
                worker = packaged_worker_path()
                if not worker.is_file():
                    raise SettingsError(
                        self._t('error_core_missing', path=worker))
                command = build_command(
                    settings, mode, worker_executable=worker,
                    ui_language=self.ui_language)
            else:
                script = core_script_path()
                if not script.is_file():
                    raise SettingsError(
                        self._t('error_core_missing', path=script))
                command = build_command(
                    settings, mode, script_path=script,
                    ui_language=self.ui_language)
        except (OSError, SettingsError) as exc:
            self._write_session_log(f'Could not start processing: {exc}\n')
            messagebox.showerror(
                self._t('dialog_input_title'), str(exc), parent=self.root)
            return

        environment = build_child_environment()
        creationflags = (
            getattr(subprocess, 'CREATE_NO_WINDOW', 0) if os.name == 'nt' else 0)
        try:
            process = subprocess.Popen(
                command,
                cwd=application_directory(),
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding='utf-8',
                errors='replace',
                bufsize=1,
                creationflags=creationflags,
                shell=False,
            )
        except OSError as exc:
            self._write_session_log(f'Could not start processing: {exc}\n')
            messagebox.showerror(
                self._t('dialog_start_failed_title'),
                self._t('error_python_start', error=exc), parent=self.root)
            return

        self.process = process
        self.running_mode = mode
        self.stop_requested = False
        self._set_running(True)
        task_name = self._task_name(mode)
        self.status_var.set(self._t('status_running', task=task_name))
        self._append_log(self._t('log_started', task=task_name))
        process_ui_language = self.ui_language
        threading.Thread(
            target=self._read_process,
            args=(process, mode, process_ui_language), daemon=True).start()

    def _task_name(self, mode: Mode) -> str:
        return self._t('task_prepare' if mode == 'prepare' else 'task_run')

    def _read_process(
            self, process: subprocess.Popen[str], mode: Mode,
            ui_language: UiLanguage) -> None:
        try:
            if process.stdout is not None:
                for line in process.stdout:
                    self.events.put(('line', line))
        except Exception as exc:
            self.events.put(('line', translate(
                ui_language, 'error_log_read', error=exc)))
            self.events.put((
                'line',
                f'\n===== Internal log reader error =====\n'
                f'{traceback.format_exc()}'))
        finally:
            if process.stdout is not None:
                try:
                    process.stdout.close()
                except (OSError, ValueError) as exc:
                    self.events.put(('line', translate(
                        ui_language, 'error_log_read', error=exc)))
            try:
                return_code = process.wait()
            except OSError as exc:
                self.events.put(('line', translate(
                    ui_language, 'error_log_read', error=exc)))
                return_code = 1
            self.events.put(('done', (process, mode, return_code)))

    def _poll_events(self) -> None:
        processed = 0
        while processed < MAX_EVENTS_PER_POLL:
            try:
                kind, payload = self.events.get_nowait()
            except queue.Empty:
                break
            processed += 1
            if kind == 'line':
                self._append_log(str(payload))
            elif kind == 'done':
                process, mode, return_code = payload  # type: ignore[misc]
                self._finish_process(process, mode, return_code)
        try:
            self.root.after(
                1 if processed == MAX_EVENTS_PER_POLL else 100,
                self._poll_events)
        except tk.TclError:
            pass

    def _finish_process(
            self, process: subprocess.Popen[str], mode: Mode,
            return_code: int) -> None:
        if process is not self.process:
            return
        self.process = None
        self.running_mode = None
        self._set_running(False)
        task_name = self._task_name(mode)

        if self.stop_requested:
            self.status_var.set(self._t('status_stopped'))
            self._append_log(self._t('log_stopped'))
        elif return_code == 0:
            self.status_var.set(self._t('status_completed', task=task_name))
            self._append_log(self._t('log_completed', task=task_name))
            messagebox.showinfo(
                self._t('dialog_completed_title'),
                self._t('dialog_completed_body', task=task_name),
                parent=self.root)
        else:
            self.status_var.set(self._t('status_failed'))
            self._append_log(self._t('log_exit_code', code=return_code))
            messagebox.showerror(
                self._t('dialog_failed_title'),
                self._t('dialog_failed_body'),
                parent=self.root)

        if self.close_when_finished:
            self._close_session_log()
            self.root.destroy()

    def _set_running(self, running: bool) -> None:
        state = 'disabled' if running else 'normal'
        for widget in self.input_widgets:
            widget.configure(state=state)
        self.prepare_button.configure(state=state)
        self.run_button.configure(state=state)
        self.open_button.configure(state=state)
        self.stop_button.configure(state='normal' if running else 'disabled')
        self.ui_language_selector.configure(
            state='disabled' if running else 'readonly')
        if running:
            self.progress.start(12)
        else:
            self.progress.stop()

    def _request_stop(self) -> None:
        process = self.process
        if process is None or process.poll() is not None:
            return
        if not messagebox.askyesno(
                self._t('dialog_stop_title'),
                self._t('dialog_stop_body'),
                parent=self.root):
            return
        self._stop_process(process)

    def _stop_process(self, process: subprocess.Popen[str]) -> None:
        if self.stop_requested:
            return
        self.stop_requested = True
        self.status_var.set(self._t('status_waiting_stop'))
        self._append_log(self._t('log_stop_requested'))
        try:
            if os.name == 'nt':
                process.terminate()
            else:
                process.send_signal(signal.SIGINT)
        except OSError as exc:
            self._append_log(self._t('log_stop_request_failed', error=exc))
        self.root.after(5000, lambda: self._force_stop(process))

    def _force_stop(self, process: subprocess.Popen[str]) -> None:
        if process is self.process and process.poll() is None:
            self._append_log(self._t('log_force_stop'))
            try:
                process.kill()
            except OSError as exc:
                self._append_log(self._t('log_force_stop_failed', error=exc))

    def _open_destination(self) -> None:
        text = self.destination_var.get().strip()
        if not text:
            messagebox.showinfo(
                self._t('dialog_destination_required_title'),
                self._t('dialog_destination_required_body'), parent=self.root)
            return
        destination = Path(text).expanduser()
        if not destination.is_dir():
            messagebox.showinfo(
                self._t('dialog_destination_missing_title'),
                self._t('dialog_destination_missing_body'),
                parent=self.root)
            return
        try:
            open_folder(destination.resolve())
        except OSError as exc:
            messagebox.showerror(
                self._t('dialog_open_failed_title'),
                self._t('dialog_open_failed_body', error=exc), parent=self.root)

    def _initialize_session_log(self) -> None:
        try:
            path, stream = open_session_log()
        except (OSError, ValueError) as exc:
            self._session_log_error = str(exc)
            return
        self.session_log_path = path
        self._session_log_stream = stream
        self._write_session_log(
            'EasySort troubleshooting log\n'
            f'Started: {datetime.now().astimezone().isoformat()}\n'
            f'Platform: {sys.platform}\n'
            f'Packaged application: {bool(getattr(sys, "frozen", False))}\n\n')

    def _write_session_log(self, text: str) -> None:
        stream = getattr(self, '_session_log_stream', None)
        if stream is None:
            return
        try:
            stream.write(text)
            stream.flush()
        except (OSError, ValueError) as exc:
            self._session_log_error = str(exc)
            try:
                stream.close()
            except (OSError, ValueError):
                pass
            self._session_log_stream = None

    def _close_session_log(self) -> None:
        stream = getattr(self, '_session_log_stream', None)
        self._session_log_stream = None
        if stream is None:
            return
        try:
            stream.flush()
            stream.close()
        except (OSError, ValueError) as exc:
            self._session_log_error = str(exc)

    def _show_log_unavailable(self) -> None:
        error = self._session_log_error or 'No troubleshooting log is available.'
        messagebox.showerror(
            self._t('dialog_log_unavailable_title'),
            self._t('dialog_log_unavailable_body', error=error),
            parent=self.root)

    def _save_log(self) -> None:
        source = getattr(self, 'session_log_path', None)
        if source is None or not source.is_file():
            self._show_log_unavailable()
            return
        self._write_session_log('A copy of this log was requested.\n')
        selected = filedialog.asksaveasfilename(
            parent=self.root,
            title=self._t('save_log_dialog'),
            initialfile=source.name,
            defaultextension='.log',
            filetypes=((self._t('log_file_type'), '*.log'),
                       (self._t('all_file_type'), '*.*')))
        if not selected:
            return
        destination = Path(selected)
        try:
            if destination.resolve() != source.resolve():
                shutil.copyfile(source, destination)
        except OSError as exc:
            messagebox.showerror(
                self._t('dialog_log_save_failed_title'),
                self._t('dialog_log_save_failed_body', error=exc),
                parent=self.root)
            return
        messagebox.showinfo(
            self._t('dialog_log_saved_title'),
            self._t('dialog_log_saved_body', path=destination),
            parent=self.root)

    def _open_log_folder(self) -> None:
        path = getattr(self, 'session_log_path', None)
        if path is None or not path.parent.is_dir():
            self._show_log_unavailable()
            return
        try:
            open_folder(path.parent)
        except OSError as exc:
            messagebox.showerror(
                self._t('dialog_open_failed_title'),
                self._t('dialog_open_failed_body', error=exc), parent=self.root)

    def _open_privacy_policy(self) -> None:
        path = application_directory() / 'PRIVACY.md'
        if not path.is_file():
            messagebox.showerror(
                self._t('dialog_open_failed_title'),
                self._t('error_core_missing', path=path), parent=self.root)
            return
        try:
            open_text_document(path)
        except OSError as exc:
            messagebox.showerror(
                self._t('dialog_open_failed_title'),
                self._t('dialog_open_failed_body', error=exc), parent=self.root)

    def _open_licenses_source(self) -> None:
        """Open the bundled license/source index without using the network."""
        path = application_directory() / 'SOURCE_CODE.md'
        if not path.is_file():
            messagebox.showerror(
                self._t('dialog_open_failed_title'),
                self._t('error_core_missing', path=path), parent=self.root)
            return
        try:
            open_text_document(path)
        except OSError as exc:
            messagebox.showerror(
                self._t('dialog_open_failed_title'),
                self._t('dialog_open_failed_body', error=exc), parent=self.root)

    def _report_callback_exception(
            self, exception_type: type[BaseException], exception: BaseException,
            exception_traceback: TracebackType | None) -> None:
        details = ''.join(traceback.format_exception(
            exception_type, exception, exception_traceback))
        try:
            self._append_log(f'\n===== Unexpected application error =====\n{details}')
        except (OSError, tk.TclError, ValueError):
            self._write_session_log(
                f'\n===== Unexpected application error =====\n{details}')
        try:
            messagebox.showerror(
                self._t('dialog_unexpected_error_title'),
                self._t('dialog_unexpected_error_body'), parent=self.root)
        except tk.TclError:
            pass

    def _append_log(self, text: str) -> None:
        self._write_session_log(text)
        self.log.configure(state='normal')
        self.log.insert('end', text)
        last_line = int(self.log.index('end-1c').split('.')[0])
        if last_line > MAX_LOG_LINES:
            self.log.delete('1.0', f'{last_line - MAX_LOG_LINES + 1}.0')
        self.log.see('end')
        self.log.configure(state='disabled')

    def _clear_log(self) -> None:
        self.log.configure(state='normal')
        self.log.delete('1.0', 'end')
        self.log.configure(state='disabled')
        self._write_session_log('\n===== On-screen log cleared; file log retained =====\n')

    def _on_close(self) -> None:
        process = self.process
        if process is None or process.poll() is not None:
            self._close_session_log()
            self.root.destroy()
            return
        if not messagebox.askyesno(
                self._t('dialog_close_title'),
                self._t('dialog_close_body'), parent=self.root):
            return
        self.close_when_finished = True
        self._stop_process(process)


def main() -> int:
    root: tk.Tk | None = None
    try:
        root = tk.Tk()
        OrganizerGUI(root)
        root.mainloop()
    except Exception as exc:
        details = traceback.format_exc()
        log_path = write_bootstrap_error(details)
        show_bootstrap_error(
            translate(DEFAULT_UI_LANGUAGE, 'gui_start_failed', error=exc),
            log_path)
        if root is not None:
            try:
                root.destroy()
            except tk.TclError:
                pass
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
