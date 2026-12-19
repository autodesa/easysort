# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

"""Create and validate the application-local Python environment."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import venv
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


MINIMUM_PYTHON = (3, 10)
SETUP_SCHEMA = 1
OWNER_SCHEMA = 1
VENV_NAME = '.venv'
REQUIREMENTS_NAME = 'requirements.txt'
GUI_NAME = 'sort_photos_ai_gui.py'
CORE_NAME = 'sort_photos_ai_v2.py'
OWNER_NAME = '.sort_photos_ai_owned.json'
MARKER_NAME = '.sort_photos_ai_setup.json'
MAX_CONTROL_FILE_SIZE = 1024 * 1024
REQUIRED_IMPORTS = ('ollama', 'PIL', 'pillow_heif', 'cv2', 'pypdfium2')


class SetupError(RuntimeError):
    """An actionable local-environment setup failure."""


def application_directory() -> Path:
    return Path(__file__).resolve().parent


def is_link_like(path: Path) -> bool:
    try:
        item_stat = path.lstat()
    except FileNotFoundError:
        return False
    reparse_flag = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0)
    return (stat.S_ISLNK(item_stat.st_mode) or
            bool(getattr(item_stat, 'st_file_attributes', 0) & reparse_flag))


def venv_python_path(app_dir: Path, platform_name: str | None = None) -> Path:
    platform_name = os.name if platform_name is None else platform_name
    parts = ('Scripts', 'python.exe') if platform_name == 'nt' else ('bin', 'python')
    return app_dir / VENV_NAME / Path(*parts)


def venv_gui_python_path(
        app_dir: Path, platform_name: str | None = None) -> Path:
    platform_name = os.name if platform_name is None else platform_name
    if platform_name == 'nt':
        return app_dir / VENV_NAME / 'Scripts' / 'pythonw.exe'
    return venv_python_path(app_dir, platform_name)


def control_file_bytes(path: Path, display_name: str) -> bytes:
    if is_link_like(path):
        raise SetupError(f'{display_name} is a link.')
    try:
        item_stat = path.stat()
    except FileNotFoundError as exc:
        raise SetupError(f'{display_name} was not found.') from exc
    if not stat.S_ISREG(item_stat.st_mode):
        raise SetupError(f'{display_name} is not a regular file.')
    if item_stat.st_size > MAX_CONTROL_FILE_SIZE:
        raise SetupError(f'{display_name} is too large.')
    return path.read_bytes()


def preflight_application_files(app_dir: Path) -> None:
    """Validate immutable application inputs before touching the environment."""
    for name in (GUI_NAME, CORE_NAME):
        path = app_dir / name
        if is_link_like(path):
            raise SetupError(f'{name} is a link: {path}')
        try:
            item_stat = path.stat()
        except FileNotFoundError as exc:
            raise SetupError(f'{name} was not found: {path}') from exc
        if not stat.S_ISREG(item_stat.st_mode):
            raise SetupError(f'{name} is not a regular file: {path}')


def requirements_fingerprint(
        path: Path, schema_version: int = SETUP_SCHEMA) -> str:
    digest = hashlib.sha256()
    digest.update(f'schema:{schema_version}\n'.encode('ascii'))
    digest.update('\0'.join(REQUIRED_IMPORTS).encode('ascii'))
    digest.update(control_file_bytes(path, REQUIREMENTS_NAME))
    return digest.hexdigest()


def read_json_control(path: Path, display_name: str) -> dict[str, object] | None:
    if not path.exists() and not path.is_symlink():
        return None
    try:
        value = json.loads(control_file_bytes(path, display_name).decode('utf-8'))
    except (OSError, SetupError, UnicodeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def atomic_write_json(path: Path, data: dict[str, object]) -> None:
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
                mode='w', encoding='utf-8', newline='\n', dir=path.parent,
                prefix=f'.{path.name}.', suffix='.tmp', delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(data, stream, ensure_ascii=False, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except OSError as exc:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
        raise SetupError(f'Could not save the setup record: {exc}') from exc


def create_owner_sentinel(path: Path) -> bool:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    flags |= getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0)
    payload = json.dumps({
        'application': 'sort_photos_ai', 'schema': OWNER_SCHEMA,
    }, indent=2).encode('ascii') + b'\n'
    try:
        descriptor = os.open(path, flags, 0o600)
    except FileExistsError:
        return False
    except OSError as exc:
        raise SetupError(
            'Could not create the application-specific environment ownership '
            f'record: {exc}') from exc
    try:
        os.write(descriptor, payload)
        os.fsync(descriptor)
    except OSError as exc:
        os.close(descriptor)
        try:
            if not is_link_like(path) and path.is_file():
                path.unlink()
        except OSError:
            pass
        raise SetupError(
            'Could not write the application-specific environment ownership '
            f'record: {exc}') from exc
    os.close(descriptor)
    return True


def valid_owner_sentinel(path: Path) -> bool:
    value = read_json_control(path, OWNER_NAME)
    return bool(value and value.get('application') == 'sort_photos_ai' and
                value.get('schema') == OWNER_SCHEMA)


def cleanup_new_venv_directory(
        environment_dir: Path, *, remove_owner: bool = False) -> None:
    """Remove only bootstrap-created remnants from a newly made directory."""
    try:
        if is_link_like(environment_dir) or not environment_dir.is_dir():
            return
        entries = list(environment_dir.iterdir())
        if remove_owner and len(entries) == 1 and entries[0].name == OWNER_NAME:
            owner = entries[0]
            if not is_link_like(owner) and owner.is_file():
                owner.unlink()
        environment_dir.rmdir()
    except OSError:
        # Unknown or concurrently added contents are deliberately preserved.
        pass


def child_environment(base: dict[str, str] | None = None) -> dict[str, str]:
    environment = dict(os.environ if base is None else base)
    environment.pop('PYTHONHOME', None)
    environment.pop('PYTHONPATH', None)
    environment['PYTHONNOUSERSITE'] = '1'
    environment['PYTHONUTF8'] = '1'
    environment['PIP_DISABLE_PIP_VERSION_CHECK'] = '1'
    return environment


def run_checked(command: list[str], app_dir: Path) -> None:
    try:
        completed = subprocess.run(
            command, cwd=app_dir, env=child_environment(),
            stdin=subprocess.DEVNULL, check=False, shell=False)
    except OSError as exc:
        raise SetupError(f'Could not start the command: {exc}') from exc
    if completed.returncode != 0:
        raise SetupError(
            f'The setup command failed with exit code {completed.returncode}.')


def ensure_supported_bootstrap() -> None:
    if sys.version_info < MINIMUM_PYTHON:
        raise SetupError('Python 3.10 or later is required.')
    try:
        import tkinter  # noqa: F401
    except ImportError as exc:
        raise SetupError('Tkinter is not available in this Python installation.') from exc


def ensure_owned_venv_directory(app_dir: Path) -> Path:
    environment_dir = app_dir / VENV_NAME
    if environment_dir.exists() or environment_dir.is_symlink():
        if is_link_like(environment_dir) or not environment_dir.is_dir():
            raise SetupError(f'{environment_dir} is not a regular folder.')
        if not valid_owner_sentinel(environment_dir / OWNER_NAME):
            raise SetupError(
                f'The existing {environment_dir} could not be verified as owned '
                'by this application. Inspect its contents, move or rename it, '
                'then run setup again.')
        return environment_dir
    try:
        environment_dir.mkdir()
    except OSError as exc:
        raise SetupError(f'Could not create {environment_dir}: {exc}') from exc
    owner_created = False
    try:
        owner_created = create_owner_sentinel(environment_dir / OWNER_NAME)
        if not valid_owner_sentinel(environment_dir / OWNER_NAME):
            raise SetupError(
                'Could not verify the application-specific environment '
                'ownership record.')
    except (OSError, SetupError) as exc:
        cleanup_new_venv_directory(
            environment_dir, remove_owner=owner_created)
        if isinstance(exc, SetupError):
            raise
        raise SetupError(
            'Could not create the application-specific environment ownership '
            f'record: {exc}') from exc
    return environment_dir


def checked_venv_python(app_dir: Path) -> Path | None:
    environment_dir = app_dir / VENV_NAME
    scripts_dir = environment_dir / ('Scripts' if os.name == 'nt' else 'bin')
    python = venv_python_path(app_dir)
    for path in (environment_dir, scripts_dir):
        if is_link_like(path):
            raise SetupError(
                f'The application-specific Python environment contains a link: {path}')
        if not path.exists():
            return None
    if is_link_like(python) and os.name == 'nt':
        raise SetupError(
            f'The application-specific Python environment contains a link: {python}')
    if not python.exists():
        return None
    # POSIX venvs commonly use a symlink for bin/python. Windows environments
    # use copied executables, where a reparse point is unexpected.
    return python if python.is_file() else None


def ensure_venv(app_dir: Path) -> Path:
    environment_dir = ensure_owned_venv_directory(app_dir)
    existing = checked_venv_python(app_dir)
    if existing is not None:
        return existing
    print(
        f'Creating the application-specific Python environment: {environment_dir}',
        flush=True)
    try:
        venv.EnvBuilder(
            with_pip=True, clear=False, symlinks=False,
        ).create(environment_dir)
    except (OSError, subprocess.SubprocessError) as exc:
        raise SetupError(f'Could not create the Python environment: {exc}') from exc
    python = checked_venv_python(app_dir)
    if python is None:
        raise SetupError('The application-specific Python interpreter was not created.')
    return python


def probe_environment(
        python: Path, app_dir: Path, *, show_error: bool = False) -> str | None:
    imports = '; '.join(f'import {name}' for name in REQUIRED_IMPORTS)
    code = (
        'import sys, tkinter; assert sys.version_info[:2] >= (3, 10); '
        f'{imports}; import sort_photos_ai_gui, sort_photos_ai_v2; '
        'print(".".join(map(str, sys.version_info[:3])))')
    try:
        completed = subprocess.run(
            [str(python), '-c', code], cwd=app_dir,
            env=child_environment(), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            encoding='utf-8', errors='replace', timeout=60,
            check=False, shell=False)
    except (OSError, subprocess.SubprocessError) as exc:
        if show_error:
            print(
                f'Could not start the required-feature check: {exc}',
                file=sys.stderr)
        return None
    if completed.returncode != 0:
        if show_error:
            detail = completed.stderr.strip() or completed.stdout.strip()
            if detail:
                print('Failed to import required features:', file=sys.stderr)
                print(detail[-8000:], file=sys.stderr)
        return None
    lines = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
    return lines[-1] if lines else None


def install_requirements(python: Path, app_dir: Path) -> None:
    print(
        'Installing required Python packages. The first setup may take several minutes.',
        flush=True)
    requirements = app_dir / REQUIREMENTS_NAME
    run_checked([
        str(python), '-m', 'pip', '--isolated',
        '--disable-pip-version-check', 'install', '--upgrade',
        '--only-binary=:all:', '--requirement', str(requirements),
    ], app_dir)
    run_checked([
        str(python), '-m', 'pip', '--isolated',
        '--disable-pip-version-check', 'check',
    ], app_dir)


def marker_matches(
        marker: dict[str, object] | None, fingerprint: str,
        python_version: str | None) -> bool:
    return bool(marker and python_version and
                marker.get('schema') == SETUP_SCHEMA and
                marker.get('state') == 'ready' and
                marker.get('requirements_sha256') == fingerprint and
                marker.get('python_version') == python_version)


def lock_file_path(app_dir: Path) -> Path:
    canonical = os.path.normcase(str(app_dir.resolve()))
    key = hashlib.sha256(canonical.encode('utf-8')).hexdigest()[:24]
    return Path(tempfile.gettempdir()) / f'sort_photos_ai_setup_{key}.lock'


@contextmanager
def setup_lock(app_dir: Path, timeout: float = 600.0):
    """Prevent concurrent pip operations against one environment."""
    stream = lock_file_path(app_dir).open('a+b')
    try:
        if stream.seek(0, os.SEEK_END) == 0:
            stream.write(b'0')
            stream.flush()
        deadline = time.monotonic() + timeout
        while True:
            try:
                stream.seek(0)
                if os.name == 'nt':
                    import msvcrt
                    msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except (BlockingIOError, OSError):
                if time.monotonic() >= deadline:
                    raise SetupError('Another setup process is already running.')
                time.sleep(0.5)
        yield
    finally:
        try:
            stream.seek(0)
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        stream.close()


def print_ollama_guidance() -> None:
    if shutil.which('ollama'):
        print('Ollama was found. Run `ollama list` to check installed models.')
    else:
        print('Note: Ollama and its models are not installed automatically.')
        print('Install Ollama from https://ollama.com/download.')
    print('If the required model is missing, run `ollama pull <model-name>`.')


def launch_gui(app_dir: Path) -> None:
    """Start the GUI with the validated app-local interpreter."""
    interpreter = venv_gui_python_path(app_dir)
    gui_script = app_dir / GUI_NAME
    for path, label in (
            (interpreter, 'GUI Python interpreter'), (gui_script, GUI_NAME)):
        if is_link_like(path) and (path == gui_script or os.name == 'nt'):
            raise SetupError(f'{label} is a link: {path}')
        if not path.exists() or not path.is_file():
            raise SetupError(f'{label} was not found: {path}')
    try:
        subprocess.Popen(
            [str(interpreter), str(gui_script)], cwd=app_dir,
            env=child_environment(), stdin=subprocess.DEVNULL,
            close_fds=True, shell=False)
    except OSError as exc:
        raise SetupError(f'Could not start the GUI: {exc}') from exc
    print('Started the photo, video, and PDF organizer.', flush=True)


def setup_application(app_dir: Path | None = None) -> Path:
    ensure_supported_bootstrap()
    app_dir = (app_dir or application_directory()).resolve()
    preflight_application_files(app_dir)
    with setup_lock(app_dir):
        requirements = app_dir / REQUIREMENTS_NAME
        fingerprint = requirements_fingerprint(requirements)
        python = ensure_venv(app_dir)
        python_version = probe_environment(python, app_dir)
        marker_path = app_dir / VENV_NAME / MARKER_NAME
        marker = read_json_control(marker_path, MARKER_NAME)
        if not marker_matches(marker, fingerprint, python_version):
            # Invalidate any previous ready record before pip can partially
            # mutate the environment. A failed repair must be retried later.
            atomic_write_json(marker_path, {
                'schema': SETUP_SCHEMA,
                'requirements_sha256': fingerprint,
                'state': 'installing',
                'started_at_utc': datetime.now(timezone.utc).isoformat(),
            })
            install_requirements(python, app_dir)
            python_version = probe_environment(
                python, app_dir, show_error=True)
            if python_version is None:
                raise SetupError(
                    'Required features could not be imported after installation.')
            atomic_write_json(marker_path, {
                'schema': SETUP_SCHEMA,
                'requirements_sha256': fingerprint,
                'python_version': python_version,
                'state': 'ready',
                'installed_at_utc': datetime.now(timezone.utc).isoformat(),
            })
            print(
                'The application-specific Python environment is ready.',
                flush=True)
        else:
            print(
                'The application-specific Python environment is already set up.',
                flush=True)
    print_ollama_guidance()
    return python


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Prepare the application-specific Python environment for the GUI.')
    parser.add_argument('--app-dir', type=Path, default=application_directory(),
                        help=argparse.SUPPRESS)
    parser.add_argument('--launch', action='store_true',
                        help='Start the GUI after setup completes.')
    args = parser.parse_args(argv)
    try:
        app_dir = args.app_dir.resolve()
        setup_application(app_dir)
        if args.launch:
            launch_gui(app_dir)
    except (OSError, SetupError) as exc:
        print(f'Setup failed: {exc}', file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
