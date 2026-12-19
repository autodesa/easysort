#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

"""Shared app-local runtime policy for the Windows Store bundle.

The Store package targets Windows 10 20H1 or later.  On that target the
Universal C Runtime (UCRT) and its API-set forwarders are operating-system
components serviced by Windows Update.  PyInstaller currently collects local
copies by default for compatibility with older Windows releases, so the Store
spec removes only that narrowly defined set.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import TypeVar


_APP_LOCAL_UCRT = re.compile(
    r'^(?:api-ms-win-(?:core|crt)-[a-z0-9-]+|ucrtbase)\.dll$',
    re.IGNORECASE,
)
# Exact PyInstaller 6.22.3 inventory reviewed on the pinned CPython 3.14.10
# Windows x64 Store builder.  The final-bundle predicate above is deliberately
# broader: a newly collected contract is retained and then rejected for review
# instead of being silently removed by a filename pattern.
REVIEWED_PYINSTALLER_UCRT = frozenset({
    'api-ms-win-core-console-l1-1-0.dll',
    'api-ms-win-core-datetime-l1-1-0.dll',
    'api-ms-win-core-debug-l1-1-0.dll',
    'api-ms-win-core-errorhandling-l1-1-0.dll',
    'api-ms-win-core-fibers-l1-1-0.dll',
    'api-ms-win-core-fibers-l1-1-1.dll',
    'api-ms-win-core-file-l1-1-0.dll',
    'api-ms-win-core-file-l1-2-0.dll',
    'api-ms-win-core-file-l2-1-0.dll',
    'api-ms-win-core-handle-l1-1-0.dll',
    'api-ms-win-core-heap-l1-1-0.dll',
    'api-ms-win-core-interlocked-l1-1-0.dll',
    'api-ms-win-core-kernel32-legacy-l1-1-1.dll',
    'api-ms-win-core-libraryloader-l1-1-0.dll',
    'api-ms-win-core-localization-l1-2-0.dll',
    'api-ms-win-core-memory-l1-1-0.dll',
    'api-ms-win-core-namedpipe-l1-1-0.dll',
    'api-ms-win-core-processenvironment-l1-1-0.dll',
    'api-ms-win-core-processthreads-l1-1-0.dll',
    'api-ms-win-core-processthreads-l1-1-1.dll',
    'api-ms-win-core-profile-l1-1-0.dll',
    'api-ms-win-core-rtlsupport-l1-1-0.dll',
    'api-ms-win-core-string-l1-1-0.dll',
    'api-ms-win-core-synch-l1-1-0.dll',
    'api-ms-win-core-synch-l1-2-0.dll',
    'api-ms-win-core-sysinfo-l1-1-0.dll',
    'api-ms-win-core-sysinfo-l1-2-0.dll',
    'api-ms-win-core-timezone-l1-1-0.dll',
    'api-ms-win-core-util-l1-1-0.dll',
    'api-ms-win-crt-conio-l1-1-0.dll',
    'api-ms-win-crt-convert-l1-1-0.dll',
    'api-ms-win-crt-environment-l1-1-0.dll',
    'api-ms-win-crt-filesystem-l1-1-0.dll',
    'api-ms-win-crt-heap-l1-1-0.dll',
    'api-ms-win-crt-locale-l1-1-0.dll',
    'api-ms-win-crt-math-l1-1-0.dll',
    'api-ms-win-crt-private-l1-1-0.dll',
    'api-ms-win-crt-process-l1-1-0.dll',
    'api-ms-win-crt-runtime-l1-1-0.dll',
    'api-ms-win-crt-stdio-l1-1-0.dll',
    'api-ms-win-crt-string-l1-1-0.dll',
    'api-ms-win-crt-time-l1-1-0.dll',
    'api-ms-win-crt-utility-l1-1-0.dll',
    'ucrtbase.dll',
})
_TocEntry = TypeVar('_TocEntry')


def is_app_local_ucrt(value: str) -> bool:
    """Return whether *value* names an OS-supplied UCRT/API-set DLL."""
    if not isinstance(value, str) or not value:
        return False
    # Analysis destinations use POSIX separators, while bundle verification
    # can also receive a Windows-style relative path in focused tests/tools.
    basename = value.replace('\\', '/').rsplit('/', 1)[-1]
    return _APP_LOCAL_UCRT.fullmatch(basename) is not None


def exclude_app_local_ucrt(entries: Iterable[_TocEntry]) -> list[_TocEntry]:
    """Filter the reviewed UCRT/API-set set from an Analysis binary TOC.

    A PyInstaller binary TOC entry stores its bundle destination as the first
    tuple value and ``BINARY`` as its third value.  Invalid entries, other
    types, and new UCRT contracts are left untouched so the final Store-profile
    gate rejects them instead of silently concealing a changed TOC shape.
    """
    retained = []
    for entry in entries:
        try:
            destination = entry[0]  # type: ignore[index]
            typecode = entry[2]  # type: ignore[index]
        except (IndexError, KeyError, TypeError):
            retained.append(entry)
            continue
        basename = (
            destination.replace('\\', '/').rsplit('/', 1)[-1].casefold()
            if isinstance(destination, str) else '')
        if typecode != 'BINARY' or basename not in REVIEWED_PYINSTALLER_UCRT:
            retained.append(entry)
    return retained
