# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

"""Runtime adjustments used only inside the packaged executables."""

import os
import sys
from pathlib import Path


if getattr(sys, 'frozen', False):
    bundle_root = Path(getattr(sys, '_MEIPASS', Path(sys.executable).parent))
    executable_dir = Path(sys.executable).resolve().parent
    ca_candidates = (
        bundle_root / 'certifi' / 'cacert.pem',
        bundle_root.parent / 'certifi' / 'cacert.pem',
        executable_dir / '_internal' / 'certifi' / 'cacert.pem',
        executable_dir / 'certifi' / 'cacert.pem',
    )
    try:
        import certifi
        certifi_ca_file = Path(certifi.where())
    except (ImportError, OSError, TypeError, ValueError):
        certifi_ca_file = None
    bundled_ca_file = next((
        candidate for candidate in (certifi_ca_file, *ca_candidates)
        if candidate is not None and candidate.is_file()), None)
    if bundled_ca_file is not None:
        # Avoid depending on a developer Python installation's certificate path.
        os.environ['SSL_CERT_FILE'] = str(bundled_ca_file)
        os.environ.pop('REQUESTS_CA_BUNDLE', None)
