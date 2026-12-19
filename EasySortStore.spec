# -*- mode: python ; coding: utf-8 -*-
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

"""Build EasySort without HEIC/HEIF native libraries for Microsoft Store."""

import os
from pathlib import Path


os.environ['EASYSORT_BUILD_PROFILE'] = 'store-no-heif'
standard_spec = Path(SPECPATH) / 'EasySort.spec'
exec(compile(
    standard_spec.read_text(encoding='utf-8'),
    str(standard_spec), 'exec'), globals(), globals())
