# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

"""Pin the codec-reduced Microsoft Store profile before application imports."""

import os


# Overwrite, rather than setdefault, so the signed Store package cannot be made
# to import a library that was intentionally excluded at build time.
os.environ['EASYSORT_BUILD_PROFILE'] = 'store-no-heif'
