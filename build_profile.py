# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

"""Select immutable runtime capabilities for an EasySort build.

The Microsoft Store profile deliberately omits pillow-heif and its bundled
HEVC libraries.  A PyInstaller runtime hook sets the profile before either the
GUI or worker imports this module.
"""

from __future__ import annotations

import os
from collections.abc import Mapping


BUILD_PROFILE_ENV = 'EASYSORT_BUILD_PROFILE'
STANDARD_PROFILE = 'standard'
STORE_NO_HEIF_PROFILE = 'store-no-heif'
KNOWN_BUILD_PROFILES = frozenset({STANDARD_PROFILE, STORE_NO_HEIF_PROFILE})


def select_build_profile(
        environment: Mapping[str, str] | None = None) -> str:
    """Return a validated build profile from *environment*."""
    values = os.environ if environment is None else environment
    profile = values.get(BUILD_PROFILE_ENV, STANDARD_PROFILE).strip()
    if profile not in KNOWN_BUILD_PROFILES:
        raise RuntimeError(
            f'Unsupported EasySort build profile: {profile!r}')
    return profile


BUILD_PROFILE = select_build_profile()
HEIF_ENABLED = BUILD_PROFILE == STANDARD_PROFILE
