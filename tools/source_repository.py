#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate GitHub source locations and normalize the local build's origin."""

import re
import sys


def github_repository_path(url: str) -> str:
    """Return the case-preserving owner/repo from a GitHub HTTPS URL."""
    url = url.removesuffix('/').removesuffix('.git')
    match = re.fullmatch(
        r'https://github\.com/([a-z0-9_-]+)/([a-z0-9._-]+)', url,
        flags=re.ASCII | re.IGNORECASE)
    if not match or match[2] in ('.', '..') or match[2].endswith('.git'):
        raise ValueError('Expected https://github.com/<owner>/<repo>.')
    return f'{match[1]}/{match[2]}'


def github_origin_url(origin: str) -> str:
    """Convert an SSH or HTTPS GitHub origin to the BUILD-INFO base URL."""
    ssh_prefix = 'git@github.com:'
    if origin.startswith(ssh_prefix):
        origin = 'https://github.com/' + origin.removeprefix(ssh_prefix)
    return 'https://github.com/' + github_repository_path(origin)


if __name__ == '__main__':
    try:
        print(github_origin_url(sys.stdin.read().rstrip('\r\n')))
    except ValueError:
        sys.exit('A GitHub SSH or HTTPS origin is required to identify the source.')
