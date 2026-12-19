# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import os
import subprocess
import sys
import unittest

import build_profile


class BuildProfileTests(unittest.TestCase):
    def test_default_and_store_profiles_are_explicit(self):
        self.assertEqual(build_profile.select_build_profile({}), 'standard')
        self.assertEqual(
            build_profile.select_build_profile({
                build_profile.BUILD_PROFILE_ENV: 'store-no-heif',
            }),
            'store-no-heif')

    def test_unknown_profile_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, 'Unsupported'):
            build_profile.select_build_profile({
                build_profile.BUILD_PROFILE_ENV: 'typo',
            })

    def test_store_profile_import_excludes_heif_extensions(self):
        environment = dict(os.environ)
        environment[build_profile.BUILD_PROFILE_ENV] = 'store-no-heif'
        command = [
            sys.executable, '-c',
            'import json, sort_photos_ai_v2 as app; '
            'print(json.dumps({'
            '"profile": app.BUILD_PROFILE, '
            '"heif": app.HEIF_ENABLED, '
            '"images": sorted(app.IMAGES)}))',
        ]

        completed = subprocess.run(
            command, check=False, shell=False, capture_output=True, text=True,
            encoding='utf-8', env=environment)

        self.assertEqual(completed.returncode, 0, completed.stderr)
        result = json.loads(completed.stdout)
        self.assertEqual(result['profile'], 'store-no-heif')
        self.assertFalse(result['heif'])
        self.assertNotIn('.heic', result['images'])
        self.assertNotIn('.heif', result['images'])


if __name__ == '__main__':
    unittest.main()
