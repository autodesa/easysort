# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import os
import unittest
from pathlib import Path
from unittest import mock
from xml.etree import ElementTree

from tools import store_runtime_policy


PROJECT_ROOT = Path(__file__).resolve().parents[1]


class StoreRuntimePolicyTests(unittest.TestCase):
    def test_only_ucrt_and_api_set_families_are_filtered(self):
        entries = [
            ('api-ms-win-core-file-l1-1-0.dll', 'core', 'BINARY'),
            ('nested/API-MS-WIN-CRT-STRING-L1-1-0.DLL', 'crt', 'BINARY'),
            ('ucrtbase.dll', 'ucrt', 'BINARY'),
            ('vcruntime140.dll', 'vc', 'BINARY'),
            ('msvcp140.dll', 'cpp', 'BINARY'),
            ('api-ms-win-security-base-l1-1-0.dll', 'security', 'BINARY'),
            ('not-api-ms-win-core-file-l1-1-0.dll', 'other', 'BINARY'),
            ('api-ms-win-core-new-l1-1-0.dll', 'new', 'BINARY'),
            ('ucrtbase.dll', 'data', 'DATA'),
        ]

        result = store_runtime_policy.exclude_app_local_ucrt(entries)

        self.assertEqual(result, entries[3:])

    def test_reviewed_removal_inventory_is_the_exact_ci_set(self):
        self.assertEqual(len(store_runtime_policy.REVIEWED_PYINSTALLER_UCRT), 44)
        self.assertIn(
            'api-ms-win-core-kernel32-legacy-l1-1-1.dll',
            store_runtime_policy.REVIEWED_PYINSTALLER_UCRT)
        self.assertIn(
            'api-ms-win-crt-private-l1-1-0.dll',
            store_runtime_policy.REVIEWED_PYINSTALLER_UCRT)
        self.assertIn('ucrtbase.dll',
                      store_runtime_policy.REVIEWED_PYINSTALLER_UCRT)

    def test_changed_or_malformed_toc_entries_are_not_silently_removed(self):
        entries = [(), None, {'destination': 'ucrtbase.dll'}]

        self.assertEqual(
            store_runtime_policy.exclude_app_local_ucrt(entries), entries)

    def test_predicate_requires_an_exact_dll_basename(self):
        self.assertTrue(store_runtime_policy.is_app_local_ucrt(
            r'_internal\api-ms-win-core-file-l1-1-0.dll'))
        self.assertTrue(store_runtime_policy.is_app_local_ucrt(
            '_internal/ucrtbase.dll'))
        self.assertFalse(store_runtime_policy.is_app_local_ucrt(
            'ucrtbase.dll.backup'))
        self.assertFalse(store_runtime_policy.is_app_local_ucrt(
            'api-ms-win-core.dll'))


class StoreSpecTests(unittest.TestCase):
    def test_store_manifest_requires_windows_with_system_ucrt(self):
        manifest = ElementTree.parse(
            PROJECT_ROOT / 'packaging' / 'msix' / 'AppxManifest.template.xml')
        namespace = {
            'f': 'http://schemas.microsoft.com/appx/manifest/foundation/windows10',
        }
        family = manifest.getroot().find(
            'f:Dependencies/f:TargetDeviceFamily', namespace)

        self.assertIsNotNone(family)
        self.assertEqual(family.get('Name'), 'Windows.Desktop')
        minimum = tuple(int(part) for part in family.get('MinVersion').split('.'))
        self.assertGreaterEqual(minimum, (10, 0, 19041, 0))

    def _execute_spec(
            self, filename: str, profile: str | None) -> list[list[tuple]]:
        analyses = []
        merged = []

        class FakeAnalysis:
            def __init__(self, *_args, **_kwargs):
                self.binaries = [
                    ('api-ms-win-core-file-l1-1-0.dll', 'core', 'BINARY'),
                    ('api-ms-win-crt-string-l1-1-0.dll', 'crt', 'BINARY'),
                    ('ucrtbase.dll', 'ucrt', 'BINARY'),
                    ('vcruntime140.dll', 'vc', 'BINARY'),
                ]
                self.datas = []
                self.pure = []
                self.scripts = []
                analyses.append(self)

        def merge(*values):
            merged.extend([list(item[0].binaries) for item in values])

        namespace = {
            'SPECPATH': str(PROJECT_ROOT),
            'Analysis': FakeAnalysis,
            'MERGE': merge,
            'PYZ': lambda *_args, **_kwargs: object(),
            'EXE': lambda *_args, **_kwargs: object(),
            'COLLECT': lambda *_args, **_kwargs: object(),
        }
        environment = dict(os.environ)
        if profile is None:
            environment.pop('EASYSORT_BUILD_PROFILE', None)
        else:
            environment['EASYSORT_BUILD_PROFILE'] = profile
        path = PROJECT_ROOT / filename
        with mock.patch.dict(os.environ, environment, clear=True):
            exec(compile(path.read_text(encoding='utf-8'), str(path), 'exec'),
                 namespace, namespace)
        self.assertEqual(len(analyses), 2)
        self.assertEqual(len(merged), 2)
        return merged

    def test_store_spec_filters_both_analyses_before_merge(self):
        merged = self._execute_spec('EasySortStore.spec', 'store-no-heif')

        for binaries in merged:
            self.assertEqual(
                [entry[0] for entry in binaries], ['vcruntime140.dll'])

    def test_standard_spec_keeps_app_local_ucrt_compatibility_files(self):
        merged = self._execute_spec('EasySort.spec', None)

        for binaries in merged:
            self.assertEqual(len(binaries), 4)


if __name__ == '__main__':
    unittest.main()
