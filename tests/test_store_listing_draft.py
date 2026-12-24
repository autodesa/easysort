# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import re
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
LISTING_PATH = PROJECT_ROOT / 'docs' / 'STORE_LISTING_DRAFT.md'


class StoreListingDraftTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = LISTING_PATH.read_text(encoding='utf-8')

    def test_all_locales_and_release_disclosures_are_present(self):
        for value in (
                '## English (default Store language)',
                '## 日本語',
                '## 简体中文',
                '127.0.0.1:11434',
                'GPL-3.0-or-later',
                'HEIC/HEIF',
                'Ollama',
                'SHA-256'):
            with self.subTest(value=value):
                self.assertIn(value, self.text)

    def test_reviewed_placeholder_inventory_is_complete(self):
        placeholders = set(re.findall(r'\{\{[A-Z_]+\}\}', self.text))
        self.assertEqual(placeholders, {
            '{{PUBLIC_SOURCE_URL}}',
            '{{THIRD_PARTY_SOURCE_URL}}',
            '{{PRIVACY_POLICY_URL}}',
            '{{STORE_EULA_URL}}',
            '{{PRIVATE_SUPPORT_URL}}',
            '{{PRIVATE_SUPPORT_EMAIL}}',
            '{{PUBLISHER_WEBSITE_URL}}',
        })

    def test_listing_does_not_use_known_unqualified_network_claims(self):
        for value in (
                'never connects to the Internet',
                'does not use the Internet',
                '一切インターネットへ接続しません',
                'インターネットを一切使用しません',
                '绝不连接互联网',
                '完全不使用互联网'):
            with self.subTest(value=value):
                self.assertNotIn(value, self.text)
        self.assertNotIn('github.com/autodesa/easysort/issues', self.text)
        self.assertNotIn(
            'github.com/autodesa/sort_photos_ai/issues', self.text)

    def test_project_documents_link_to_listing_draft(self):
        for filename in (
                'README.md', 'README.ja.md', 'README.zh-CN.md',
                'STORE_RELEASE_CHECKLIST.md'):
            with self.subTest(filename=filename):
                text = (PROJECT_ROOT / filename).read_text(encoding='utf-8')
                self.assertIn('docs/STORE_LISTING_DRAFT.md', text)


if __name__ == '__main__':
    unittest.main()
