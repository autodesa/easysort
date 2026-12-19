# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import tempfile
import unittest
from pathlib import Path
from unittest import mock

import sort_photos_ai_v2 as app


class LegacyMediaPromptTests(unittest.TestCase):
    def test_saved_media_document_trees_can_select_new_subjects_without_rewriting(self):
        cases = (('en', 'Documents', 'Salary & Income'), ('ja', '文書', '給料・収入'),
                 ('zh-CN', '文档', '工资与收入'))
        for language, root, salary in cases:
            for trees, classify in ((app.LEGACY_MEDIA_CATEGORY_TREE_V15, app.classify),
                                    (app.LEGACY_VIDEO_CATEGORY_TREE_V15, app.classify_video),
                                    (app.LEGACY_VIDEO_CATEGORY_TREE_V8, app.classify_video)):
                with self.subTest(language=language, roots=list(trees[language])):
                    saved = trees[language]
                    with mock.patch.object(app, 'query', return_value={'category': root, 'subcategory': salary}) as query:
                        self.assertEqual(classify(None, 'vision', Path('payslip'), saved, language),
                                         [(root, salary)])
                    _, listing = query.call_args.args[2].split('\n\n')
                    self.assertIn(f'{root}/{salary}', listing.splitlines())
                    self.assertNotIn(salary, saved[root])

    def test_flat_photo_tree_omits_examples_for_missing_topics(self):
        examples = {
            'en': ('the closest listed path', 'A message about stocks', 'hotel reservations',
                   'determined from the cover', 'Classify contracts under Contracts'),
            'ja': ('一覧で最も適した分類', '株の話題のメッセージ', '宿泊予約',
                   '表紙から内容が判断できない本', '契約書は「契約書類」'),
            'zh-CN': ('列表中最相符的分类', '讨论股票的消息', '酒店预订',
                      '从封面无法判断内容的书', '合同在“合同文件”'),
        }
        for language, (*absent, supported) in examples.items():
            with self.subTest(language=language):
                saved = {base: {app.UNCATEGORIZED[language]: {}}
                         for base in app.LEGACY_MEDIA_CATEGORIES[language]}
                rules, _ = app.media_classification_prompt(language, saved).split('\n\n')
                for phrase in absent:
                    self.assertNotIn(phrase, rules)
                self.assertIn(supported, rules)

    def test_legacy_documents_root_does_not_substitute_for_missing_travel(self):
        for build, old, current in (
                (app.media_classification_prompt, app.LEGACY_MEDIA_CATEGORY_TREE_V10, app.MEDIA_CATEGORY_TREE),
                (app.video_classification_prompt, app.LEGACY_VIDEO_CATEGORY_TREE_V10, app.VIDEO_CATEGORY_TREE)):
            for language, example in (('en', 'hotel reservations'), ('ja', '宿泊予約'), ('zh-CN', '酒店预订')):
                with self.subTest(language=language, prompt=build.__name__):
                    self.assertNotIn(example, build(language, old[language]))
                    self.assertIn(example, build(language, current[language]))

    def test_shallow_video_tree_omits_unavailable_study_field(self):
        cases = [('en', 'learning books of any subject', 'for dating advice'),
                 ('ja', '科目を問わず学習本', '恋愛相談の記事'),
                 ('zh-CN', '任何科目的学习用书', '恋爱建议')]
        for version in (app.LEGACY_VIDEO_CATEGORY_TREE_V8, app.LEGACY_VIDEO_CATEGORY_TREE_V9):
            for language, study, field in cases:
                with self.subTest(language=language, roots=list(version[language])):
                    rules, _ = app.video_classification_prompt(language, version[language]).split('\n\n')
                    self.assertIn(study, rules)
                    self.assertNotIn(field, rules)

    def test_saved_sports_equipment_tree_loads_and_new_selections_use_goods_paths(self):
        cases = {
            'en': ('Objects & Products', 'Objects', 'Sports Equipment', 'Entertainment',
                   'Cultural Entertainment Goods'),
            'ja': ('物・商品', '物', 'スポーツ用品', 'エンタメ', '文化系エンタメ用品'),
            'zh-CN': ('物品与商品', '物品', '体育用品', '娱乐', '文化类娱乐用品'),
        }
        for language, (photo, video, old, entertainment, cultural) in cases.items():
            for root, config, trees, load, classify in (
                    (photo, app.PHOTO_CONFIG_NAME, app.LEGACY_MEDIA_CATEGORY_TREE_V14, app.load_taxonomy,
                     app.classify),
                    (video, app.VIDEO_CONFIG_NAME, app.LEGACY_VIDEO_CATEGORY_TREE_V14, app.load_video_taxonomy,
                     app.classify_video)):
                with self.subTest(language=language, root=root), tempfile.TemporaryDirectory() as tmp:
                    dest = Path(tmp)
                    app.write_category_config(dest / config, {'folder_language': language, 'tree': trees[language]})
                    saved, _ = load(dest, folder_language=language)
                    self.assertIn(old, saved[root])
                    response = {'category': root, 'subcategory': entertainment, 'subsubcategory': cultural}
                    with mock.patch.object(app, 'query', return_value=response) as query:
                        paths = classify(None, 'vision', Path('game-box'), saved, language)
                    self.assertEqual(paths, [(root, entertainment, cultural)])
                    _, listing = query.call_args.args[2].split('\n\n')
                    self.assertIn('/'.join(paths[0]), listing.splitlines())
                    self.assertNotIn(f'{root}/{old}', listing.splitlines())
                    self.assertIn(old, saved[root])

    def test_flat_photo_config_keeps_custom_sports_equipment_subcategory(self):
        saved = {base: ['Uncategorized'] for base in app.LEGACY_MEDIA_CATEGORIES_12['en']}
        saved['Objects & Products'].append('Sports Equipment')
        response = {'category': 'Objects & Products', 'subcategory': 'Sports Equipment'}
        with mock.patch.object(app, 'query', return_value=response) as query:
            paths = app.classify(None, 'vision', Path('racket.jpg'), saved, 'en')
        self.assertEqual(paths, [('Objects & Products', 'Sports Equipment')])
        rules, listing = query.call_args.args[2].split('\n\n')
        self.assertIn('Objects & Products/Sports Equipment', rules)
        self.assertIn('Objects & Products/Sports Equipment', listing.splitlines())
        self.assertNotIn('Athletic Entertainment Goods', listing)

    def test_legacy_video_cooking_is_readable_but_excluded_from_both_selections(self):
        cases = [('en', 'Cooking', 'Objects', 'Food'), ('ja', '料理', '物', '食べ物'),
                 ('zh-CN', '烹饪', '物品', '食物')]
        for language, cooking, objects, food in cases:
            with self.subTest(language=language), tempfile.TemporaryDirectory() as tmp:
                dest = Path(tmp)
                app.write_category_config(dest / app.VIDEO_CONFIG_NAME, {
                    'folder_language': language, 'tree': app.LEGACY_VIDEO_CATEGORY_TREE_V8[language],
                })
                saved, _ = app.load_video_taxonomy(dest, folder_language=language)
                prompt = app.video_classification_prompt(language, saved)
                rules, listing = prompt.split('\n\n')
                self.assertIn(f'{objects}/{food}', rules)
                self.assertIn(f'{objects}/{food}', listing.splitlines())
                self.assertNotIn(f'{cooking}/{app.UNCATEGORIZED[language]}', listing.splitlines())

                with mock.patch.object(app, 'query', return_value={
                        'category': objects, 'subcategory': food, 'second_category': cooking}) as query:
                    args = (None, 'vision', Path('cooking.mp4'), saved, language)
                    self.assertEqual(app.classify_video(*args), [(objects, food)])
                    _, _, sent_prompt, _, schema = query.call_args.args
                    self.assertEqual(sent_prompt, prompt)
                    for field in ('category', 'second_category'):
                        self.assertNotIn(cooking, schema['properties'][field]['enum'])
                    query.return_value = {'category': cooking}
                    with self.assertRaisesRegex(ValueError, 'category'):
                        app.classify_video(*args)
                self.assertIn(cooking, saved)
