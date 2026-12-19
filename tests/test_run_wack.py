# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tools import run_wack


class ReportTests(unittest.TestCase):
    def test_report_requires_explicit_pass(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / 'report.xml'
            report.write_text(
                '<REPORT OVERALL_RESULT="PASS"/>', encoding='utf-8')
            self.assertTrue(run_wack.report_passed(report))
            report.write_text(
                '<REPORT OVERALL_RESULT="FAIL"/>', encoding='utf-8')
            self.assertFalse(run_wack.report_passed(report))

    def test_unrelated_xml_is_not_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / 'report.xml'
            report.write_text('<REPORT/>', encoding='utf-8')
            self.assertFalse(run_wack.report_passed(report))

    def test_conflicting_overall_results_and_text_spoof_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / 'report.xml'
            report.write_text(
                '<REPORT OVERALL_RESULT="PASS">'
                '<OVERALL_RESULT>FAIL</OVERALL_RESULT></REPORT>',
                encoding='utf-8')
            self.assertFalse(run_wack.report_passed(report))
            report.write_text(
                '<REPORT><TEXT>OVERALL_RESULT="PASS"</TEXT></REPORT>',
                encoding='utf-8')
            self.assertFalse(run_wack.report_passed(report))


class InvocationTests(unittest.TestCase):
    def test_wack_uses_fixed_argv_and_validates_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            package = root / 'EasySort-signed.msix'
            package.write_bytes(b'signed package')
            report = root / 'wack-report.xml'
            appcert = root / 'appcert.exe'
            appcert.write_bytes(b'exe')

            def fake_run(command, **kwargs):
                self.assertEqual(command[:2], [str(appcert), 'test'])
                self.assertFalse(kwargs['shell'])
                self.assertFalse(kwargs['check'])
                report.write_text(
                    '<REPORT OVERALL_RESULT="PASS"/>', encoding='utf-8')
                return mock.Mock(returncode=0)

            with mock.patch.object(
                    run_wack.subprocess, 'run', side_effect=fake_run):
                self.assertEqual(
                    run_wack.run_wack(package, report, appcert), report)
            evidence = report.with_suffix(report.suffix + '.evidence.json')
            value = json.loads(evidence.read_text(encoding='utf-8'))
            self.assertEqual(value['status'], 'wack-passed')
            self.assertEqual(
                value['package']['sha256'], run_wack.sha256_file(package))
            self.assertEqual(
                value['report']['sha256'], run_wack.sha256_file(report))

    def test_nonzero_exit_is_never_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            package = root / 'EasySort-signed.msix'
            package.write_bytes(b'signed package')
            report = root / 'wack-report.xml'
            with (mock.patch.object(
                      run_wack.subprocess, 'run',
                      return_value=mock.Mock(returncode=1)),
                  self.assertRaises(run_wack.WackError)):
                run_wack.run_wack(package, report, root / 'appcert.exe')

    def test_existing_report_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            package = root / 'EasySort-signed.msix'
            package.write_bytes(b'signed package')
            report = root / 'wack-report.xml'
            report.write_text('keep', encoding='utf-8')
            with self.assertRaisesRegex(run_wack.WackError, 'overwrite'):
                run_wack.run_wack(package, report, root / 'appcert.exe')

    def test_package_change_during_wack_never_creates_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            package = root / 'EasySort-signed.msix'
            package.write_bytes(b'signed package')
            report = root / 'wack-report.xml'
            evidence = report.with_suffix(report.suffix + '.evidence.json')

            def fake_run(_command, **_kwargs):
                package.write_bytes(b'changed signed package')
                report.write_text(
                    '<REPORT OVERALL_RESULT="PASS"/>', encoding='utf-8')
                return mock.Mock(returncode=0)

            with (mock.patch.object(
                      run_wack.subprocess, 'run', side_effect=fake_run),
                  self.assertRaisesRegex(run_wack.WackError, 'changed')):
                run_wack.run_wack(package, report, root / 'appcert.exe')

            self.assertFalse(evidence.exists())


if __name__ == '__main__':
    unittest.main()
