#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the Windows App Certification Kit without handling signing secrets."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from xml.etree import ElementTree


class WackError(RuntimeError):
    """The certification kit is missing or did not certify the package."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _atomic_json(path: Path, value: dict) -> None:
    path = path.absolute()
    if path.exists() or path.is_symlink():
        raise WackError(f'Refusing to overwrite WACK evidence: {path}')
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f'.{path.name}.', suffix='.tmp', dir=path.parent)
        temporary = Path(temporary_name)
        try:
            with os.fdopen(
                    descriptor, 'w', encoding='utf-8', newline='\n') as stream:
                json.dump(
                    value, stream, ensure_ascii=False, indent=2, sort_keys=True)
                stream.write('\n')
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
    except OSError as exc:
        raise WackError(f'Could not write WACK evidence: {path}') from exc


def find_appcert(explicit: Path | None) -> Path:
    if explicit is not None:
        requested = explicit.absolute()
        if (not requested.is_file() or requested.is_symlink()):
            raise WackError(f'appcert.exe was not found or is unsafe: {requested}')
        return requested.resolve()
    discovered = shutil.which('appcert.exe')
    if discovered:
        return Path(discovered).resolve()
    candidates: list[Path] = []
    for variable in ('ProgramFiles(x86)', 'ProgramFiles'):
        value = os.environ.get(variable)
        if not value:
            continue
        candidates.append(
            Path(value) / 'Windows Kits' / '10' / 'App Certification Kit'
            / 'appcert.exe')
    for candidate in candidates:
        if candidate.is_file() and not candidate.is_symlink():
            return candidate.resolve()
    raise WackError(
        'Windows App Certification Kit was not found. Install the Windows '
        'SDK App Certification Kit feature on the Windows validation runner.')


def report_passed(path: Path) -> bool:
    try:
        tree = ElementTree.parse(path)
    except (OSError, ElementTree.ParseError) as exc:
        raise WackError(f'WACK report is missing or invalid XML: {path}') from exc
    values: list[str] = []
    for element in tree.iter():
        for name, value in element.attrib.items():
            local_name = name.rsplit('}', 1)[-1].upper()
            if local_name == 'OVERALL_RESULT':
                values.append(value.strip().upper())
        local_tag = str(element.tag).rsplit('}', 1)[-1].upper()
        if local_tag == 'OVERALL_RESULT':
            values.append((element.text or '').strip().upper())
    # Never accept a PASS located only in unrelated text, nor accept an early
    # PASS while another overall result in the same report says FAIL.
    return bool(values) and all(value == 'PASS' for value in values)


def run_wack(
        package: Path, report: Path, appcert: Path, *,
        evidence: Path | None = None) -> Path:
    package = package.absolute()
    report = report.absolute()
    if (not package.is_file() or package.is_symlink()
            or package.suffix.casefold() not in ('.msix', '.msixbundle')):
        raise WackError(f'Signed MSIX package is missing or unsafe: {package}')
    if report.suffix.casefold() != '.xml':
        raise WackError('WACK report must use the .xml extension.')
    if report.exists() or report.is_symlink():
        raise WackError(f'Refusing to overwrite WACK report: {report}')
    evidence = (
        evidence.absolute() if evidence is not None
        else report.with_suffix(report.suffix + '.evidence.json'))
    if evidence == package or evidence == report:
        raise WackError('WACK evidence must use a separate path.')
    if evidence.exists() or evidence.is_symlink():
        raise WackError(f'Refusing to overwrite WACK evidence: {evidence}')
    report.parent.mkdir(parents=True, exist_ok=True)
    package_digest = sha256_file(package)
    package_size = package.stat().st_size
    command = [
        str(appcert), 'test',
        '-appxpackagepath', str(package),
        '-reportoutputpath', str(report),
    ]
    try:
        completed = subprocess.run(command, check=False, shell=False)
    except OSError as exc:
        raise WackError(f'Could not start appcert.exe: {exc}') from exc
    if completed.returncode:
        raise WackError(
            'Windows App Certification Kit failed with exit code '
            f'{completed.returncode}. Review {report}.')
    if not report.is_file() or report.is_symlink() or not report_passed(report):
        raise WackError(
            f'Windows App Certification Kit did not report PASS: {report}')
    if (package.stat().st_size != package_size
            or sha256_file(package) != package_digest):
        raise WackError(
            'The signed package changed while Windows App Certification Kit '
            'was testing it.')
    _atomic_json(evidence, {
        'schema_version': 1,
        'status': 'wack-passed',
        'package': {
            'name': package.name,
            'sha256': package_digest,
            'size': package_size,
        },
        'report': {
            'name': report.name,
            'sha256': sha256_file(report),
            'size': report.stat().st_size,
        },
    })
    return report


def parse_args(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        description='Locate or run the Windows App Certification Kit')
    subparsers = parser.add_subparsers(dest='command', required=True)
    locate = subparsers.add_parser('locate')
    locate.add_argument('--appcert', type=Path)
    test = subparsers.add_parser('test')
    test.add_argument('package', type=Path)
    test.add_argument('--report', type=Path, required=True)
    test.add_argument(
        '--evidence', type=Path,
        help='WACK evidence JSON (defaults beside the XML report)')
    test.add_argument('--appcert', type=Path)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        appcert = find_appcert(args.appcert)
        if args.command == 'locate':
            print(f'Windows App Certification Kit: {appcert}')
            return 0
        report = run_wack(
            args.package, args.report, appcert, evidence=args.evidence)
    except WackError as exc:
        print(f'WACK validation failed: {exc}', file=sys.stderr)
        return 1
    print(f'Windows App Certification Kit reported PASS: {report}')
    evidence = (
        args.evidence.absolute() if args.evidence is not None
        else report.with_suffix(report.suffix + '.evidence.json'))
    print(f'WACK evidence: {evidence}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
