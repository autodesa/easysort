# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import copy
import hashlib
import io
import json
import lzma
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from tools import ffmpeg_relink
from tools import ffmpeg_toolchain_archive as archive_tool


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ar_member(name: str, data: bytes) -> bytes:
    header = (
        f'{name}/'.ljust(16)
        + '0'.ljust(12)
        + '0'.ljust(6)
        + '0'.ljust(6)
        + '100644'.ljust(8)
        + str(len(data)).ljust(10)
        + '`\n').encode('ascii')
    return header + data + (b'\n' if len(data) % 2 else b'')


def minimal_deb(copyright_data: bytes) -> bytes:
    control_buffer = io.BytesIO()
    with tarfile.open(fileobj=control_buffer, mode='w:gz') as stream:
        data = b'Package: test-package\nVersion: 1\nArchitecture: amd64\n'
        info = tarfile.TarInfo('./control')
        info.size = len(data)
        stream.addfile(info, io.BytesIO(data))
    data_buffer = io.BytesIO()
    with tarfile.open(fileobj=data_buffer, mode='w:gz') as stream:
        info = tarfile.TarInfo(
            './usr/share/doc/test-package/copyright')
        info.size = len(copyright_data)
        stream.addfile(info, io.BytesIO(copyright_data))
    return (
        b'!<arch>\n'
        + ar_member('debian-binary', b'2.0\n')
        + ar_member('control.tar.gz', control_buffer.getvalue())
        + ar_member('data.tar.gz', data_buffer.getvalue()))


class SourceDownloadTests(unittest.TestCase):
    def setUp(self):
        self.script = (
            archive_tool.PROJECT_ROOT / 'tools'
            / 'collect_ffmpeg_toolchain_archive.sh').read_text(
                encoding='utf-8')
        start = '  source_map=/output/metadata/source-packages.tsv\n'
        end = '  cat "$source_map_fragments"/*.tsv > "$source_map"\n'
        self.assertIn(start, self.script)
        self.assertIn(end, self.script)
        self.block = self.script[self.script.index(start):self.script.index(end)]

    def test_collector_waits_for_recorded_worker_pids(self):
        self.assertNotIn('wait -n', self.script)
        self.assertIn('worker_pids=()', self.block)
        self.assertIn('worker_pids+=("$!")', self.block)
        self.assertIn('local pid="${worker_pids[0]}" status=0', self.block)
        self.assertIn('wait "$pid" || status=$?', self.block)
        self.assertNotRegex(self.block, r'(?m)^\s*wait\s*$')
        self.assertIn('if [[ $status -ne 0 ]]; then', self.block)
        self.assertIn('exit "$status"', self.block)

    def _simulate_source_downloads(self, failing_spec):
        prelude = '''
          shopt -s nullglob
          tab="\t"
          source_specs="$PWD/specs.tsv"
          EASYSORT_DOWNLOAD_JOBS=6
          failing_spec="$1"
          apt-get() {
            local spec="${!#}"
            if [[ "$spec" == "$failing_spec" ]]; then
              return 3
            fi
            : > "${spec/=/_}.dsc"
            sleep 0.01
            return 0
          }
        '''
        with tempfile.TemporaryDirectory(dir='/tmp') as temporary:
            root = Path(temporary)
            (root / 'metadata').mkdir()
            (root / 'sources').mkdir()
            (root / 'specs.tsv').write_text(
                ''.join(f'pkg{i}\t1\n' for i in range(1, 191)),
                encoding='utf-8')
            block = self.block.replace('/output', temporary)

            # Give the collector a clean fixed path without deleting prior data.
            fragments = Path('/tmp/easysort-source-map')
            previous = root / 'previous'
            restore = fragments.exists() or fragments.is_symlink()
            if restore:
                fragments.rename(previous)
            try:
                result = subprocess.run(
                    ['bash', '-euc', prelude + block, 'bash', failing_spec],
                    cwd=root, capture_output=True, text=True, check=False)
                return result, len(list(fragments.glob('*.tsv')))
            finally:
                if fragments.exists():
                    fragments.rename(root / 'fragments')
                if restore:
                    previous.rename(fragments)

    @unittest.skipUnless(os.name != 'nt' and shutil.which('bash'),
                         'requires Bash on a non-Windows platform')
    def test_parallel_source_downloads(self):
        with self.subTest(case='all succeed'):
            result, count = self._simulate_source_downloads('')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(count, 190)
        with self.subTest(case='worker 100 fails'):
            result, _ = self._simulate_source_downloads('pkg100=1')
            self.assertEqual(result.returncode, 3, result.stderr)


class OfflineArchiveTests(unittest.TestCase):
    def test_collector_uses_the_pinned_signature_trust_boundary(self):
        script = (
            archive_tool.PROJECT_ROOT / 'tools'
            / 'collect_ffmpeg_toolchain_archive.sh').read_text(
                encoding='utf-8')
        self.assertIn('gpgv --status-fd 1', script)
        self.assertIn('sha256sum "$retained_inrelease"', script)
        self.assertIn('EASYSORT_SNAPSHOT_KEYRING_SHA256', script)
        self.assertIn('EASYSORT_SNAPSHOT_FINGERPRINTS', script)
        self.assertIn('Unreviewed Ubuntu signing fingerprint', script)
        self.assertIn('InRelease differs from the reviewed trust anchor', script)

    def _fixture(self, root: Path) -> tuple[Path, Path]:
        archive = root / 'archive'
        archive.mkdir()
        profile = copy.deepcopy(ffmpeg_relink.load_profile())
        environment = profile['build_environment']
        inventory = (
            'package-meta:test-package=amd64|test-source|1\n'
            'package:test-package=1\n')
        environment['reviewed_packages'] = {'test-package': '1'}
        environment['reviewed_tools'] = {'test-tool': '1'}
        environment['package_inventory_file'] = (
            'tests/fixtures/ffmpeg_toolchain_packages.txt')
        environment['package_inventory_count'] = 1
        environment['package_archive_policy'][
            'expected_source_package_count'] = 1
        environment['package_inventory_sha256'] = digest(
            inventory.encode('utf-8'))
        snapshot = environment['apt_snapshot']
        signing_fingerprint = snapshot['accepted_signing_fingerprints'][0]

        def write(relative: str, data: bytes) -> Path:
            path = archive / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            return path

        license_data = b'GPL test notice\n'
        deb = write(
            'debs/test-package_1_amd64.deb', minimal_deb(license_data))
        license_file = write('licenses/test-package.copyright', license_data)
        dsc = write(
            'sources/0001-test-source/test-source_1.dsc',
            b'Format: 3.0 (quilt)\nSource: test-source\nVersion: 1\n')
        source_tar = write(
            'sources/0001-test-source/test-source_1.tar.xz',
            b'exact source bytes')
        write(
            archive_tool.BINARY_MAP.as_posix(),
            (f'test-package\t1\tamd64\ttest-source\t1\t'
             f'debs/{deb.name}\tlicenses/{license_file.name}\t'
             'test-package\tusr/share/doc/test-package/copyright\t'
             'install ok installed\n').encode('utf-8'))
        write(
            archive_tool.SOURCE_MAP.as_posix(),
            b'test-source\t1\tsources/0001-test-source\n')
        report = '\n'.join([
            ffmpeg_relink.TOOLCHAIN_REPORT_HEADER,
            f'platform={environment["platform"]}',
            f'dpkg_architecture={environment["dpkg_architecture"]}',
            f'kernel_machine={environment["kernel_machine"]}',
            f'base_image_reference={environment["base_image"]["reference"]}',
            f'container_image_id={"sha256:" + "4" * 64}',
            f'network_mode={environment["network_policy"]["toolchain_report"]}',
            f'inventory_scope={environment["inventory_scope"]}',
            'tool:test-tool=1',
            'package-meta:test-package=amd64|test-source|1',
            'package:test-package=1',
            '',
        ])
        write(archive_tool.TOOLCHAIN_REPORT.as_posix(), report.encode('utf-8'))
        write(
            archive_tool.SIGNATURE_MAP.as_posix(),
            ''.join(
                f'{suite}\t{signing_fingerprint}\n'
                for suite in snapshot['suites']).encode('utf-8'))
        keyring = write(
            'repository-metadata/ubuntu-archive-keyring.gpg',
            b'test keyring trust anchor')
        snapshot['keyring_sha256'] = archive_tool.sha256_file(keyring)
        write(
            'repository-metadata/ubuntu.sources',
            archive_tool._expected_ubuntu_sources(profile))

        inrelease_records = []
        for suite in snapshot['suites']:
            checksums = []
            for component in snapshot['components']:
                if suite == 'noble' and component == 'main':
                    package_text = (
                        'Package: test-package\n'
                        'Version: 1\n'
                        'Source: test-source (1)\n'
                        'Architecture: amd64\n'
                        'Filename: pool/main/t/test/test-package_1_amd64.deb\n'
                        f'Size: {deb.stat().st_size}\n'
                        f'SHA256: {archive_tool.sha256_file(deb)}\n\n')
                    source_text = (
                        'Package: test-source\n'
                        'Version: 1\n'
                        'Directory: pool/main/t/test-source\n'
                        'Checksums-Sha256:\n'
                        f' {archive_tool.sha256_file(dsc)} '
                        f'{dsc.stat().st_size} {dsc.name}\n'
                        f' {archive_tool.sha256_file(source_tar)} '
                        f'{source_tar.stat().st_size} {source_tar.name}\n\n')
                else:
                    package_text = ''
                    source_text = ''
                for kind, filename, text in (
                        ('binary-amd64', 'Packages.xz', package_text),
                        ('source', 'Sources.xz', source_text)):
                    relative = (
                        f'repository-metadata/indexes/{suite}/{component}/'
                        f'{kind}/{filename}')
                    path = write(
                        relative, lzma.compress(text.encode('utf-8')))
                    repository_relative = f'{component}/{kind}/{filename}'
                    checksums.append(
                        (repository_relative, path.stat().st_size,
                         archive_tool.sha256_file(path)))
            inrelease_text = (
                '-----BEGIN PGP SIGNED MESSAGE-----\n'
                'Hash: SHA256\n\n'
                f'Suite: {suite}\n'
                'SHA256:\n'
                + ''.join(
                    f' {checksum} {size} {relative}\n'
                    for relative, size, checksum in checksums)
                + '-----BEGIN PGP SIGNATURE-----\n'
                  'test fixture signature\n'
                  '-----END PGP SIGNATURE-----\n')
            path = write(
                f'repository-metadata/{suite}_InRelease',
                inrelease_text.encode('utf-8'))
            inrelease_records.append({
                'suite': suite,
                'filename': path.name,
                'size': path.stat().st_size,
                'sha256': archive_tool.sha256_file(path),
            })
        snapshot['inrelease'] = inrelease_records

        profile_path = root / 'profile.json'
        profile_path.write_text(json.dumps(profile), encoding='utf-8')

        roles = {
            archive_tool.BINARY_MAP.as_posix(): 'binary-package-map',
            archive_tool.SOURCE_MAP.as_posix(): 'source-package-map',
            archive_tool.TOOLCHAIN_REPORT.as_posix(): 'toolchain-report',
            archive_tool.SIGNATURE_MAP.as_posix(): 'signature-verification',
            'debs/test-package_1_amd64.deb': 'binary-deb',
            'licenses/test-package.copyright': 'binary-license',
        }
        files = []
        for path in sorted(archive.rglob('*')):
            if not path.is_file():
                continue
            relative = path.relative_to(archive).as_posix()
            if relative.startswith('sources/'):
                role = 'source-package-file'
            elif relative.endswith(('/Packages.xz', '/Sources.xz')):
                role = 'repository-index'
            elif relative.endswith('ubuntu-archive-keyring.gpg'):
                role = 'archive-keyring'
            elif relative.startswith('repository-metadata/'):
                role = 'repository-metadata'
            else:
                role = roles[relative]
            files.append({
                'path': relative,
                'role': role,
                'sha256': archive_tool.sha256_file(path),
                'size': path.stat().st_size,
            })
        manifest = {
            'schema_version': 1,
            'id': archive_tool.ARCHIVE_ID,
            'status': 'complete-and-offline-verifiable',
            'profile_id': profile['id'],
            'profile_sha256': archive_tool.sha256_file(profile_path),
            'container_image_id': 'sha256:' + '4' * 64,
            'snapshot': snapshot,
            'package_inventory_count': 1,
            'package_inventory_sha256': digest(inventory.encode('utf-8')),
            'binary_packages': [{
                'architecture': 'amd64',
                'deb_path': 'debs/test-package_1_amd64.deb',
                'deb_sha256': archive_tool.sha256_file(deb),
                'deb_size': deb.stat().st_size,
                'license_path': 'licenses/test-package.copyright',
                'license_owner_package': 'test-package',
                'license_member': 'usr/share/doc/test-package/copyright',
                'license_sha256': archive_tool.sha256_file(license_file),
                'license_size': license_file.stat().st_size,
                'package': 'test-package',
                'source_package': 'test-source',
                'source_version': '1',
                'version': '1',
            }],
            'source_packages': [{
                'files': [{
                    'path': path.relative_to(archive).as_posix(),
                    'sha256': archive_tool.sha256_file(path),
                    'size': path.stat().st_size,
                } for path in (dsc, source_tar)],
                'package': 'test-source',
                'version': '1',
            }],
            'files': files,
        }
        manifest['payload_tree_sha256'] = \
            archive_tool._payload_tree_sha256(files)
        (archive / archive_tool.MANIFEST_NAME).write_text(
            json.dumps(manifest), encoding='utf-8')
        return archive, profile_path

    def _rewrite_record(self, archive: Path, relative: str) -> dict:
        manifest_path = archive / archive_tool.MANIFEST_NAME
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        path = archive / relative
        record = next(
            item for item in manifest['files'] if item['path'] == relative)
        record['size'] = path.stat().st_size
        record['sha256'] = archive_tool.sha256_file(path)
        manifest['payload_tree_sha256'] = \
            archive_tool._payload_tree_sha256(manifest['files'])
        manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
        return manifest

    def test_complete_archive_verifies_without_network(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive, profile = self._fixture(Path(temporary))
            value = archive_tool.verify_archive(
                archive, profile_path=profile,
                expected_container_image_id='sha256:' + '4' * 64)
            self.assertEqual(value['package_inventory_count'], 1)

    def test_payload_tree_root_is_recomputed(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive, profile = self._fixture(Path(temporary))
            manifest_path = archive / archive_tool.MANIFEST_NAME
            manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
            manifest['payload_tree_sha256'] = '0' * 64
            manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
            with self.assertRaisesRegex(
                    archive_tool.ToolchainArchiveError,
                    'payload-tree root'):
                archive_tool.verify_archive(archive, profile_path=profile)

    def test_remanifested_deb_is_rejected_by_signed_package_index(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive, profile = self._fixture(Path(temporary))
            relative = 'debs/test-package_1_amd64.deb'
            license_relative = 'licenses/test-package.copyright'
            replacement_license = b'remanifested copyright\n'
            (archive / relative).write_bytes(
                minimal_deb(replacement_license))
            (archive / license_relative).write_bytes(replacement_license)
            manifest = self._rewrite_record(archive, relative)
            manifest = self._rewrite_record(archive, license_relative)
            package = manifest['binary_packages'][0]
            package['deb_size'] = (archive / relative).stat().st_size
            package['deb_sha256'] = archive_tool.sha256_file(
                archive / relative)
            package['license_size'] = (
                archive / license_relative).stat().st_size
            package['license_sha256'] = archive_tool.sha256_file(
                archive / license_relative)
            (archive / archive_tool.MANIFEST_NAME).write_text(
                json.dumps(manifest), encoding='utf-8')
            with self.assertRaisesRegex(
                    archive_tool.ToolchainArchiveError,
                    'differs from signed Ubuntu index'):
                archive_tool.verify_archive(archive, profile_path=profile)

    def test_remanifested_index_is_rejected_by_pinned_inrelease(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive, profile = self._fixture(Path(temporary))
            relative = (
                'repository-metadata/indexes/noble/main/'
                'binary-amd64/Packages.xz')
            (archive / relative).write_bytes(lzma.compress(b'changed\n'))
            self._rewrite_record(archive, relative)
            with self.assertRaisesRegex(
                    archive_tool.ToolchainArchiveError,
                    'does not match signed InRelease'):
                archive_tool.verify_archive(archive, profile_path=profile)

    def test_remanifested_source_configuration_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive, profile = self._fixture(Path(temporary))
            relative = 'repository-metadata/ubuntu.sources'
            (archive / relative).write_text(
                'Types: deb\nURIs: https://example.invalid/\n',
                encoding='utf-8')
            self._rewrite_record(archive, relative)
            with self.assertRaisesRegex(
                    archive_tool.ToolchainArchiveError,
                    'source configuration differs'):
                archive_tool.verify_archive(archive, profile_path=profile)

    def test_remanifested_license_is_rejected_by_signed_deb_member(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive, profile = self._fixture(Path(temporary))
            relative = 'licenses/test-package.copyright'
            (archive / relative).write_bytes(b'false license notice\n')
            manifest = self._rewrite_record(archive, relative)
            package = manifest['binary_packages'][0]
            package['license_size'] = (archive / relative).stat().st_size
            package['license_sha256'] = archive_tool.sha256_file(
                archive / relative)
            (archive / archive_tool.MANIFEST_NAME).write_text(
                json.dumps(manifest), encoding='utf-8')
            with self.assertRaisesRegex(
                    archive_tool.ToolchainArchiveError,
                    'differs from signed .deb member'):
                archive_tool.verify_archive(archive, profile_path=profile)

    def test_remanifested_source_is_rejected_by_signed_source_index(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive, profile = self._fixture(Path(temporary))
            relative = (
                'sources/0001-test-source/test-source_1.tar.xz')
            path = archive / relative
            path.write_bytes(b'remanifested source bytes')
            manifest = self._rewrite_record(archive, relative)
            member = next(
                item for item in manifest['source_packages'][0]['files']
                if item['path'] == relative)
            member['size'] = path.stat().st_size
            member['sha256'] = archive_tool.sha256_file(path)
            (archive / archive_tool.MANIFEST_NAME).write_text(
                json.dumps(manifest), encoding='utf-8')
            with self.assertRaisesRegex(
                    archive_tool.ToolchainArchiveError,
                    'differs from signed Ubuntu index'):
                archive_tool.verify_archive(archive, profile_path=profile)

    def test_untrusted_signature_evidence_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive, profile = self._fixture(Path(temporary))
            relative = archive_tool.SIGNATURE_MAP.as_posix()
            path = archive / relative
            path.write_text(
                ''.join(
                    f'{suite}\t{"0" * 40}\n'
                    for suite in (
                        'noble', 'noble-updates', 'noble-backports',
                        'noble-security')),
                encoding='utf-8')
            self._rewrite_record(archive, relative)
            with self.assertRaisesRegex(
                    archive_tool.ToolchainArchiveError,
                    'signature evidence'):
                archive_tool.verify_archive(archive, profile_path=profile)

    def test_remanifested_package_map_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive, profile = self._fixture(Path(temporary))
            relative = archive_tool.BINARY_MAP.as_posix()
            path = archive / relative
            path.write_text(
                path.read_text(encoding='utf-8').replace(
                    'install ok installed', 'not really installed'),
                encoding='utf-8')
            self._rewrite_record(archive, relative)
            with self.assertRaisesRegex(
                    archive_tool.ToolchainArchiveError,
                    'map does not match'):
                archive_tool.verify_archive(archive, profile_path=profile)

    def test_extra_file_and_symlink_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive, profile = self._fixture(Path(temporary))
            (archive / 'extra.txt').write_text('extra', encoding='utf-8')
            with self.assertRaisesRegex(
                    archive_tool.ToolchainArchiveError,
                    'missing, extra, or renamed'):
                archive_tool.verify_archive(archive, profile_path=profile)
            (archive / 'extra.txt').unlink()
            (archive / 'empty-extra').mkdir()
            with self.assertRaisesRegex(
                    archive_tool.ToolchainArchiveError,
                    'missing or extra directories'):
                archive_tool.verify_archive(archive, profile_path=profile)
            (archive / 'empty-extra').rmdir()
            (archive / 'unsafe-link').symlink_to(
                archive / archive_tool.MANIFEST_NAME)
            with self.assertRaisesRegex(
                    archive_tool.ToolchainArchiveError, 'Link/reparse'):
                archive_tool.verify_archive(archive, profile_path=profile)

    def test_remanifested_extra_repository_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive, profile = self._fixture(Path(temporary))
            extra = archive / 'repository-metadata' / 'untrusted.txt'
            extra.write_bytes(b'untrusted extra metadata')
            manifest_path = archive / archive_tool.MANIFEST_NAME
            manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
            manifest['files'].append({
                'path': extra.relative_to(archive).as_posix(),
                'role': 'repository-metadata',
                'sha256': archive_tool.sha256_file(extra),
                'size': extra.stat().st_size,
            })
            manifest['payload_tree_sha256'] = \
                archive_tool._payload_tree_sha256(manifest['files'])
            manifest_path.write_text(json.dumps(manifest), encoding='utf-8')
            with self.assertRaisesRegex(
                    archive_tool.ToolchainArchiveError,
                    'repository metadata set'):
                archive_tool.verify_archive(archive, profile_path=profile)


if __name__ == '__main__':
    unittest.main()
