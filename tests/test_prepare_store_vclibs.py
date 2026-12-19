# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock
from xml.etree import ElementTree

from tools import prepare_store_vclibs as vclibs


def synthetic_pe(*, imported_dll=None, imported_symbols=(), exports=()):
    """Build the smallest PE64 layout needed by the release parser tests."""
    data = bytearray(0x1200)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3C, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<H', data, 0x84, 0x8664)
    struct.pack_into('<H', data, 0x86, 1)
    struct.pack_into('<H', data, 0x94, 240)
    optional = 0x98
    struct.pack_into('<H', data, optional, 0x20B)
    struct.pack_into('<I', data, optional + 108, 16)
    section = optional + 240
    data[section:section + 8] = b'.rdata\0\0'
    struct.pack_into('<IIII', data, section + 8, 0x1000, 0x1000, 0x1000, 0x200)

    def raw(rva):
        return 0x200 + rva - 0x1000

    if imported_dll is not None:
        struct.pack_into('<II', data, optional + 112 + 8, 0x1000, 40)
        struct.pack_into('<IIIII', data, raw(0x1000), 0x1100, 0, 0, 0x1080, 0x1180)
        encoded = imported_dll.encode('ascii') + b'\0'
        data[raw(0x1080):raw(0x1080) + len(encoded)] = encoded
        for index, symbol in enumerate(imported_symbols):
            struct.pack_into('<Q', data, raw(0x1100) + index * 8, 0x1200 + index * 0x80)
            value = b'\0\0' + symbol.encode('ascii') + b'\0'
            offset = raw(0x1200 + index * 0x80)
            data[offset:offset + len(value)] = value
    if exports:
        struct.pack_into('<II', data, optional + 112, 0x1400, 0x200)
        export = raw(0x1400)
        struct.pack_into('<I', data, export + 24, len(exports))
        struct.pack_into('<I', data, export + 32, 0x1460)
        for index, symbol in enumerate(exports):
            rva = 0x1500 + index * 0x80
            struct.pack_into('<I', data, raw(0x1460) + index * 4, rva)
            encoded = symbol.encode('ascii') + b'\0'
            data[raw(rva):raw(rva) + len(encoded)] = encoded
    return bytes(data)


def fixture_policy(root: Path, runtime: bytes, symbols: list[str]) -> Path:
    value = json.loads(vclibs.DEFAULT_POLICY.read_text(encoding='utf-8'))
    runtime_policy = value['numpy_distribution']['bundled_runtime']
    runtime_policy['sha256'] = hashlib.sha256(runtime).hexdigest()
    runtime_policy['size'] = len(runtime)
    value['store_framework']['reviewed_required_exports'] = sorted(symbols)
    path = root / 'policy.json'
    path.write_text(json.dumps(value), encoding='utf-8')
    return path


def framework_evidence(policy_path: Path) -> dict:
    policy = json.loads(policy_path.read_text(encoding='utf-8'))
    framework = policy['store_framework']
    reference = framework['reference_appx']
    return {
        'filename': reference['filename'],
        'sha256': reference['sha256'],
        'size': reference['size'],
        'identity': {
            'name': framework['name'],
            'publisher': framework['publisher'],
            'version': reference['identity_version'],
            'architecture': 'x64',
        },
        'msvcp140_sha256': reference['msvcp140_sha256'],
        'msvcp140_size': reference['msvcp140_size'],
        'reviewed_exports': sorted(framework['reviewed_required_exports']),
    }


class PolicyTests(unittest.TestCase):
    def test_runtime_minimum_matches_the_pinned_reference_version(self):
        framework = vclibs.load_policy()['store_framework']
        self.assertEqual(
            framework['min_version'],
            framework['reference_appx']['identity_version'])

    def test_checked_in_runtime_terms_match_policy(self):
        policy = vclibs.load_policy()
        entry = policy['numpy_distribution']['bundled_runtime']
        path = vclibs.PROJECT_ROOT / entry['license_file']

        self.assertEqual(path.stat().st_size, entry['license_size'])
        self.assertEqual(vclibs.sha256_file(path), entry['license_sha256'])
        self.assertFalse(
            policy['microsoft_redistributable_evidence']
            ['downstream_redistribution_permission_confirmed'])

    def test_rtools_pkgbuild_and_artifacts_are_exactly_pinned(self):
        value = vclibs.load_policy()['rtools_build_provenance']
        self.assertEqual(
            value['recipe']['pkgbuild_sha256'],
            '388dcdcbaac1236f6665b60bd6f68620133e3bdf9d369bdec1ac80234dbf9538')
        self.assertRegex(value['recipe']['commit'], r'^[0-9a-f]{40}$')
        self.assertRegex(value['recipe']['tree'], r'^[0-9a-f]{40}$')
        for entry in (
                value['chocolatey_package'], value['installer'],
                *value['gcc_packages']):
            self.assertRegex(entry['sha256'], r'^[0-9a-f]{64}$')
            self.assertGreater(entry['size'], 0)
            self.assertTrue(entry['url'].startswith('https://'))


class PeTests(unittest.TestCase):
    def test_imports_and_exports_are_read_without_platform_tools(self):
        symbol = '?example@@YAXXZ'
        source = synthetic_pe(
            imported_dll='msvcp140-hash.dll', imported_symbols=[symbol])
        target = synthetic_pe(exports=[symbol])

        self.assertEqual(vclibs.pe_imports(source)[0]['name'], 'msvcp140-hash.dll')
        self.assertEqual(vclibs.pe_imports(source)[0]['symbols'], [symbol])
        self.assertEqual(vclibs.pe_exports(target), {symbol})

    def test_truncated_and_non_pe_files_are_rejected(self):
        self.assertFalse(vclibs.is_pe(b'not a PE'))
        with self.assertRaises(vclibs.VCLibsError):
            vclibs.pe_imports(b'MZ' + b'\0' * 62)


class TransformTests(unittest.TestCase):
    def test_patch_removes_private_runtime_and_binds_final_hashes(self):
        old_name = 'msvcp140-a4c2229bdc2a2a630acdc095b4d86008.dll'
        symbols = ['?_Xlength_error@std@@YAXPEBD@Z']
        runtime = b'reviewed NumPy runtime bytes'
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = root / 'bundle'
            bundle.mkdir()
            importer = bundle / 'numpy-extension.pyd'
            importer.write_bytes(synthetic_pe(
                imported_dll=old_name, imported_symbols=symbols))
            private_runtime = bundle / old_name
            private_runtime.write_bytes(runtime)
            policy_path = fixture_policy(root, runtime, symbols)
            evidence = bundle / vclibs.EVIDENCE_NAME
            wheel_value = {
                'lock_filename': 'lock', 'lock_sha256': '1' * 64,
                'wheel_filename': 'numpy.whl', 'wheel_sha256': '2' * 64,
                'wheel_member': f'numpy.libs/{old_name}',
                'runtime_sha256': hashlib.sha256(runtime).hexdigest(),
                'runtime_size': len(runtime),
            }

            with (mock.patch.object(
                    vclibs, 'verify_framework',
                    return_value=framework_evidence(policy_path)),
                  mock.patch.object(
                    vclibs, '_numpy_runtime_from_wheelhouse',
                    return_value=(runtime, wheel_value))):
                result = vclibs.patch_bundle(
                    bundle, root / 'lock', root / 'wheelhouse',
                    root / 'framework.appx', evidence, policy_path)

            self.assertFalse(private_runtime.exists())
            self.assertEqual(len(result['patched_files']), 1)
            self.assertTrue(result['patched_files'][0]['replacement_offsets'])
            imports = vclibs.pe_imports(importer.read_bytes())
            self.assertEqual(imports[0]['name'], 'msvcp140.dll')
            vclibs.verify_bundle(bundle, evidence, policy_path)

            importer.write_bytes(importer.read_bytes() + b'tampered')
            with self.assertRaisesRegex(
                    vclibs.VCLibsError, 'changed after transform'):
                vclibs.verify_bundle(bundle, evidence, policy_path)

    def test_evidence_cannot_change_source_or_framework_provenance(self):
        old_name = 'msvcp140-a4c2229bdc2a2a630acdc095b4d86008.dll'
        symbol = '?_Xlength_error@std@@YAXPEBD@Z'
        runtime = b'reviewed NumPy runtime bytes'
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = root / 'bundle'
            bundle.mkdir()
            (bundle / 'numpy-extension.pyd').write_bytes(synthetic_pe(
                imported_dll=old_name, imported_symbols=[symbol]))
            (bundle / old_name).write_bytes(runtime)
            policy_path = fixture_policy(root, runtime, [symbol])
            evidence_path = bundle / vclibs.EVIDENCE_NAME
            wheel_value = {
                'lock_filename': 'lock', 'lock_sha256': '1' * 64,
                'wheel_filename': 'numpy.whl', 'wheel_sha256': '2' * 64,
                'wheel_member': f'numpy.libs/{old_name}',
                'runtime_sha256': hashlib.sha256(runtime).hexdigest(),
                'runtime_size': len(runtime),
            }
            with (mock.patch.object(
                    vclibs, 'verify_framework',
                    return_value=framework_evidence(policy_path)),
                  mock.patch.object(
                    vclibs, '_numpy_runtime_from_wheelhouse',
                    return_value=(runtime, wheel_value))):
                vclibs.patch_bundle(
                    bundle, root / 'lock', root / 'wheelhouse',
                    root / 'framework.appx', evidence_path, policy_path)

            evidence = json.loads(evidence_path.read_text(encoding='utf-8'))
            evidence['source_wheel']['wheel_sha256'] = 'not-a-hash'
            evidence_path.write_text(json.dumps(evidence), encoding='utf-8')
            with self.assertRaisesRegex(
                    vclibs.VCLibsError, 'source wheel evidence'):
                vclibs.verify_bundle(bundle, evidence_path, policy_path)

    def test_unreviewed_import_symbol_fails_closed(self):
        old_name = 'msvcp140-a4c2229bdc2a2a630acdc095b4d86008.dll'
        runtime = b'runtime'
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            bundle = root / 'bundle'
            bundle.mkdir()
            (bundle / 'extension.pyd').write_bytes(synthetic_pe(
                imported_dll=old_name, imported_symbols=['new-symbol']))
            (bundle / old_name).write_bytes(runtime)
            policy_path = fixture_policy(root, runtime, ['reviewed-symbol'])
            with (mock.patch.object(
                    vclibs, 'verify_framework', return_value={}),
                  mock.patch.object(
                    vclibs, '_numpy_runtime_from_wheelhouse',
                    return_value=(runtime, {})),
                  self.assertRaisesRegex(
                    vclibs.VCLibsError, 'requires explicit review')):
                vclibs.patch_bundle(
                    bundle, root / 'lock', root / 'wheels',
                    root / 'framework', bundle / vclibs.EVIDENCE_NAME,
                    policy_path)


class FrameworkTests(unittest.TestCase):
    def test_framework_identity_and_exports_are_verified(self):
        symbol = '?reviewed@@YAXXZ'
        runtime = synthetic_pe(exports=[symbol])
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            policy = json.loads(vclibs.DEFAULT_POLICY.read_text(encoding='utf-8'))
            policy['store_framework']['reviewed_required_exports'] = [symbol]
            entry = policy['store_framework']['reference_appx']
            entry['identity_version'] = '14.0.1.0'
            entry['msvcp140_sha256'] = hashlib.sha256(runtime).hexdigest()
            entry['msvcp140_size'] = len(runtime)
            appx = root / entry['filename']
            package = ElementTree.Element('Package', xmlns=APPX_NAMESPACE['f'])
            ElementTree.SubElement(package, 'Identity', {
                'Name': policy['store_framework']['name'],
                'Publisher': policy['store_framework']['publisher'],
                'ProcessorArchitecture': 'x64',
                'Version': entry['identity_version'],
            })
            with zipfile.ZipFile(appx, 'w') as archive:
                archive.writestr(
                    'AppxManifest.xml', ElementTree.tostring(
                        package, encoding='utf-8', xml_declaration=True))
                archive.writestr('msvcp140.dll', runtime)
            entry['sha256'] = vclibs.sha256_file(appx)
            entry['size'] = appx.stat().st_size
            value = vclibs.verify_framework(appx, policy)

            self.assertEqual(value['reviewed_exports'], [symbol])


APPX_NAMESPACE = {
    'f': 'http://schemas.microsoft.com/appx/manifest/foundation/windows10',
}


if __name__ == '__main__':
    unittest.main()
