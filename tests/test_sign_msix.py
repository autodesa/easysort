# SPDX-FileCopyrightText: 2026 autodesa
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import json
import re
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest import mock

from tools import build_msix
from tools import sign_msix


UNSIGNED_CONTENT_TYPES = f'''<?xml version="1.0" encoding="utf-8"?>
<Types xmlns="{sign_msix.CONTENT_TYPES_NAMESPACE}">
  <Default Extension="xml" ContentType="application/xml" />
  <Override PartName="/AppxBlockMap.xml"
    ContentType="application/vnd.ms-appx.blockmap+xml" />
</Types>
'''.encode()

SIGNED_CONTENT_TYPES = f'''<?xml version="1.0" encoding="UTF-8"?>
<ct:Types xmlns:ct="{sign_msix.CONTENT_TYPES_NAMESPACE}">
 <ct:Default ContentType="application/xml" Extension="xml"/>
 <ct:Override ContentType="application/vnd.ms-appx.blockmap+xml"
  PartName="/AppxBlockMap.xml"/>
 <ct:Override ContentType="application/vnd.ms-appx.signature"
  PartName="/AppxSignature.p7x"/>
 <ct:Override PartName="/AppxMetadata/CodeIntegrity.cat"
  ContentType="application/vnd.ms-pkiseccat"/>
</ct:Types>'''.encode()
DEFAULT_SIGNING_NAME = object()


def content_types_xml(*children: str, namespace: str | None = None) -> bytes:
    namespace = namespace or sign_msix.CONTENT_TYPES_NAMESPACE
    return (
        f'<Types xmlns="{namespace}">' + ''.join(children) + '</Types>'
    ).encode()


BASE_DEFAULT = '<Default Extension="xml" ContentType="application/xml"/>'
BASE_BLOCK_MAP = (
    '<Override PartName="/AppxBlockMap.xml" '
    'ContentType="application/vnd.ms-appx.blockmap+xml"/>')
SIGNATURE_OVERRIDE = (
    '<Override PartName="/AppxSignature.p7x" '
    'ContentType="application/vnd.ms-appx.signature"/>')
CATALOG_OVERRIDE = (
    '<Override PartName="/AppxMetadata/CodeIntegrity.cat" '
    'ContentType="application/vnd.ms-pkiseccat"/>')


def content_types_record(data: bytes) -> dict:
    return {
        'data': data,
        'size': len(data),
        'sha256': hashlib.sha256(data).hexdigest(),
    }


def apply_test_signature(
        package: Path, *, signature_name=DEFAULT_SIGNING_NAME,
        catalog_name=DEFAULT_SIGNING_NAME,
        content_types: bytes = SIGNED_CONTENT_TYPES,
        changed_members: dict[str, bytes] | None = None) -> None:
    if signature_name is DEFAULT_SIGNING_NAME:
        signature_name = sign_msix.SIGNATURE_NAME
    if catalog_name is DEFAULT_SIGNING_NAME:
        catalog_name = sign_msix.CODE_INTEGRITY_CATALOG_NAME
    changed_members = changed_members or {}
    temporary = package.with_name(f'{package.name}.signing-tmp')
    with (
            zipfile.ZipFile(package) as source,
            zipfile.ZipFile(temporary, 'w') as destination):
        for info in source.infolist():
            data = source.read(info)
            if info.filename == sign_msix.CONTENT_TYPES_NAME:
                data = content_types
            data = changed_members.get(info.filename, data)
            destination.writestr(info, data)
        if signature_name:
            destination.writestr(signature_name, b'signature')
        if catalog_name:
            destination.writestr(catalog_name, b'catalog')
    temporary.replace(package)


def create_unsigned_package(
        root: Path, *, release_ready: bool = True,
        development_identity: bool = False,
        placeholder_assets: bool = False) -> tuple[Path, Path]:
    staging = root / 'staging'
    assets = staging / 'Assets'
    assets.mkdir(parents=True)
    identity_name = (
        'EasySort.DevelopmentCandidate'
        if development_identity else 'autodesa.EasySort')
    publisher = (
        'CN=EasySort Development Candidate'
        if development_identity else 'CN=autodesa')
    manifest = build_msix.render_manifest(
        build_msix.DEFAULT_TEMPLATE,
        identity_name=identity_name,
        publisher=publisher,
        version='1.2.3.0',
        display_name=(
            'EasySort Development Candidate'
            if development_identity else 'EasySort'),
        publisher_display_name='autodesa',
        description=(
            'Development candidate'
            if development_identity else 'Local file organization'))
    (staging / 'AppxManifest.xml').write_text(
        manifest, encoding='utf-8', newline='\n')
    (staging / 'BUILD-INFO.txt').write_text(
        'Public-Release-Ready: false - external authorization required\n'
        'Automated-Release-Content-Verified: '
        + ('true\n' if release_ready else 'false - development only\n'),
        encoding='utf-8')
    for name, dimensions in build_msix.ASSET_SIZES.items():
        path = assets / name
        build_msix.write_placeholder_png(path, *dimensions)
        if not placeholder_assets:
            width, height = dimensions
            pixel = bytes((0xB2, 0x3A, 0x48, 0xFF))
            rows = b''.join(b'\0' + pixel * width for _ in range(height))
            header = (
                width.to_bytes(4, 'big') + height.to_bytes(4, 'big')
                + bytes((8, 6, 0, 0, 0)))
            path.write_bytes(
                build_msix.PNG_SIGNATURE
                + build_msix._png_chunk(b'IHDR', header)
                + build_msix._png_chunk(b'IDAT', zlib.compress(rows, level=9))
                + build_msix._png_chunk(b'IEND', b''))
    package = root / 'EasySort-unsigned.msix'
    with zipfile.ZipFile(package, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(staging.rglob('*')):
            if path.is_file():
                archive.write(path, path.relative_to(staging).as_posix())
        archive.writestr(sign_msix.CONTENT_TYPES_NAME, UNSIGNED_CONTENT_TYPES)
        archive.writestr('AppxBlockMap.xml', '<BlockMap/>')
    evidence = package.with_suffix(package.suffix + '.roundtrip.json')
    identity = {
        'Name': identity_name,
        'Publisher': publisher,
        'Version': '1.2.3.0',
        'ProcessorArchitecture': 'x64',
    }
    evidence.write_text(json.dumps({
        'schema_version': 1,
        'unsigned': True,
        'strict_release_gates': True,
        'msix': package.name,
        'msix_sha256': sign_msix.sha256_file(package),
        'msix_size': package.stat().st_size,
        'identity': identity,
    }), encoding='utf-8')
    return package, evidence


def successful_signtool(output: Path):
    def fake_run(command, **_kwargs):
        if 'sign' in command:
            apply_test_signature(output)
        return mock.Mock(returncode=0)
    return fake_run


class ValidationTests(unittest.TestCase):
    def test_opc_file_name_encoding_matches_makeappx(self):
        self.assertEqual(
            sign_msix.encode_opc_file_name(
                'Third-Party Sources/manifest.json'),
            'Third-Party%20Sources/manifest.json')
        self.assertEqual(
            sign_msix.encode_opc_file_name('a!é\\b%20'),
            'a%21%C3%A9/b%2520')

    def test_thumbprint_is_normalized(self):
        value = 'ab cd ' + '12' * 18
        self.assertEqual(
            sign_msix.validate_thumbprint(value),
            ('ABCD' + '12' * 18))

    def test_invalid_thumbprint_and_timestamp_are_rejected(self):
        with self.assertRaises(sign_msix.SigningError):
            sign_msix.validate_thumbprint('not-a-thumbprint')
        with self.assertRaises(sign_msix.SigningError):
            sign_msix.validate_timestamp_url('file:///secret')


class StrictInputTests(unittest.TestCase):
    def test_zip_inventory_requires_canonical_opc_encoding(self):
        cases = (
            'Third-Party Sources/manifest.json',
            'unnecessary%54encoding.txt',
            'lowercase%2bescape.txt',
            'encoded%2Fslash.txt',
            'encoded%2E%2E/traversal.txt',
            'invalid%FFutf8.txt',
            'trailing%20/name%20',
        )
        for number, name in enumerate(cases):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                package = Path(tmp) / f'opc-{number}.msix'
                with zipfile.ZipFile(package, 'w') as archive:
                    archive.writestr(name, b'payload')
                with self.assertRaises(sign_msix.SigningError):
                    sign_msix._safe_zip_inventory(package, signed=False)

        with tempfile.TemporaryDirectory() as temporary:
            package = Path(temporary) / 'canonical.msix'
            encoded = 'Third-Party%20Sources/manifest.json'
            with zipfile.ZipFile(package, 'w') as archive:
                archive.writestr(encoded, b'payload')
                archive.writestr(
                    sign_msix.CONTENT_TYPES_NAME, UNSIGNED_CONTENT_TYPES)
            inventory = sign_msix._safe_zip_inventory(package, signed=False)
            self.assertIn(encoded, inventory)
            self.assertIn(sign_msix.CONTENT_TYPES_NAME, inventory)

    def test_strict_package_binds_content_identity_and_release_gate(self):
        with tempfile.TemporaryDirectory() as temporary:
            package, evidence = create_unsigned_package(Path(temporary))
            with mock.patch.object(
                    sign_msix.build_msix, 'verify_input_tree') as verify:
                value = sign_msix.verify_strict_unsigned_package(
                    package, evidence)
            verify.assert_called_once()
            self.assertEqual(value['sha256'], sign_msix.sha256_file(package))
            self.assertEqual(value['identity']['Name'], 'autodesa.EasySort')
            self.assertEqual(len(value['assets']), len(build_msix.ASSET_SIZES))

    def test_forged_or_non_strict_roundtrip_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            package, evidence = create_unsigned_package(Path(temporary))
            value = json.loads(evidence.read_text(encoding='utf-8'))
            value['strict_release_gates'] = False
            evidence.write_text(json.dumps(value), encoding='utf-8')
            with self.assertRaisesRegex(
                    sign_msix.SigningError, 'strict roundtrip'):
                sign_msix.verify_strict_unsigned_package(package, evidence)

            value['strict_release_gates'] = True
            value['msix_sha256'] = '0' * 64
            evidence.write_text(json.dumps(value), encoding='utf-8')
            with self.assertRaisesRegex(
                    sign_msix.SigningError, 'strict roundtrip'):
                sign_msix.verify_strict_unsigned_package(package, evidence)

    def test_development_build_identity_and_assets_are_rejected(self):
        cases = (
            {'release_ready': False},
            {'development_identity': True},
            {'placeholder_assets': True},
        )
        for options in cases:
            with self.subTest(options=options), tempfile.TemporaryDirectory() as tmp:
                package, evidence = create_unsigned_package(
                    Path(tmp), **options)
                with self.assertRaises(sign_msix.SigningError):
                    sign_msix.verify_strict_unsigned_package(package, evidence)

    def test_tampered_package_is_not_accepted_by_old_sidecar(self):
        with tempfile.TemporaryDirectory() as temporary:
            package, evidence = create_unsigned_package(Path(temporary))
            with zipfile.ZipFile(package, 'a') as archive:
                archive.writestr('unexpected.txt', 'changed')
            with self.assertRaisesRegex(
                    sign_msix.SigningError, 'strict roundtrip'):
                sign_msix.verify_strict_unsigned_package(package, evidence)

    def test_windows_unsafe_zip_member_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            package = Path(temporary) / 'unsafe.msix'
            with zipfile.ZipFile(package, 'w') as archive:
                archive.writestr('Assets/logo.png:stream', b'payload')
            with self.assertRaisesRegex(
                    sign_msix.SigningError, 'Windows-unsafe'):
                sign_msix._safe_zip_inventory(package, signed=False)

    def test_noncanonical_zip_path_aliases_are_rejected(self):
        aliases = (
            'AppxMetadata//CodeIntegrity.cat',
            'AppxMetadata/./CodeIntegrity.cat',
            './AppxMetadata/CodeIntegrity.cat',
            '.',
            './',
        )
        for number, name in enumerate(aliases):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                package = Path(tmp) / f'alias-{number}.msix'
                with zipfile.ZipFile(package, 'w') as archive:
                    archive.writestr(name, b'aliased')
                with self.assertRaisesRegex(
                        sign_msix.SigningError,
                        'unsafe path|non-canonical path alias'):
                    sign_msix._safe_zip_inventory(package, signed=False)

    def test_unsigned_package_cannot_preseed_signing_footprints(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in (
                    sign_msix.SIGNATURE_NAME,
                    sign_msix.CODE_INTEGRITY_CATALOG_NAME):
                with self.subTest(name=name):
                    package = root / f'{Path(name).name}.msix'
                    with zipfile.ZipFile(package, 'w') as archive:
                        archive.writestr(name, b'preseeded')
                    with self.assertRaisesRegex(
                            sign_msix.SigningError, 'Unsigned MSIX'):
                        sign_msix._safe_zip_inventory(package, signed=False)

    def test_signed_derivation_rejects_changed_payload(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            unsigned, _evidence = create_unsigned_package(root)
            signed = root / 'EasySort-signed.msix'
            signed.write_bytes(unsigned.read_bytes())
            apply_test_signature(signed)
            result = sign_msix.verify_signed_derivation(unsigned, signed)
            self.assertGreater(result['unchanged_file_count'], 1)
            self.assertEqual(result['transformed_file_count'], 1)
            self.assertEqual(
                result['code_integrity_catalog_path'],
                sign_msix.CODE_INTEGRITY_CATALOG_NAME)
            self.assertEqual(
                result['content_types_transform']['added_overrides'],
                list(sign_msix.SIGNING_CONTENT_TYPE_OVERRIDES))

            changed = root / 'EasySort-changed-signed.msix'
            with zipfile.ZipFile(changed, 'w') as archive:
                archive.writestr('AppxManifest.xml', '<changed/>')
                archive.writestr(sign_msix.SIGNATURE_NAME, b'signature')
                archive.writestr(
                    sign_msix.CODE_INTEGRITY_CATALOG_NAME, b'catalog')
            with self.assertRaisesRegex(
                    sign_msix.SigningError, 'logical file set'):
                sign_msix.verify_signed_derivation(unsigned, changed)

    def test_signed_derivation_requires_canonical_signing_footprints(self):
        cases = (
            (sign_msix.SIGNATURE_NAME, None, 'CodeIntegrity'),
            ('appxsignature.p7x', sign_msix.CODE_INTEGRITY_CATALOG_NAME,
             'canonical AppxSignature'),
            (sign_msix.SIGNATURE_NAME, 'appxmetadata/codeintegrity.cat',
             'canonical AppxMetadata'),
        )
        for signature, catalog, message in cases:
            with (
                    self.subTest(signature=signature, catalog=catalog),
                    tempfile.TemporaryDirectory() as temporary):
                root = Path(temporary)
                unsigned, _evidence = create_unsigned_package(root)
                signed = root / 'EasySort-invalid-signed.msix'
                signed.write_bytes(unsigned.read_bytes())
                apply_test_signature(
                    signed, signature_name=signature, catalog_name=catalog)
                with self.assertRaisesRegex(
                        sign_msix.SigningError, message):
                    sign_msix.verify_signed_derivation(unsigned, signed)

    def test_signed_derivation_requires_canonical_content_types_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            original, _evidence = create_unsigned_package(root)
            unsigned = root / 'lowercase-unsigned.msix'
            signed = root / 'lowercase-signed.msix'
            with (
                    zipfile.ZipFile(original) as source,
                    zipfile.ZipFile(unsigned, 'w') as destination):
                for info in source.infolist():
                    name = (
                        '[content_types].xml'
                        if info.filename == sign_msix.CONTENT_TYPES_NAME
                        else info.filename)
                    destination.writestr(name, source.read(info))
            with (
                    zipfile.ZipFile(unsigned) as source,
                    zipfile.ZipFile(signed, 'w') as destination):
                for info in source.infolist():
                    data = source.read(info)
                    if info.filename == '[content_types].xml':
                        data = SIGNED_CONTENT_TYPES
                    destination.writestr(info, data)
                destination.writestr(sign_msix.SIGNATURE_NAME, b'signature')
                destination.writestr(
                    sign_msix.CODE_INTEGRITY_CATALOG_NAME, b'catalog')

            with self.assertRaisesRegex(
                    sign_msix.SigningError,
                    'noncanonical OPC-encoded path'):
                sign_msix.verify_signed_derivation(unsigned, signed)

    def test_signed_derivation_rejects_changed_block_map(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            unsigned, _evidence = create_unsigned_package(root)
            signed = root / 'EasySort-changed-block-map.msix'
            signed.write_bytes(unsigned.read_bytes())
            apply_test_signature(
                signed, changed_members={'AppxBlockMap.xml': b'<changed/>'})

            with self.assertRaisesRegex(
                    sign_msix.SigningError,
                    f'changed reviewed package content: '
                    f'{re.escape("AppxBlockMap.xml")}'):
                sign_msix.verify_signed_derivation(unsigned, signed)

    def test_content_types_transform_rejects_unsigned_preseed(self):
        aliases = (
            '/AppxSignature.p7x',
            '/appxsignature.p7x',
            '/Appx%53ignature.p7x',
            '/AppxMetadata/./CodeIntegrity.cat',
            r'/AppxMetadata\CodeIntegrity.cat',
        )
        for part_name in aliases:
            unsigned = content_types_xml(
                BASE_DEFAULT, BASE_BLOCK_MAP,
                f'<Override PartName="{part_name}" '
                'ContentType="application/octet-stream"/>')
            with self.subTest(part_name=part_name), self.assertRaisesRegex(
                    sign_msix.SigningError,
                    'predeclares a signing footprint'):
                sign_msix._verify_content_types_signing_transform(
                    content_types_record(unsigned),
                    content_types_record(SIGNED_CONTENT_TYPES))

    def test_content_types_transform_rejects_non_signing_changes(self):
        valid_children = (
            BASE_DEFAULT, BASE_BLOCK_MAP,
            SIGNATURE_OVERRIDE, CATALOG_OVERRIDE)
        cases = {
            'missing catalog': (
                content_types_xml(*valid_children[:-1]), 'exact signing'),
            'wrong signature case': (
                content_types_xml(
                    BASE_DEFAULT, BASE_BLOCK_MAP,
                    SIGNATURE_OVERRIDE.replace(
                        '/AppxSignature.p7x', '/appxsignature.p7x'),
                    CATALOG_OVERRIDE),
                'exact signing'),
            'wrong catalog type': (
                content_types_xml(
                    BASE_DEFAULT, BASE_BLOCK_MAP, SIGNATURE_OVERRIDE,
                    CATALOG_OVERRIDE.replace(
                        'application/vnd.ms-pkiseccat', 'application/octet-stream')),
                'exact signing'),
            'extra attribute': (
                content_types_xml(
                    BASE_DEFAULT, BASE_BLOCK_MAP,
                    SIGNATURE_OVERRIDE.replace('/>', ' Extra="value"/>'),
                    CATALOG_OVERRIDE),
                'invalid Override'),
            'unrelated addition': (
                content_types_xml(
                    BASE_DEFAULT, BASE_BLOCK_MAP,
                    '<Default Extension="new" ContentType="application/new"/>',
                    SIGNATURE_OVERRIDE, CATALOG_OVERRIDE),
                'content other than'),
            'existing reorder': (
                content_types_xml(
                    BASE_BLOCK_MAP, BASE_DEFAULT,
                    SIGNATURE_OVERRIDE, CATALOG_OVERRIDE),
                'content other than'),
            'wrong namespace': (
                content_types_xml(
                    *valid_children, namespace='https://example.invalid/types'),
                'invalid root'),
            'nested element': (
                content_types_xml(
                    '<Default Extension="xml" ContentType="application/xml">'
                    '<Nested/></Default>',
                    BASE_BLOCK_MAP, SIGNATURE_OVERRIDE, CATALOG_OVERRIDE),
                'nested or text'),
            'non-whitespace text': (
                content_types_xml(
                    'text', BASE_DEFAULT, BASE_BLOCK_MAP,
                    SIGNATURE_OVERRIDE, CATALOG_OVERRIDE),
                'unexpected root text'),
            'duplicate signature': (
                content_types_xml(
                    *valid_children, SIGNATURE_OVERRIDE),
                'duplicate Override'),
            'comment': (
                content_types_xml(
                    '<!-- hidden -->', *valid_children),
                'forbidden XML'),
            'processing instruction': (
                content_types_xml(
                    '<?hidden value?>', *valid_children),
                'forbidden XML'),
            'doctype': (
                (b'<!DOCTYPE Types [<!ENTITY x "value">]>'
                 + content_types_xml(*valid_children)),
                'forbidden XML'),
        }
        unsigned = content_types_record(UNSIGNED_CONTENT_TYPES)
        for name, (signed, message) in cases.items():
            with self.subTest(name=name), self.assertRaisesRegex(
                    sign_msix.SigningError, message):
                sign_msix._verify_content_types_signing_transform(
                    unsigned, content_types_record(signed))

    def test_content_types_parser_rejects_unsafe_encodings_and_size(self):
        cases = (
            b'\xff<Types/>',
            b' ' * (sign_msix.CONTENT_TYPES_SIZE_LIMIT + 1),
        )
        for data in cases:
            with self.subTest(size=len(data)), self.assertRaises(
                    sign_msix.SigningError):
                sign_msix._parse_content_types(data, 'Fixture')

    def test_signed_derivation_reports_bounded_escaped_file_set_difference(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            unsigned, _evidence = create_unsigned_package(root)
            signed = root / 'EasySort-changed-signed.msix'
            with zipfile.ZipFile(signed, 'w') as archive:
                for number in range(12):
                    archive.writestr(f'unexpected-{number:02d}.txt', b'changed')
                archive.writestr('unexpected-escape.txt', b'changed')
                archive.writestr(f'unexpected-00-{"x" * 1000}.txt', b'changed')
                archive.writestr(sign_msix.SIGNATURE_NAME, b'signature')
                archive.writestr(
                    sign_msix.CODE_INTEGRITY_CATALOG_NAME, b'catalog')

            with self.assertRaises(sign_msix.SigningError) as caught:
                sign_msix.verify_signed_derivation(unsigned, signed)

            message = str(caught.exception)
            self.assertIn('added (14):', message)
            self.assertIn("'unexpected-00.txt'", message)
            self.assertIn('more characters)', message)
            self.assertIn('... (4 more)', message)
            self.assertLess(len(message), 3000)
            self.assertIn('removed (', message)


class SigningTests(unittest.TestCase):
    def test_sign_and_verify_use_fixed_argv_without_secrets(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, roundtrip = create_unsigned_package(root)
            output = root / 'EasySort-signed.msix'
            expected_output = output.resolve()
            signtool = root / 'SignTool.exe'
            signtool.write_bytes(b'exe')

            with (
                    mock.patch.object(
                        sign_msix.build_msix, 'verify_input_tree'),
                    mock.patch.object(
                        sign_msix.subprocess, 'run',
                        side_effect=successful_signtool(output)) as run):
                result = sign_msix.sign_package(
                    source, output, signtool, 'A' * 40,
                    timestamp_url='https://timestamp.example.test',
                    roundtrip_evidence=roundtrip)

            # The signing helper deliberately returns its canonical output
            # path.  Windows may expand TemporaryDirectory's 8.3 spelling.
            self.assertEqual(result, expected_output)
            self.assertEqual(run.call_count, 2)
            sign_command = run.call_args_list[0].args[0]
            self.assertEqual(sign_command[:3], [str(signtool), 'sign', '/fd'])
            self.assertIn('https://timestamp.example.test', sign_command)
            self.assertFalse(run.call_args_list[0].kwargs['shell'])
            self.assertNotIn('/f', sign_command)
            self.assertNotIn('/p', sign_command)
            self.assertTrue(result.with_suffix('.msix.sha256').is_file())
            evidence = result.with_suffix(result.suffix + '.signing.json')
            value = json.loads(evidence.read_text(encoding='utf-8'))
            self.assertEqual(
                value['schema_version'],
                sign_msix.SIGNING_EVIDENCE_SCHEMA_VERSION)
            self.assertEqual(value['status'], 'signed-and-signtool-verified')
            self.assertEqual(
                value['unsigned_package']['sha256'],
                sign_msix.sha256_file(source))
            self.assertEqual(
                value['signed_package']['sha256'],
                sign_msix.sha256_file(output))
            self.assertEqual(
                value['strict_roundtrip_evidence']['sha256'],
                sign_msix.sha256_file(roundtrip))
            self.assertEqual(
                value['signed_derivation']['signature_path'],
                sign_msix.SIGNATURE_NAME)
            self.assertEqual(
                value['signed_derivation']['code_integrity_catalog_path'],
                sign_msix.CODE_INTEGRITY_CATALOG_NAME)
            transform = value['signed_derivation']['content_types_transform']
            self.assertEqual(
                value['signed_derivation']['transformed_file_count'], 1)
            self.assertEqual(
                value['signed_derivation']['unchanged_file_count'],
                len(sign_msix._safe_zip_inventory(source, signed=False)) - 1)
            self.assertEqual(
                transform['verification'],
                'strict-opc-signing-overrides-v1')
            self.assertEqual(
                transform['unsigned_sha256'],
                hashlib.sha256(UNSIGNED_CONTENT_TYPES).hexdigest())
            self.assertEqual(
                transform['unsigned_size'], len(UNSIGNED_CONTENT_TYPES))
            self.assertEqual(
                transform['signed_sha256'],
                hashlib.sha256(SIGNED_CONTENT_TYPES).hexdigest())
            self.assertEqual(
                transform['signed_size'], len(SIGNED_CONTENT_TYPES))
            self.assertNotEqual(
                transform['unsigned_sha256'], transform['signed_sha256'])

    def test_failed_signature_removes_claimed_signed_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, roundtrip = create_unsigned_package(root)
            output = root / 'EasySort-signed.msix'
            checksum = output.with_suffix('.msix.sha256')
            evidence = output.with_suffix(output.suffix + '.signing.json')
            checksum.write_text('stale checksum\n', encoding='ascii')

            with (
                    mock.patch.object(
                        sign_msix.build_msix, 'verify_input_tree'),
                    mock.patch.object(
                        sign_msix.subprocess, 'run',
                        return_value=mock.Mock(returncode=1)),
                    self.assertRaises(sign_msix.SigningError)):
                sign_msix.sign_package(
                    source, output, root / 'SignTool.exe', 'A' * 40,
                    roundtrip_evidence=roundtrip)

            self.assertFalse(output.exists())
            self.assertFalse(checksum.exists())
            self.assertFalse(evidence.exists())

    def test_existing_signing_evidence_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, roundtrip = create_unsigned_package(root)
            output = root / 'EasySort-signed.msix'
            evidence = root / 'signing.json'
            evidence.write_text('keep\n', encoding='utf-8')

            with (
                    mock.patch.object(
                        sign_msix.build_msix, 'verify_input_tree'),
                    self.assertRaisesRegex(sign_msix.SigningError, 'overwrite')):
                sign_msix.sign_package(
                    source, output, root / 'SignTool.exe', 'A' * 40,
                    evidence=evidence, roundtrip_evidence=roundtrip)

            self.assertEqual(evidence.read_text(encoding='utf-8'), 'keep\n')
            self.assertFalse(output.exists())


if __name__ == '__main__':
    unittest.main()
