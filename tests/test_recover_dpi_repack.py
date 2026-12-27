"""Synthetic local fixtures only. These tests do not establish historical proof."""

import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from dataclasses import replace
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import recover_dpi_repack as r


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(obj):
    return json.dumps(obj, sort_keys=True).encode('utf-8')


def zipped(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', compression=zipfile.ZIP_STORED) as archive:
        for name, data in entries:
            info = zipfile.ZipInfo(name, r.ZERO_TIME)
            info.filename = name  # preserve deliberately malicious backslash on Windows
            archive.writestr(info, data)
    return buf.getvalue()


def record(name, data):
    return {'name': name, 'size': len(data), 'sha256': sha(data)}


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.smoke = self.root / 'smoke'
        self.wheel = self.root / 'wheel'
        self.output = self.root / 'recovery'
        self.smoke.mkdir()
        self.wheel.mkdir()
        self.recovery = r.Recovery('b' * 40, '52199999999', '2')
        self.unsigned = b'synthetic unsigned MSIX' * 30
        self.signed = b'synthetic independently retained signed MSIX' * 20
        self.framework = b'synthetic framework appx'
        self.log = b'original installed smoke log\r\n'
        self.identity = {'name': 'Synthetic.EasySort', 'version': '1.2.3.4'}
        self.report = {
            'workflow': {'source': r.SHA, 'run': str(r.RUN), 'attempt': str(r.ATTEMPT)},
            'package': {'unsigned_msix': record(r.UNSIGNED, self.unsigned),
                        'development_signed_msix': record(r.SIGNED, self.signed)},
            'framework': record(r.FRAMEWORK, self.framework),
            'identity': self.identity,
        }
        self.roundtrip = {'msix_sha256': sha(self.unsigned), 'msix_size': len(self.unsigned),
                          'staged_file_count': 2129, 'strict_release_gates': False,
                          'identity': self.identity}
        for name in r.SMOKE_FILES:
            self.put(self.smoke, name, b'{}')
        self.put(self.smoke, r.ROUNDTRIP, encoded(self.roundtrip))
        self.put(self.smoke, r.FRAMEWORK, self.framework)
        self.with_sidecar(self.smoke, r.UNSIGNED, self.unsigned)
        self.with_sidecar(self.smoke, r.SIGNED, self.signed)
        self.wheels = {'demo-1-py3-none-any.whl': b'wheel payload',
                       'second-2-py3-none-any.whl': b'another wheel'}
        self.lock = encoded({name: sha(data) for name, data in self.wheels.items()})
        self.runtime = zipped([('python.exe', b'synthetic runtime')])
        self.runtime_manifest = encoded({'sha256': sha(self.runtime), 'size': len(self.runtime)})
        self.with_sidecar(self.wheel, r.WHEEL_ZIP, zipped(self.wheels.items()))
        self.with_sidecar(self.wheel, r.RUNTIME, self.runtime)
        self.put(self.wheel, r.RUNTIME_MANIFEST, self.runtime_manifest)
        self.parts = {}
        self.names = ['candidate.zip.part001', 'candidate.zip.part002']
        self.pins = {f'historical-{i}': {'id': i, 'size': 1, 'state': 'uploaded',
                                         'digest': 'sha256:' + sha(bytes([i]))}
                     for i in range(1, 11)}
        self.original()
        pins = patch.multiple(r, PINNED_ASSETS=self.pins, UNSIGNED_SHA256=sha(self.unsigned),
                              PART_SIZE=137, payloads=lambda _: self.names)
        pins.start()
        self.addCleanup(pins.stop)
        self.trust = r.Trust(r.SHA, self.lock, self.runtime_manifest, self.binding,
                             self.attachment, self.verify_wheels, self.verify_runtime)

    def put(self, root, name, data):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def with_sidecar(self, root, name, data):
        self.put(root, name, data)
        self.put(root, name + '.sha256', (sha(data) + '  ' + name + '\n').encode())

    def original(self, prefix=r.ORIGINAL, extra=()):
        raw = encoded(self.report)
        for name, data in ((r.REPORT, raw), (r.LOG, self.log)):
            self.put(self.smoke, name, data)
            self.put(self.smoke, r.ATTACHED + name, data)
        self.put(self.smoke, r.RESOLUTION + 'manifest.json',
                 encoded({'report': sha(raw), 'log': sha(self.log)}))
        archive = zipped([(prefix + r.REPORT, raw), (prefix + r.LOG, self.log), *extra])
        boundary = len(archive) // 2
        for index, (name, data) in enumerate(zip(self.names, (archive[:boundary], archive[boundary:]))):
            path = self.root / name
            path.write_bytes(data)
            self.parts[name] = path
            self.pins[name] = {'id': 100 + index, 'size': len(data), 'state': 'uploaded',
                               'digest': 'sha256:' + sha(data)}

    @staticmethod
    def binding(report, log, roundtrip):
        # Deliberately synthetic schema. Production must use the original producer.
        return {**report['workflow'], 'framework': report['framework'],
                'identity': report['identity']}

    @staticmethod
    def attachment(root, raw, log):
        manifest = json.loads((root / r.RESOLUTION / 'manifest.json').read_bytes())
        return manifest == {'report': sha(raw), 'log': sha(log)}

    @staticmethod
    def verify_wheels(path, lock):
        expected = json.loads(lock)
        with zipfile.ZipFile(path) as archive:
            return (sorted(archive.namelist()) == sorted(expected) and
                    all(sha(archive.read(name)) == value for name, value in expected.items()))

    @staticmethod
    def verify_runtime(path, manifest):
        data = path.read_bytes()
        return ((path.parent / r.RUNTIME_MANIFEST).read_bytes() == manifest
                and json.loads(manifest) == {'sha256': sha(data), 'size': len(data)})

    def build(self, output=None, trust=None):
        return r.repack(self.smoke, self.wheel, self.parts, output or self.output,
                        self.recovery, self.trust if trust is None else trust)

    def rejected(self, action=None):
        with self.assertRaises((ValueError, RuntimeError, AssertionError, SystemExit,
                                OSError, KeyError, zipfile.BadZipFile)):
            (action or self.build)()

    def read_manifest(self):
        return json.loads((self.output / r.MANIFEST).read_bytes())

    def altered_manifest(self, mutate):
        manifest = self.read_manifest()
        mutate(manifest)
        data = r._canonical(manifest)
        (self.output / r.MANIFEST).write_bytes(data)
        self.rejected(lambda: r.verify_repack(self.output, self.recovery, sha(data)))

    def test_deterministic_split_zip64_and_provenance(self):
        expected = self.build()
        verified = r.verify_repack(self.output, self.recovery, expected)
        self.assertEqual(verified['original']['draft_snapshot_sha256'], r.DRAFT_SHA256)
        self.assertEqual(verified['original']['uploaded_assets'], self.pins)
        self.assertEqual(verified['preflight']['attempt'], '1')
        self.assertEqual(verified['recovery'], self.recovery.record())
        self.assertIn('Not full evidence', verified['scope'])
        self.assertEqual(len(r.SMOKE_FILES), 13)
        self.assertEqual(len(r.WHEEL_FILES), 5)
        for group, names in r.GROUPS.items():
            item = verified['archives'][group]
            parts = item['parts']
            self.assertGreater(len(parts), 2)
            self.assertTrue(all(p['size'] == 137 for p in parts[:-1]))
            data = b''.join((self.output / p['name']).read_bytes() for p in parts)
            self.assertEqual(sha(data), item['sha256'])
            self.assertEqual(len(data), item['size'])
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                self.assertEqual(tuple(archive.namelist()), names)
                self.assertIsNone(archive.testzip())
                for info in archive.infolist():
                    self.assertEqual(info.compress_type, zipfile.ZIP_STORED)
                    self.assertEqual(info.date_time, r.ZERO_TIME)
                    offset = info.header_offset
                    self.assertEqual(data[offset + 18:offset + 26], b'\xff' * 8)
                    self.assertEqual(info.extract_version, 45)
        second = self.root / 'second'
        self.assertEqual(self.build(second), expected)
        self.assertEqual({p.name: p.read_bytes() for p in self.output.iterdir()},
                         {p.name: p.read_bytes() for p in second.iterdir()})
        before = (self.output / r.MANIFEST).read_bytes()
        self.rejected()
        self.assertEqual(before, (self.output / r.MANIFEST).read_bytes())

    def test_missing_extra_directory_and_case_collision(self):
        extra = self.smoke / 'unexpected'
        extra.mkdir()
        self.rejected()
        extra.rmdir()
        extra.write_bytes(b'extra')
        self.rejected()
        extra.unlink()
        original = self.smoke / r.LOG
        collision = self.smoke / r.LOG.upper()
        if not collision.exists():
            collision.write_bytes(self.log)
            self.rejected()
            collision.unlink()
        original.unlink()
        self.rejected()
        self.assertFalse(self.output.exists())

    def test_symlink_is_not_a_file(self):
        target = self.root / 'external'
        target.write_bytes(self.log)
        path = self.smoke / r.LOG
        path.unlink()
        try:
            path.symlink_to(target)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(str(exc))
        self.rejected()

    def test_candidate_traversal_collision_and_exact_case(self):
        self.original(prefix=r.ORIGINAL.replace('Third-Party', 'third-party'))
        self.rejected()
        self.original(extra=[('../escaped', b'bad')])
        self.rejected()
        self.original(extra=[(r.ORIGINAL + r.REPORT.lower(), b'bad')])
        self.rejected()
        self.original(extra=[('dist\\escaped', b'bad')])
        self.rejected()

    def test_candidate_part_digest_and_missing_part(self):
        path = self.parts[self.names[0]]
        data = path.read_bytes()
        path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        self.rejected()
        path.write_bytes(data)
        self.parts.pop(self.names[1])
        self.rejected()

    def test_rewritten_signed_digest_and_local_report_do_not_bind(self):
        replacement = b'changed signed MSIX'
        self.with_sidecar(self.smoke, r.SIGNED, replacement)
        self.rejected()
        self.report['package']['development_signed_msix'] = record(r.SIGNED, replacement)
        for name in (r.REPORT, r.ATTACHED + r.REPORT):
            self.put(self.smoke, name, encoded(self.report))
        self.rejected()

    def test_independent_unsigned_log_pin(self):
        changed = b'other unsigned file'
        self.with_sidecar(self.smoke, r.UNSIGNED, changed)
        self.report['package']['unsigned_msix'] = record(r.UNSIGNED, changed)
        self.original()
        self.roundtrip.update(msix_sha256=sha(changed), msix_size=len(changed))
        self.put(self.smoke, r.ROUNDTRIP, encoded(self.roundtrip))
        self.rejected()

    def test_record_schema_and_framework_binding(self):
        rec = self.report['package']['development_signed_msix']
        rec['unexpected'] = 'field'
        self.original()
        self.rejected()
        del rec['unexpected']
        self.original()
        self.put(self.smoke, r.FRAMEWORK, b'wrong framework')
        self.rejected()

    def test_cross_run_source_attempt_and_identity(self):
        for key, wrong in [('run', '999'), ('attempt', '2'), ('source', 'c' * 40)]:
            with self.subTest(key=key):
                old = self.report['workflow'][key]
                self.report['workflow'][key] = wrong
                self.original()
                self.rejected()
                self.report['workflow'][key] = old
        self.report['identity'] = {'name': 'Other'}
        self.original()
        self.rejected()

    def test_roundtrip_fields(self):
        for field, value in [('msix_sha256', '0' * 64), ('msix_size', 1),
                             ('staged_file_count', 2128), ('strict_release_gates', True),
                             ('identity', {'name': 'wrong'})]:
            with self.subTest(field=field):
                self.put(self.smoke, r.ROUNDTRIP, encoded({**self.roundtrip, field: value}))
                self.rejected()

    def test_retained_log_and_attachment(self):
        for name in (r.LOG, r.ATTACHED + r.LOG, r.REPORT, r.ATTACHED + r.REPORT,
                     r.RESOLUTION + 'manifest.json'):
            with self.subTest(name=name):
                path = self.smoke / name
                old = path.read_bytes()
                path.write_bytes(b'{}')
                self.rejected()
                path.write_bytes(old)

    def test_trusted_lock_and_runtime_reject_rewritten_sidecars(self):
        other = dict(self.wheels)
        other[next(iter(other))] = b'tampered wheel'
        self.with_sidecar(self.wheel, r.WHEEL_ZIP, zipped(other.items()))
        self.rejected()
        self.with_sidecar(self.wheel, r.WHEEL_ZIP, zipped(self.wheels.items()))
        other_runtime = zipped([('python.exe', b'other runtime')])
        self.with_sidecar(self.wheel, r.RUNTIME, other_runtime)
        self.rejected()
        self.put(self.wheel, r.RUNTIME_MANIFEST,
                 encoded({'sha256': sha(other_runtime), 'size': len(other_runtime)}))
        self.rejected()

    def test_no_verifier_fallback(self):
        for key, value in [('source_revision', '0' * 40), ('lock', b''),
                           ('original_binding', None), ('verify_attachment', lambda *a: False),
                           ('verify_wheelhouse', lambda *a: None), ('verify_runtime', None)]:
            with self.subTest(key=key):
                self.rejected(lambda: self.build(trust=replace(self.trust, **{key: value})))
        self.assertFalse(self.output.exists())

    def test_change_during_pack_leaves_no_completed_manifest(self):
        original = r._archive

        def mutate(root, group, output, stamps, records):
            if group == 'smoke':
                (root / r.SIGNED).write_bytes(b'changed while packing')
            return original(root, group, output, stamps, records)

        with patch.object(r, '_archive', side_effect=mutate):
            self.rejected()
        self.assertFalse((self.output / r.MANIFEST).exists())

    def test_part_corruption_missing_and_extra(self):
        expected = self.build()
        verify = lambda: r.verify_repack(self.output, self.recovery, expected)
        path = self.output / self.read_manifest()['archives']['smoke']['parts'][0]['name']
        data = path.read_bytes()
        path.write_bytes(b'X' + data[1:])
        self.rejected(verify)
        path.unlink()
        self.rejected(verify)
        path.write_bytes(data)
        (self.output / 'extra').mkdir()
        self.rejected(verify)

    def test_manifest_digest_and_recovery_identity(self):
        expected = self.build()
        self.rejected(lambda: r.verify_repack(self.output, self.recovery, '0' * 64))
        other = replace(self.recovery, attempt='3')
        self.rejected(lambda: r.verify_repack(self.output, other, expected))
        self.altered_manifest(lambda m: m['original'].update(attempt='2'))

    def test_part_reordering_even_with_new_manifest_digest(self):
        self.build()
        self.altered_manifest(lambda m: m['archives']['smoke']['parts'].reverse())

    def test_member_reordering_and_digest_mismatch(self):
        self.build()
        path = self.output / r.MANIFEST
        original = path.read_bytes()
        self.altered_manifest(lambda m: m['archives']['wheel']['members'].reverse())
        path.write_bytes(original)
        self.altered_manifest(lambda m: m['archives']['smoke']['members'][0].update(sha256='0' * 64))
        path.write_bytes(original)
        self.altered_manifest(lambda m: m['archives']['wheel'].update(size=1))
        path.write_bytes(original)
        self.altered_manifest(lambda m: m['archives']['wheel'].update(sha256='f' * 64))

    def test_duplicate_manifest_keys(self):
        self.build()
        path = self.output / r.MANIFEST
        data = b'{"schema":"duplicate",' + path.read_bytes()[1:]
        path.write_bytes(data)
        self.rejected(lambda: r.verify_repack(self.output, self.recovery, sha(data)))

    def test_exact_boundary_does_not_emit_empty_part(self):
        self.output.mkdir()
        sink = r._Split(self.output, 'synthetic')
        sink.write(b'A' * 274)
        sink.finish_part()
        self.assertEqual([p['size'] for p in sink.parts], [137, 137])
        self.assertEqual(sink.sha.hexdigest(), sha(b'A' * 274))


if __name__ == '__main__':
    unittest.main()
