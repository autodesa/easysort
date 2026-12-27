"""Local-only transport recovery for the pinned failed DPI evidence export.

No network access, release edits, uploads, cache writes or promotion decisions.
The caller supplies trusted adapters from the original source revision. Missing
adapters are a hold. Never implement them using recovered sidecars as authority.

repack(smoke, wheel, candidate_parts, output, recovery, trust) creates a fresh
output directory and returns the SHA-256 of its canonical recovery manifest.
verify_repack(output, recovery, manifest_sha256) independently reads the parts.
The manifest digest must come from the producer, outside the directory being
verified. A transport verification alone does not authenticate original inputs.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
from dataclasses import dataclass
from typing import Callable, Mapping
import zipfile

from recover_dpi_evidence_preflight import (
    REPO, SHA, RUN, ATTEMPT, RELEASE, REF, TAG, PREFIX, CANDIDATE, SMOKE,
    WHEEL, CACHES, PINNED_ASSETS, STARTER, payloads, require, digest,
    unique_object,
)

PREFLIGHT_RUN = '52132879297'
PREFLIGHT_ATTEMPT = '1'
PREFLIGHT_SHA = '59c768d83146aa205d4fddbb3665232e033a4ad6'
DRAFT_SHA256 = 'fa2f54eb0f80bf32b95a74b38be4af0ba41ca0cf4573783ce8be572812554620'
UNSIGNED_SHA256 = '9c0fb158f7777879c00837969525567ab75c4eb829b3f99e98fcfdacdefd8196'
STAGED_FILES = 2129
PART_SIZE = 512 * 1024 * 1024
CHUNK = 1024 * 1024
MAX_EVIDENCE = 32 * 1024 * 1024
MANIFEST = 'dpi-transport-recovery.json'
SCHEMA = 'easysort.dpi.transport-recovery.v1'
SCOPE = 'Transport recovery only. Not full evidence, Store approval, or promotion authorization.'
UNSIGNED = 'EasySort-Store-development-unsigned.msix'
SIGNED = 'EasySort-Store-development-installed-smoke.msix'
ROUNDTRIP = UNSIGNED + '.roundtrip.json'
REPORT = 'INSTALLED-MSIX-VCLIBS-SMOKE.json'
LOG = 'installed-msix-vclibs-smoke.log'
FRAMEWORK = 'Microsoft.VCLibs.x64.14.00.Desktop.appx'
RESOLUTION = 'vclibs-installed-source-resolution/'
ATTACHED = RESOLUTION + 'vclibs-installed-smoke/'
ORIGINAL = 'dist/EasySort/Third-Party Sources/vclibs-installed-smoke/'
WHEEL_ZIP = 'EasySort-Store-profile-Windows-x64-wheelhouse.zip'
RUNTIME = 'python-3.14.10-amd64.zip'
RUNTIME_MANIFEST = 'windows-3.14.10.json'
SMOKE_FILES = tuple(sorted((
    UNSIGNED, UNSIGNED + '.sha256', ROUNDTRIP, SIGNED, SIGNED + '.sha256',
    REPORT, LOG, RESOLUTION + 'manifest.json', ATTACHED + REPORT,
    ATTACHED + LOG, FRAMEWORK, 'store-source-copy-disk-budget.json',
    'store-msix-roundtrip-disk-budget.json',
)))
WHEEL_FILES = tuple(sorted((
    WHEEL_ZIP, WHEEL_ZIP + '.sha256', RUNTIME, RUNTIME + '.sha256',
    RUNTIME_MANIFEST,
)))
GROUPS = {'smoke': SMOKE_FILES, 'wheel': WHEEL_FILES}
ZERO_TIME = (1980, 1, 1, 0, 0, 0)


@dataclass(frozen=True)
class Recovery:
    revision: str
    run: str
    attempt: str

    def record(self):
        require(isinstance(self.revision, str) and
                re.fullmatch('[0-9a-f]{40}', self.revision), 'invalid recovery revision')
        for value in (self.run, self.attempt):
            require(isinstance(value, str) and re.fullmatch('[1-9][0-9]*', value),
                    'invalid recovery run or attempt')
        require(self.revision not in {SHA, PREFLIGHT_SHA} and self.run not in {str(RUN), PREFLIGHT_RUN}, 'recovery must be a separate run and revision')
        return {'revision': self.revision, 'run': self.run, 'attempt': self.attempt}


@dataclass(frozen=True)
class Trust:
    """Integration boundary, supplied by a trusted coordinator, never by input JSON.

    source_revision, lock and runtime_manifest MUST be read from a verified
    checkout of SHA, independently of the restored caches. The coordinator must
    verify the checkout and select the original lock and runtime manifest paths.

    original_binding(report, original_log, roundtrip) must parse the actual
    original producer schema and return exactly {source, run, attempt, framework,
    identity}. IDs are decimal strings. framework is the original independent
    {name,size,sha256} record. identity is the original expected MSIX identity.
    It must reject missing/ambiguous workflow or framework references, compare
    any original roundtrip references with the supplied roundtrip, and check
    all other original cross-references. Never infer these values from recovery
    inputs or substitute expected constants for missing producer fields.

    verify_attachment(smoke_root, original_json_bytes, original_log_bytes) must
    call the original store_vclibs_installed_smoke.verify_attachment with the
    actual bundle, source manifest and attachment directory, checking original
    retained evidence and source resolution. Return True only after verification.

    verify_wheelhouse(archive, original_lock_bytes) must validate exact archive
    membership and every wheel against the original lock, including hashes,
    using the original prepare_windows_wheelhouse verifier in verify_only mode
    on a safely materialized payload where necessary. No dependency fetching.
    verify_runtime(archive, original_manifest_bytes) must use the original
    runtime manifest loader and verify_archive. Both must return exactly True
    on success. An adapter must raise or return False if independent binding is
    unavailable. No permissive fallback is provided for unknown source schemas.
    """
    source_revision: str
    lock: bytes
    runtime_manifest: bytes
    original_binding: Callable[[dict, bytes, dict], dict]
    verify_attachment: Callable[[Path, bytes, bytes], bool]
    verify_wheelhouse: Callable[[Path, bytes], bool]
    verify_runtime: Callable[[Path, bytes], bool]


def _canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True,
                       allow_nan=False) + '\n').encode('ascii')


def _json(data):
    def invalid(value):
        raise ValueError('non-finite JSON number: ' + value)
    value = json.loads(data.decode('utf-8-sig'), object_pairs_hook=unique_object,
                       parse_constant=invalid)
    require(type(value) is dict, 'expected JSON object')
    return value


def _hex(value):
    return isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None


def _safe_name(name):
    require(isinstance(name, str) and name and '\\' not in name and ':' not in name
            and '\x00' not in name and all(c.isprintable() for c in name), 'unsafe path')
    for component in name.split('/'):
        require(component not in ('', '.', '..') and component == component.rstrip(' .')
                and not re.fullmatch(r'(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])',
                                     component.split('.')[0]), 'unsafe path: ' + name)
    return name


def _plain(path, directory=False):
    path = Path(path).absolute()
    require('..' not in path.parts, 'parent traversal')
    for component in reversed(path.parents):
        info = component.lstat()
        require(stat.S_ISDIR(info.st_mode) and not _reparse(info), 'unsafe parent: ' + str(component))
    info = path.lstat()
    require(not _reparse(info) and (stat.S_ISDIR(info.st_mode) if directory else
                                    stat.S_ISREG(info.st_mode)), 'unsafe input: ' + str(path))
    return info


def _reparse(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, 'st_file_attributes', 0) &
                                             getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 1024))


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _tree(root, expected):
    root = Path(root).absolute()
    _plain(root, True)
    files = {}
    directories = set()
    for name in expected:
        _safe_name(name)
        pieces = name.split('/')
        directories.update('/'.join(pieces[:i]) for i in range(1, len(pieces)))
    seen = set()

    def visit(folder, prefix):
        for child in folder.iterdir():
            name = _safe_name(prefix + child.name)
            require(name.casefold() not in seen, 'case collision: ' + name)
            seen.add(name.casefold())
            if name in directories:
                _plain(child, True)
                visit(child, name + '/')
            else:
                require(name in expected, 'unexpected path: ' + name)
                files[name] = _stamp(_plain(child))

    visit(root, '')
    require(set(files) == set(expected), 'missing required files')
    return files


def _read_file(path, stamp, sink=None, limit=None):
    require(_stamp(_plain(path)) == stamp, 'file changed: ' + str(path))
    require(limit is None or stamp[3] <= limit, 'oversized evidence')
    h = hashlib.sha256()
    size = 0
    with Path(path).open('rb') as stream:
        require(_stamp(os.fstat(stream.fileno())) == stamp, 'input replaced')
        while True:
            block = stream.read(CHUNK)
            if not block:
                break
            size += len(block)
            require(size <= stamp[3], 'input grew')
            h.update(block)
            if sink is not None:
                require(sink.write(block) == len(block), 'short write')
        require(_stamp(os.fstat(stream.fileno())) == stamp, 'input changed while reading')
    require(size == stamp[3] and _stamp(_plain(path)) == stamp, 'input changed')
    return {'size': size, 'sha256': h.hexdigest()}


def _bytes(path, stamp):
    buf = io.BytesIO()
    _read_file(path, stamp, buf, MAX_EVIDENCE)
    return buf.getvalue()


def _record(name, actual, expected):
    require(type(expected) is dict and set(expected) == {'name', 'size', 'sha256'}
            and type(expected['size']) is int and expected['size'] > 0
            and _hex(expected['sha256']) and expected == {'name': name, **actual},
            'unbound or mismatched file record: ' + name)


def _sidecar(data, name, expected):
    line = data.decode('ascii').rstrip('\r\n')
    require(re.fullmatch(r'([0-9a-fA-F]{64})(?: [ *]' + re.escape(name) + r')?', line)
            and line[:64].lower() == expected, 'invalid checksum sidecar: ' + name)


def _candidate_names():
    names = [name for name in payloads(CANDIDATE) if not name.endswith('.sha256')]
    require(names and len(set(names)) == len(names), 'invalid candidate part list')
    for name in names:
        require(_safe_name(name) == Path(name).name and name in PINNED_ASSETS,
                'candidate part not pinned')
    return names


class _Joined(io.RawIOBase):
    """Seekable concatenation with at most one open component at a time."""
    def __init__(self, components):
        self.components = components
        self.length = sum(stamp[3] for _, stamp in components)
        self.position = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=0):
        require(whence in (0, 1, 2), 'invalid seek mode')
        position = (0, self.position, self.length)[whence] + offset
        if position < 0:
            raise OSError('negative seek')
        self.position = position
        return position

    def readinto(self, buffer):
        target = memoryview(buffer).cast('B')
        count = 0
        start = 0
        for path, stamp in self.components:
            end = start + stamp[3]
            if self.position < end and count < len(target):
                require(_stamp(_plain(path)) == stamp, 'part changed')
                with path.open('rb') as source:
                    require(_stamp(os.fstat(source.fileno())) == stamp, 'part replaced')
                    source.seek(self.position - start)
                    amount = min(end - self.position, len(target) - count)
                    n = source.readinto(target[count:count + amount])
                    require(n == amount, 'truncated part')
                    count += n
                    self.position += n
            start = end
            if count == len(target):
                break
        return count


def _zip_index(archive):
    seen = {}
    files = {}
    for info in archive.infolist():
        require(info.orig_filename == info.filename and not info.flag_bits & 1,
                'unsafe ZIP member')
        name = _safe_name(info.filename[:-1] if info.is_dir() else info.filename)
        mode = stat.S_IFMT(info.external_attr >> 16)
        require(mode in (0, stat.S_IFDIR if info.is_dir() else stat.S_IFREG),
                'link or special ZIP member')
        require(not info.external_attr & 0x400, 'ZIP reparse point')
        pieces = name.split('/')
        for i in range(1, len(pieces) + 1):
            prefix = '/'.join(pieces[:i])
            key = prefix.casefold()
            is_dir = i < len(pieces) or info.is_dir()
            previous = seen.get(key)
            require(previous is None or previous == (prefix, is_dir), 'ZIP path collision')
            seen[key] = (prefix, is_dir)
        require(name not in files, 'duplicate ZIP member')
        files[name] = info
    return files


def _original(candidate_parts):
    names = _candidate_names()
    require(isinstance(candidate_parts, Mapping) and set(candidate_parts) == set(names),
            'wrong candidate parts')
    components = []
    for name in names:
        path = Path(candidate_parts[name]).absolute()
        stamp = _stamp(_plain(path))
        pin = PINNED_ASSETS[name]
        require(pin['state'] == 'uploaded' and stamp[3] == pin['size'] and
                pin['digest'] == 'sha256:' + _read_file(path, stamp)['sha256'],
                'original candidate part mismatch: ' + name)
        components.append((path, stamp))
    with _Joined(components) as joined, zipfile.ZipFile(joined) as archive:
        members = _zip_index(archive)
        require(all(i.compress_type == zipfile.ZIP_STORED for i in members.values()),
                'unexpected original candidate compression')
        result = []
        for name in (ORIGINAL + REPORT, ORIGINAL + LOG):
            require(name in members and not members[name].is_dir() and
                    0 < members[name].file_size <= MAX_EVIDENCE, 'missing retained evidence: ' + name)
            result.append(archive.read(members[name]))
    for name, (path, stamp) in zip(names, components):
        require('sha256:' + _read_file(path, stamp)['sha256'] == PINNED_ASSETS[name]['digest'],
                'original candidate changed')
    return tuple(result)


def _provenance(recovery):
    require(str(RUN) == '52114954855' and str(ATTEMPT) == '1', 'wrong original run pins')
    require(len(PINNED_ASSETS) == 12 and all(
        p['state'] == 'uploaded' and type(p['size']) is int and p['size'] > 0 and
        re.fullmatch('sha256:[0-9a-f]{64}', p['digest']) for p in PINNED_ASSETS.values()),
        'invalid original asset pins')
    return {
        'schema': SCHEMA, 'scope': SCOPE, 'repository': REPO,
        'original': {'source': SHA, 'run': str(RUN), 'attempt': str(ATTEMPT),
                     'release': RELEASE, 'ref': REF, 'tag': TAG, 'prefix': PREFIX,
                     'draft_snapshot_sha256': DRAFT_SHA256,
                     'uploaded_assets': PINNED_ASSETS,
                     'historical_starter_exception': STARTER,
                     'candidate_parts': _candidate_names(),
                     'caches': {name: {'id': values[0], 'size': values[1], 'version': values[2]}
                                for name, values in CACHES.items()},
                     'unsigned_msix_sha256_from_producer_log': UNSIGNED_SHA256,
                     'staged_file_count': STAGED_FILES},
        'preflight': {'run': PREFLIGHT_RUN, 'attempt': PREFLIGHT_ATTEMPT,
                      'revision': PREFLIGHT_SHA, 'result': 'outer ZIP checksum mismatch'},
        'recovery': recovery.record(),
        'format': {'compression': 'ZIP_STORED', 'force_zip64': True,
                   'part_size': PART_SIZE, 'timestamp': list(ZERO_TIME)},
    }


def _validate(smoke, wheel, candidate_parts, trust, stamps):
    require(isinstance(trust, Trust) and trust.source_revision == SHA and
            type(trust.lock) is bytes and trust.lock and
            type(trust.runtime_manifest) is bytes and trust.runtime_manifest and
            all(callable(fn) for fn in (trust.original_binding, trust.verify_attachment,
                                        trust.verify_wheelhouse, trust.verify_runtime)),
            'trusted original source verifiers required')
    original_json, original_log = _original(candidate_parts)
    roots = {'smoke': smoke, 'wheel': wheel}
    records = {group: {name: _read_file(roots[group] / name, stamps[group][name])
                       for name in names} for group, names in GROUPS.items()}
    require(all(item['size'] > 0 for group in records.values() for item in group.values()),
            'empty recovered file')

    def read(name, group='smoke'):
        return _bytes(roots[group] / name, stamps[group][name])

    for name, original in ((REPORT, original_json), (LOG, original_log)):
        require(read(name) == original and read(ATTACHED + name) == original,
                'retained smoke evidence mismatch: ' + name)
    report = _json(original_json)
    package = report.get('package')
    require(type(package) is dict, 'missing original package')
    smoke_records = records['smoke']
    _record(UNSIGNED, smoke_records[UNSIGNED], package.get('unsigned_msix'))
    _record(SIGNED, smoke_records[SIGNED], package.get('development_signed_msix'))
    require(smoke_records[UNSIGNED]['sha256'] == UNSIGNED_SHA256, 'producer log mismatch')
    roundtrip = _json(read(ROUNDTRIP))
    require(roundtrip.get('msix_sha256') == UNSIGNED_SHA256 and
            type(roundtrip.get('msix_size')) is int and
            roundtrip['msix_size'] == smoke_records[UNSIGNED]['size'] and
            type(roundtrip.get('staged_file_count')) is int and
            roundtrip['staged_file_count'] == STAGED_FILES and
            roundtrip.get('strict_release_gates') is False and roundtrip.get('identity'),
            'roundtrip evidence mismatch')
    binding = trust.original_binding(_json(original_json), original_log, _json(read(ROUNDTRIP)))
    require(type(binding) is dict and set(binding) == {'source', 'run', 'attempt', 'framework', 'identity'}
            and binding['source'] == SHA and binding['run'] == str(RUN)
            and binding['attempt'] == str(ATTEMPT)
            and _canonical(binding['identity']) == _canonical(roundtrip['identity']),
            'original workflow or identity mismatch')
    _record(FRAMEWORK, smoke_records[FRAMEWORK], binding['framework'])
    for name in (RESOLUTION + 'manifest.json', 'store-source-copy-disk-budget.json',
                 'store-msix-roundtrip-disk-budget.json'):
        _json(read(name))
    require(trust.verify_attachment(smoke, original_json, original_log) is True,
            'original attachment verification failed')
    for group, name in (('smoke', UNSIGNED), ('smoke', SIGNED),
                        ('wheel', WHEEL_ZIP), ('wheel', RUNTIME)):
        _sidecar(read(name + '.sha256', group), name, records[group][name]['sha256'])
    _json(read(RUNTIME_MANIFEST, 'wheel'))
    _json(trust.runtime_manifest)
    for name in (WHEEL_ZIP, RUNTIME):
        with zipfile.ZipFile(wheel / name) as archive:
            require(_zip_index(archive), 'empty wheel or runtime ZIP')
    require(trust.verify_wheelhouse(wheel / WHEEL_ZIP, trust.lock) is True,
            'original wheelhouse verification failed')
    require(trust.verify_runtime(wheel / RUNTIME, trust.runtime_manifest) is True,
            'original runtime verification failed')
    return records, {'original_lock_sha256': digest(trust.lock),
                     'original_runtime_manifest_sha256': digest(trust.runtime_manifest),
                     'official_runtime_metadata_sha256': records['wheel'][RUNTIME_MANIFEST]['sha256'],
                     'original_smoke_json_sha256': digest(original_json),
                     'original_smoke_log_sha256': digest(original_log)}


def _part_name(group, index):
    return f'{group}.recovery.zip.part{index:06d}'


class _Split:
    """Forward-only ZIP output. No partially written file is ever overwritten."""
    def __init__(self, directory, group):
        self.directory = directory
        self.group = group
        self.parts = []
        self.total = 0
        self.sha = hashlib.sha256()
        self.handle = None

    def tell(self):
        return self.total

    def flush(self):
        if self.handle is not None:
            self.handle.flush()

    def finish_part(self):
        if self.handle is not None:
            self.handle.close()
            self.handle = None
            self.parts.append({'name': self.name, 'size': self.used,
                               'sha256': self.part_sha.hexdigest()})

    def write(self, data):
        view = memoryview(data).cast('B')
        amount = len(view)
        while view:
            if self.handle is None:
                self.name = _part_name(self.group, len(self.parts) + 1)
                self.handle = (self.directory / self.name).open('xb')
                self.used = 0
                self.part_sha = hashlib.sha256()
            block = view[:PART_SIZE - self.used]
            require(self.handle.write(block) == len(block), 'short part write')
            self.sha.update(block)
            self.part_sha.update(block)
            self.used += len(block)
            self.total += len(block)
            view = view[len(block):]
            if self.used == PART_SIZE:
                self.finish_part()
        return amount


def _archive(root, group, output, stamps, records):
    sink = _Split(output, group)
    members = []
    try:
        with zipfile.ZipFile(sink, 'w', compression=zipfile.ZIP_STORED, allowZip64=True) as archive:
            for name in GROUPS[group]:
                info = zipfile.ZipInfo(name, ZERO_TIME)
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | 0o644) << 16
                info.compress_type = zipfile.ZIP_STORED
                info.file_size = records[name]['size']
                with archive.open(info, 'w', force_zip64=True) as target:
                    actual = _read_file(root / name, stamps[name], target)
                require(actual == records[name], 'file changed during repack: ' + name)
                members.append({'name': name, **actual})
    finally:
        sink.finish_part()
    return {'size': sink.total, 'sha256': sink.sha.hexdigest(),
            'parts': sink.parts, 'members': members}


def _verify_archive(output, group, record):
    require(type(record) is dict and set(record) == {'size', 'sha256', 'parts', 'members'}
            and type(record['size']) is int and record['size'] > 0 and _hex(record['sha256'])
            and type(record['parts']) is list and record['parts']
            and type(record['members']) is list, 'invalid archive record')
    components = []
    combined = hashlib.sha256()
    total = 0

    class HashWriter:
        def write(self, block):
            combined.update(block)
            return len(block)

    for index, part in enumerate(record['parts'], 1):
        name = _part_name(group, index)
        path = output / name
        stamp = _stamp(_plain(path))
        require(0 < stamp[3] <= PART_SIZE and
                (index == len(record['parts']) or stamp[3] == PART_SIZE), 'incorrect split boundary')
        _record(name, _read_file(path, stamp, HashWriter()), part)
        total += stamp[3]
        components.append((path, stamp))
    require(total == record['size'] and combined.hexdigest() == record['sha256'],
            'combined archive mismatch')
    with _Joined(components) as source, zipfile.ZipFile(source) as archive:
        infos = archive.infolist()
        require(not archive.comment and tuple(i.filename for i in infos) == GROUPS[group]
                and len(infos) == len(record['members']), 'archive member order mismatch')
        _zip_index(archive)
        next_offset = 0
        for info, member in zip(infos, record['members']):
            require(info.date_time == ZERO_TIME and info.create_system == 3 and
                    info.external_attr == (stat.S_IFREG | 0o644) << 16 and
                    info.compress_type == zipfile.ZIP_STORED and info.file_size == info.compress_size
                    and info.extract_version >= 45 and not info.comment and info.flag_bits == 8,
                    'noncanonical ZIP metadata')
            require(info.header_offset == next_offset, 'unexpected bytes between ZIP entries')
            source.seek(info.header_offset)
            header = source.read(30)
            require(len(header)==30 and header[:4]==b'PK\x03\x04', 'missing local header')
            version,flags,method,mtime,mdate,crc,csize,usize,nlen,xlen=struct.unpack('<5H3I2H',header[4:])
            require((version,flags,method,mtime,mdate,crc,csize,usize,xlen)==
                    (45,8,0,0,33,0,0xffffffff,0xffffffff,20),'wrong ZIP64 local metadata')
            require(source.read(nlen)==info.filename.encode('ascii'),'local name mismatch')
            require(source.read(xlen)==struct.pack('<HHQQ',1,16,0,0),'invalid ZIP64 local extra')
            source.seek(info.compress_size,1)
            require(source.read(24)==struct.pack('<IIQQ',0x08074b50,info.CRC,
                                                info.compress_size,info.file_size),'invalid ZIP64 descriptor')
            next_offset=source.tell()
            h = hashlib.sha256()
            count = 0
            with archive.open(info) as stream:
                while True:
                    block = stream.read(CHUNK)
                    if not block:
                        break
                    h.update(block)
                    count += len(block)
            require(count == info.file_size, 'member size mismatch')
            _record(info.filename, {'size': count, 'sha256': h.hexdigest()}, member)
        require(next_offset==archive.start_dir,'unexpected bytes before central directory')
    for path, stamp in components:
        require(_stamp(_plain(path)) == stamp, 'part changed during verification')
    return [path.name for path, _ in components]


def verify_repack(output, recovery, manifest_sha256):
    """Check the complete transported set against an independently retained digest."""
    output = Path(output).absolute()
    _plain(output, True)
    path = output / MANIFEST
    stamp = _stamp(_plain(path))
    data = _bytes(path, stamp)
    require(_hex(manifest_sha256) and digest(data) == manifest_sha256, 'manifest digest mismatch')
    manifest = _json(data)
    require(_canonical(manifest) == data, 'noncanonical recovery manifest')
    expected = _provenance(recovery)
    require(set(manifest) == set(expected) | {'bindings', 'archives'} and
            all(_canonical(manifest[key]) == _canonical(value) for key, value in expected.items()),
            'recovery provenance mismatch')
    bindings = manifest['bindings']
    require(type(bindings) is dict and set(bindings) == {
        'original_lock_sha256', 'original_runtime_manifest_sha256',
        'official_runtime_metadata_sha256', 'original_smoke_json_sha256', 'original_smoke_log_sha256'} and
        all(_hex(value) for value in bindings.values()), 'invalid source bindings')
    archives = manifest['archives']
    require(type(archives) is dict and set(archives) == set(GROUPS), 'wrong archive set')
    expected_files = [MANIFEST]
    for group in GROUPS:
        expected_files.extend(_verify_archive(output, group, archives[group]))
    _tree(output, expected_files)
    require(_bytes(path, stamp) == data, 'manifest changed during verification')
    smoke = {m['name']: m['sha256'] for m in archives['smoke']['members']}
    wheel = {m['name']: m['sha256'] for m in archives['wheel']['members']}
    require(smoke[UNSIGNED] == UNSIGNED_SHA256 and
            smoke[REPORT] == smoke[ATTACHED + REPORT] == bindings['original_smoke_json_sha256'] and
            smoke[LOG] == smoke[ATTACHED + LOG] == bindings['original_smoke_log_sha256'] and
            wheel[RUNTIME_MANIFEST] == bindings['official_runtime_metadata_sha256'],
            'transport binding mismatch')
    return manifest


def repack(smoke, wheel, candidate_parts, output, recovery, trust):
    """Create fresh local parts. On failure leave partial outputs for inspection."""
    require(type(PART_SIZE) is int and PART_SIZE > 0, 'invalid part size')
    manifest = _provenance(recovery)
    roots = {'smoke': Path(smoke).absolute(), 'wheel': Path(wheel).absolute()}
    output = Path(output).absolute()
    _plain(output.parent, True)
    require(not os.path.lexists(output), 'output already exists')
    for root in roots.values():
        require(root != output and root not in output.parents, 'output inside recovered inputs')
    stamps = {group: _tree(roots[group], names) for group, names in GROUPS.items()}
    records, bindings = _validate(roots['smoke'], roots['wheel'], candidate_parts, trust, stamps)
    for group, names in GROUPS.items():
        require(_tree(roots[group], names) == stamps[group], 'input changed during validation')
    output.mkdir(exist_ok=False)
    _plain(output, True)
    manifest['bindings'] = bindings
    manifest['archives'] = {group: _archive(roots[group], group, output, stamps[group], records[group])
                            for group in GROUPS}
    for group, names in GROUPS.items():
        require(_tree(roots[group], names) == stamps[group], 'input changed during repack')
    data = _canonical(manifest)
    with (output / MANIFEST).open('xb') as target:
        require(target.write(data) == len(data), 'short manifest write')
    expected = digest(data)
    verify_repack(output, recovery, expected)
    return expected
