"""Remove private test material from corresponding sources without changing built binaries.

Operate on verified local source archives. Never extract, execute, or decrypt them.
The caller must also review the final nested distribution and its Docker layers.
"""
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import tarfile
import tempfile
import zipfile


def sha(path):
    with path.open('rb') as fp:
        return hashlib.file_digest(fp, 'sha256').hexdigest()


def key_material(data):
    # A parser mentioning the PEM label without an encoded body is not a key.
    if b'-----BEGIN' not in data:
        return False
    for start in re.finditer(rb'-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY(?: BLOCK)?-----', data):
        body = data[start.end():start.end()+8192].split(b'-----END ', 1)[0]
        if re.search(rb'[a-zA-Z0-9+/]{36,}', body):
            return True
    return False


def fixture_reason(name, data):
    path = PurePosixPath(name.lower())
    test = any(part in ('test', 'tests', 'testsuite', 'dummyserver', 'demos', 'fuzz', 'pjlib-test',
                        'fixtures', 'testdata', 'test data', 'test cases', 'testing') for part in path.parts)
    # Go ships its own examples in *_test.go beside library sources.
    test = test or (name.startswith('gcc-') and '/libgo/go/' in name and name.endswith('_test.go'))
    key = path.suffix in ('.key', '.pkcs8', '.pk8', '.p12', '.pfx', '.jks', '.ppk') or key_material(data)
    if path.suffix == '.pem' and b'PRIVATE KEY-----' in data:
        key = True  # Including deliberately malformed and narrow-column PEM tests.
    if path.suffix in ('.der', '.bin') and ('key' in path.name or b'\x02\x01\x00\x02\x82' in data[:12]):
        key = True
    if key:
        # These two exact upstream tutorials embed example keys. Omit the
        # documents and record their digests, reject any unreviewed changes.
        tutorials = {
            'cryptography-51.0.1/docs/hazmat/primitives/asymmetric/serialization.rst':
                '259e0367b72ba50f195fe3daf1bc0ffdb344758d88f21ef1fb2659afcfe20666',
            'cryptography-51.0.1/docs/x509/ocsp.rst':
                '2af7c3d9c5cd60b7b2179fec15b88fd51037ab5915ba543ed4d0fb5a2a713ca0',
        }
        if name in tutorials and hashlib.sha256(data).hexdigest() == tutorials[name]:
            return 'private-key-tutorial'
        sample = (('/apps/' in name and path.suffix == '.pem' and name.startswith('openssl-'))
                  or (name.startswith('pjproject-') and '/pjlib/build/' in name and path.suffix in ('.pem', '.key', '.p12'))
                  or (name.startswith('websockets-') and '/example/tls/' in name and path.name == 'localhost.pem')
                  or path.name == 'voip_temporarykey.pfx')
        if not test and not sample:
            raise ValueError('Unexpected private material outside test data: '+name)
        return 'private-key-fixture'
    if data.startswith(b'PK\x03\x04') and zipfile.is_zipfile(io.BytesIO(data)):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            if any(entry.flag_bits & 1 for entry in z.infolist()):
                if not test:
                    raise ValueError('Opaque archive outside test data: '+name)
                return 'encrypted-test-archive'
    # Malformed, truncated or deliberately oversized inputs identified during the
    # recursive review. Their original checksums remain available for verification.
    if test and (
            ('/tests/files/' in name and path.suffix == '.xz'
             and path.name.startswith(('bad-', 'unsupported-', 'good-0pad-empty.')))
            or '/testsuite/unzip_bad_lzma_' in name
            or (name.startswith('cpython-source-deps-f352c43aabc05ba2de97ab32c27cc9631055b92b/test/')
                and path.parent.name in ('cve-2002-0059', 'cve-2004-0797', 'cve-2005-1849', 'cve-2005-2096')
                and path.name == 'test.gz')
            or ('/tests/testfile-dwp-' in name and 'index-overflow.dwp.bz2' in name)
            or '/archivetestdata/recursion.tar' in name
            or (name.startswith('zstd-') and (data.startswith(b'\x28\xb5\x2f\xfd') or path.name == 'hufts-segv.gz'))
            or ('/packagecache/zlib-1.2.8' in name and (name.endswith('wrap.zip') or name.endswith('tar.gz')))):
        return 'opaque-test-vector'
    return None


def review_tar(path):
    skipped = {}
    total = 0
    seen = set()
    # Use the seekable decompressor to support concatenated xz streams.
    with tarfile.open(path, mode='r:*') as archive:
        for entry in archive:
            name = PurePosixPath(entry.name)
            if name.is_absolute() or '..' in name.parts:
                raise ValueError('Unsafe member in source archive')
            if not entry.isfile():
                continue
            total += entry.size
            if entry.name in seen or len(seen) >= 500000 or entry.size > 128*1024**2 or total > 4*1024**3:
                raise ValueError('Ambiguous name or oversized source archive: '+path.name)
            seen.add(entry.name)
            data = archive.extractfile(entry).read()
            reason = fixture_reason(entry.name, data)
            if reason:
                skipped[entry.name] = {'reason': reason, 'bytes': entry.size,
                                       'sha256': hashlib.sha256(data).hexdigest()}
    return skipped


def copy_reviewed(source, target, skipped):
    # Use a different name even if the upstream file was itself gzip-compressed.
    with (tarfile.open(source, mode='r:*') as archive, target.open('xb') as out,
          gzip.GzipFile(filename='', fileobj=out, mode='wb', compresslevel=5, mtime=0) as gz,
          tarfile.open(fileobj=gz, mode='w|') as clean):
        for entry in archive:
            if entry.name in skipped:
                continue
            if entry.isdev():
                raise ValueError('Device node in source archive')
            entry.uid = entry.gid = entry.mtime = 0
            entry.uname = entry.gname = ''
            entry.pax_headers = {}
            clean.addfile(entry, archive.extractfile(entry) if entry.isfile() else None)


def reviewed_source(path, work, key, report):
    if not path.name.endswith(('.tar.gz', '.tgz', '.tar.bz2', '.tar.xz', '.tar')):
        if key_material(path.read_bytes()):
            raise ValueError('Private material in source file: '+key)
        return path, key
    before = sha(path)
    removed = review_tar(path)
    if not removed:
        return path, key
    published = key+'.reviewed.tar.gz'
    replacement = work / (hashlib.sha256(key.encode()).hexdigest()+'.tar.gz')
    copy_reviewed(path, replacement, removed)
    if sha(path) != before or review_tar(replacement):
        raise ValueError('Source changed or review incomplete')
    report[key] = {'upstream_sha256': before, 'delivered': published,
                   'delivered_sha256': sha(replacement), 'omitted': removed}
    return replacement, published


def bundle(sources, output, scratch=None):
    report = {}
    with (tempfile.TemporaryDirectory(dir=scratch) as temp, output.open('xb') as out,
          gzip.GzipFile(filename='', fileobj=out, mode='wb', mtime=0) as gz,
          tarfile.open(fileobj=gz, mode='w|') as archive):
        for path in sorted(sources.rglob('*')):
            if path.is_symlink():
                raise ValueError('Link in corresponding sources')
            if not path.is_file():
                continue
            key = path.relative_to(sources).as_posix()
            path, key = reviewed_source(path, Path(temp), key, report)
            entry = tarfile.TarInfo('sources/'+key)
            entry.size = path.stat().st_size
            with path.open('rb') as content:
                archive.addfile(entry, content)
        note = {'schema': 1, 'archives': report, 'rebuild': (
            'Source URLs and hashes refer to original upstream files. Archives suffixed .reviewed.tar.gz '
            'exclude the listed non-runtime test files. To rebuild against exact upstream hashes, '
            'use SOURCE-INVENTORY.json and the per-package receipt.json in an isolated private workspace. '
            'Verify sha256 and Alpine APKBUILD sha512 before using any source. Never redistribute test keys.')}
        data = (json.dumps(note, indent=2, sort_keys=True)+'\n').encode()
        info = tarfile.TarInfo('sources/SOURCE-REVIEW.json')
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return report
