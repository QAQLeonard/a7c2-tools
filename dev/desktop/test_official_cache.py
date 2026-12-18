"""Exercise local reference publication with synthetic update archives."""
import io
import base64
import hashlib
import json
import tarfile
import zlib

import pytest

from desktopapp import firmwarelocal, official


def source_file(path, marker=b'A', *, valid=True):
    app = b'\x7fELF' + bytes(14) + b'\xb7\x00' if valid else b'invalid ELF'
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode='w:') as output:
        for name, data in zip(official.FILES, (app, b'CP' + marker, b'Settings')):
            member = tarfile.TarInfo(name)
            member.size = len(data)
            output.addfile(member, io.BytesIO(data))
    archive.seek(0)
    fdat, _, _, _ = firmwarelocal.tools()
    with path.open('w+b') as output:
        fdat.writeFdat(fdat.FdatFile(official.MODEL, 0x20, '2.01', False,
                                    archive, io.BytesIO()), output)
    return path


@pytest.mark.parametrize('select_root', [False, True])
def test_prepared_reference_stays_pinned_after_next_import(tmp_path, select_root):
    cache = tmp_path / 'cache'
    first = official.prepare(source_file(tmp_path / 'first.fdat'), cache)
    selected = official.prepare(cache) if select_root else first

    official.prepare(source_file(tmp_path / 'second.fdat', b'B'), cache)

    assert official.load(selected['cache'])['cpapp-b.bin'] == b'CPA'
    assert official.load(cache)['cpapp-b.bin'] == b'CPB'


def test_interrupted_copy_preserves_current_generation(tmp_path, monkeypatch):
    cache = tmp_path / 'cache'
    official.prepare(source_file(tmp_path / 'first.fdat'), cache)
    second = source_file(tmp_path / 'second.fdat', b'B')
    before = set(cache.iterdir())

    def interrupt_copy(source, output):
        output.write(source.read(1))
        raise KeyboardInterrupt

    monkeypatch.setattr(official.shutil, 'copyfileobj', interrupt_copy)
    with pytest.raises(KeyboardInterrupt):
        official.prepare(second, cache)

    assert set(cache.iterdir()) == before
    assert official.load(cache)['cpapp-b.bin'] == b'CPA'


def test_rejected_reference_preserves_current_generation(tmp_path):
    cache = tmp_path / 'cache'
    official.prepare(source_file(tmp_path / 'first.fdat'), cache)
    second = source_file(tmp_path / 'second.fdat', b'B', valid=False)
    before = set(cache.iterdir())

    with pytest.raises(ValueError, match='AArch64 ELF'):
        official.prepare(second, cache)

    assert set(cache.iterdir()) == before
    assert official.load(cache)['cpapp-b.bin'] == b'CPA'


def test_short_copy_rejected_before_publication(tmp_path, monkeypatch):
    cache = tmp_path / 'cache'
    official.prepare(source_file(tmp_path / 'first.fdat'), cache)
    second = source_file(tmp_path / 'second.fdat', b'B')
    before = set(cache.iterdir())
    copy = official.shutil.copyfileobj

    def short_copy(source, output):
        if output.name.endswith('cpapp-b.bin'):
            output.write(source.read(1))
        else:
            copy(source, output)

    monkeypatch.setattr(official.shutil, 'copyfileobj', short_copy)
    with pytest.raises(ValueError, match='Incomplete original firmware cache'):
        official.prepare(second, cache)

    assert set(cache.iterdir()) == before
    assert official.load(cache)['cpapp-b.bin'] == b'CPA'


@pytest.mark.parametrize('after_replace', [False, True])
def test_interrupted_pointer_update_leaves_complete_reference(tmp_path, monkeypatch, after_replace):
    cache = tmp_path / 'cache'
    first = official.prepare(source_file(tmp_path / 'first.fdat'), cache)
    second = source_file(tmp_path / 'second.fdat', b'B')
    replace = official.Path.replace

    def interrupt_replace(path, target):
        if target.name != 'current.json':
            return replace(path, target)
        if after_replace:
            replace(path, target)
        raise KeyboardInterrupt

    monkeypatch.setattr(official.Path, 'replace', interrupt_replace)
    with pytest.raises(KeyboardInterrupt):
        official.prepare(second, cache)

    assert official.load(first['cache'])['cpapp-b.bin'] == b'CPA'
    assert official.load(cache)['cpapp-b.bin'] == (b'CPB' if after_replace else b'CPA')


@pytest.mark.parametrize('variation', ['valid', 'oversized', 'trailing', 'truncated'])
def test_recovery_region_enforces_exact_inflated_extent(tmp_path, monkeypatch, variation):
    raw = b'stock'
    region = dict(offset=3, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
    expected = dict(model='ILCE-7CM2', version='2.01', programs={'appFw.so': {'regions': [region]}}, color_units={})
    monkeypatch.setattr(official, 'layout', lambda: expected)
    packed = zlib.compress(raw)
    if variation == 'oversized':
        packed = zlib.compress(raw * 1024)
    if variation == 'trailing':
        packed += b'extra'
    if variation == 'truncated':
        packed = packed[:-1]
    supplied = dict(region, zlib_base64=base64.b64encode(packed).decode('ascii'))
    reference = dict(expected, schema='a7c2-factory-regions/1', programs={'appFw.so': {'regions': [supplied]}})
    path = tmp_path/'reference.json'
    path.write_text(json.dumps(reference), encoding='utf-8')
    if variation == 'valid':
        assert official.load_restore(path) == reference
    else:
        with pytest.raises(ValueError, match='contents differ'):
            official.load_restore(path)
