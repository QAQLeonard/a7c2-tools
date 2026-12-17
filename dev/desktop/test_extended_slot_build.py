"""12/18-slot builds extend the PP defaults, so the finished firmware grows."""
import io
from pathlib import Path
import shutil
import stat
import struct
import tarfile
from types import SimpleNamespace
import zlib

import pytest

from desktopapp import firmwarelocal

PP = '0110_backup/SYSIPSX-DSLR/PP/'


def _sum(members):
    return ''.join(f'0,{zlib.crc32(raw):08x},{len(raw):08x},000001a4,0,0,root,root,-1,-1,{name.split("/", 1)[1]},\n'
                   for name, raw in members.items()).encode('ascii')


def _source(path):
    from desktopapp import firmwarewbi
    images = {name: b'image-data' for name in (*firmwarelocal.IMAGE_NAMES.values(), firmwarewbi.IMAGE_NAME)}
    defaults = {PP + ('CX89700_ALLLANG.bin' if i == 0 else f'region-{i}.bin'): b'settings' for i in range(12)}
    members = {**images, **defaults, '0100_sum/backup.sum': _sum(defaults), '0100_sum/part_image.sum': _sum(images)}
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode='w') as target:
        for name, raw in members.items():
            row = tarfile.TarInfo(name)
            row.size = len(raw)
            target.addfile(row, io.BytesIO(raw))
    header = bytearray(512)
    struct.pack_into('<2I', header, 0x30, 512, len(archive.getvalue()))
    path.write_bytes(bytes(header) + archive.getvalue())
    return path


class _Header:
    size = 512

    @staticmethod
    def unpack(stream):
        offset, size = struct.unpack_from('<2I', stream.read(512), 0x30)
        return SimpleNamespace(firmwareOffset=offset, firmwareSize=size)


def _read_fdat(stream):
    stream.seek(0)
    raw = stream.read()
    offset, size = struct.unpack_from('<2I', raw, 0x30)
    return SimpleNamespace(model=firmwarelocal.MODEL, version=f'{raw[0x21]:x}.{raw[0x20]:02x}',
                           firmware=io.BytesIO(raw[offset:offset + size]))


def _build(tmp_path, monkeypatch, extension):
    """Run the real build() around stand-ins for Sony's components and image tools."""
    from desktopapp import firmwarefeatures, firmwarespace, firmwarewbi, imageedit, lookidentity, sshboot
    from desktopapp.screenreader import NAMES
    from looktool import devicesession, fixedbankcode

    def entries(rows):
        return [SimpleNamespace(path=name, mode=stat.S_IFREG | 0o644, size=len(raw), contents=io.BytesIO(raw))
                for name, raw in rows]

    def edit_images(originals, files, directory):
        directory.mkdir()
        edited = {role: directory / (role + '.img') for role in firmwarelocal.IMAGE_NAMES}
        for path in edited.values():
            path.write_bytes(b'IMAGE-DATA')
        return edited

    def prepare_api(target, directory, zig, *, sound_available):
        directory.mkdir()
        (directory / 'a7c2-api').write_bytes(b'API')
        return {}

    usr = [('lib/appFw.so', b'AP'), *((f'share/app/image_{i:02d}_32_IPSX.uxc', b'UXC')for i in range(3)),
           *((f'share/screenreader/{name}', b'audio')for name in NAMES)]
    monkeypatch.setattr(firmwarelocal, 'source_header', lambda source: None)
    monkeypatch.setattr(firmwarelocal, 'decode', lambda source, target: {'bytes': shutil.copyfile(source, target).stat().st_size})
    monkeypatch.setattr(firmwarelocal, 'tools', lambda: (
        SimpleNamespace(FdatHeader=_Header, readFdat=_read_fdat), None,
        SimpleNamespace(readExt2=lambda stream: entries(usr)),
        SimpleNamespace(readFat=lambda stream: entries([('cpapp-b.bin', b'CP')]))))
    monkeypatch.setattr(firmwarelocal, 'patch_defaults', lambda raw, *args, **kwargs: raw)
    monkeypatch.setattr(imageedit, 'check_environment', lambda: None)
    monkeypatch.setattr(imageedit, 'edit_images', edit_images)
    monkeypatch.setattr(devicesession, 'modules', lambda: (None, SimpleNamespace(backup_records=lambda raw: [{}, {}])))
    monkeypatch.setattr(fixedbankcode, 'present', lambda raw: False)
    monkeypatch.setattr(firmwarewbi, 'invalidate_packaged_wbi', lambda *args: dict(changed_offsets=[]))
    monkeypatch.setattr(firmwarewbi, 'audit_packaged_wbi', lambda *args: {})
    monkeypatch.setattr(firmwarespace, 'report', lambda *args: {})
    monkeypatch.setattr(sshboot, 'prepare_api', prepare_api)
    monkeypatch.setattr(lookidentity, 'extend_defaults', lambda raw, slots: (raw + extension, dict(mapping={})))
    # image_00_23 is not in the source, so build() also records it as a new baseline file.
    monkeypatch.setattr(firmwarefeatures, 'compose', lambda current, records, args: (
        dict(current), [{}, {}], [], {'/share/app/image_00_23_IPSX.uxc': b'PORTRAIT'},
        dict(features=firmwarefeatures.options(args), look_identity=dict(slots=12, defaults=dict(mapping={})))))

    source = _source(tmp_path / 'official.DAT')
    job = tmp_path / 'job'
    job.mkdir()
    report = firmwarelocal.build(dict(sony_firmware=str(source), workspace=str(tmp_path / 'out'),
                                      custom_looks=True, custom_slots=12, ssh=False), job)
    return source, report


@pytest.mark.parametrize('extension,growth', [(b'', 0), (b'x' * 100, 0), (b'x' * 600, 12 * 512)])
def test_firmware_grows_only_with_its_extended_defaults(tmp_path, monkeypatch, extension, growth):
    source, report = _build(tmp_path, monkeypatch, extension)
    candidate = Path(report['candidate'])
    assert candidate.parent == (tmp_path / 'out').resolve()
    assert candidate.stat().st_size == source.stat().st_size + growth
    with candidate.open('rb') as stream:
        header = _Header.unpack(stream)
        assert header.firmwareOffset + header.firmwareSize == candidate.stat().st_size
        with tarfile.open(fileobj=_read_fdat(stream).firmware) as archive:
            for i in range(1, 12):
                assert archive.extractfile(f'{PP}region-{i}.bin').read() == b'settings' + extension
    saved = Path(report['workspace']) / 'baseline/images/image_00_23_IPSX.uxc'
    assert saved.read_bytes() == b'PORTRAIT'


def test_unexplained_archive_growth_is_still_refused(tmp_path, monkeypatch):
    from desktopapp import firmwarearchive
    replace = firmwarearchive.replace_members

    def longer(source, replacements, destination):
        report = replace(source, replacements, destination)
        with Path(destination).open('ab') as target:
            target.write(bytes(512))
        return report

    monkeypatch.setattr(firmwarearchive, 'replace_members', longer)
    with pytest.raises(ValueError, match='length'):
        _build(tmp_path, monkeypatch, b'x' * 600)
