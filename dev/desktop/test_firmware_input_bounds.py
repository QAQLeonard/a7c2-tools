import io
import os
import zlib

import pytest

from desktopapp import firmwarelocal, official


def sample_fdat(model=firmwarelocal.MODEL, version='2.01'):
    fdat, _, _, _ = firmwarelocal.tools()
    stream = io.BytesIO()
    fdat.writeFdat(fdat.FdatFile(
        model, 0x20, version, False,
        io.BytesIO(b'firmware'), io.BytesIO(b'filesystem'),
    ), stream)
    return stream.getvalue()


def test_valid_fdat_keeps_both_sections_readable():
    fdat, _, _, _ = firmwarelocal.tools()
    contents = fdat.readFdat(io.BytesIO(sample_fdat()))
    assert contents.firmware.read() == b'firmware'
    assert contents.fs.read() == b'filesystem'


@pytest.mark.parametrize('whence, offset', [
    (os.SEEK_SET, 11), (os.SEEK_CUR, 11), (os.SEEK_END, 1),
])
def test_section_seek_past_end_reads_eof(whence, offset):
    fdat, _, _, _ = firmwarelocal.tools()
    section = fdat.readFdat(io.BytesIO(sample_fdat())).fs
    section.seek(offset, whence)
    assert section.read(1) == b''
    section.seek(-4, os.SEEK_END)
    assert section.read() == b'stem'


def test_section_seek_before_start_stays_in_section():
    fdat, _, _, _ = firmwarelocal.tools()
    section = fdat.readFdat(io.BytesIO(sample_fdat())).firmware
    section.seek(-1, os.SEEK_CUR)
    assert section.read() == b'firmware'


@pytest.mark.parametrize('consumer', ['build', 'restore'])
def test_truncated_fdat_rejected_at_input(tmp_path, consumer):
    source = tmp_path / 'source.fdat'
    source.write_bytes(sample_fdat()[:-1])
    with pytest.raises(ValueError, match='FDAT'):
        if consumer == 'build':
            firmwarelocal.decode(source, tmp_path / 'decoded.bin')
        else:
            with official.firmware(source):
                pytest.fail('Incomplete recovery source accepted')


def test_short_fdat_header_has_clear_error():
    fdat, _, _, _ = firmwarelocal.tools()
    with pytest.raises(ValueError, match='FDAT'):
        fdat.readFdat(io.BytesIO(fdat.fdatHeaderMagic))


def test_out_of_bounds_second_filesystem_is_rejected():
    fdat, _, _, _ = firmwarelocal.tools()
    data = sample_fdat()
    header = fdat.FdatHeader.unpack(data)
    entry = fdat.FdatFileSystemHeader
    table = bytearray(header.fileSystemHeaders)
    table[entry.size:2 * entry.size] = entry.pack(modeType=b'P', offset=len(data), size=1)
    header = header._replace(fileSystemHeaders=bytes(table))
    checksum = zlib.crc32(fdat.FdatHeader.pack(**header._asdict())[12:])
    data = (fdat.FdatHeader.pack(**header._replace(checksum=checksum)._asdict())
            + data[fdat.FdatHeader.size:])
    with pytest.raises(ValueError, match='FDAT section'):
        fdat.readFdat(io.BytesIO(data))


@pytest.mark.parametrize('model, version', [
    (firmwarelocal.MODEL + 1, '2.01'), (firmwarelocal.MODEL, '2.00'),
])
def test_recovery_checks_model_and_version_of_the_snapshot_it_uses(monkeypatch, model, version):
    fdat, _, _, _ = firmwarelocal.tools()
    stream = io.BytesIO(sample_fdat())
    changed = sample_fdat(model, version)
    read = fdat.readFdat

    def read_and_change_source(file):
        contents = read(file)
        if file is stream:
            stream.seek(0)
            stream.write(changed)
        return contents

    class Source:
        def open(self, mode):
            return stream

    monkeypatch.setattr(fdat, 'readFdat', read_and_change_source)
    with pytest.raises(ValueError, match='ILCE-7CM2 2.01'):
        with official.firmware(Source()):
            pytest.fail('Recovery accepted a snapshot for another model or firmware version')
