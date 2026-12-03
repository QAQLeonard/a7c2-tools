"""Offline checks for the outer Sony update container, before FDAT decoding."""
import io
import struct
import zlib

import pytest

from desktopapp import firmwarelocal


CHUNKS = (
    (b'DATV', struct.pack('>HH', 0x100, 0)),
    (b'PROV', struct.pack('>Hxx', 0x100)),
    (b'UDID', struct.pack('>IHHBxxx', 1, 0x0e8a, 0x054c, 1)),
    (b'FDAT', b'fixture'),
)


def container(chunks=CHUNKS):
    _, dat, _, _ = firmwarelocal.tools()
    data = bytearray(dat.datHeaderMagic)
    for kind, payload in chunks:
        data.extend(struct.pack('>I4s', len(payload), kind))
        data.extend(payload)
    return bytes(data) + struct.pack('>I4sI', 4, b'DEND', zlib.crc32(data))


def read(data):
    _, dat, _, _ = firmwarelocal.tools()
    return dat.readDat(io.BytesIO(data))


def test_unknown_metadata_chunks_keep_their_existing_compatibility():
    result = read(container(((b'NOTE', b'one'), *CHUNKS, (b'NOTE', b'two'))))
    assert result.normalUsbDescriptors == [(0x054c, 0x0e8a)]
    assert result.firmwareData.read() == b'fixture'


def test_raw_chunk_reader_checks_crc_and_returns_unconsumed_chunks():
    _, dat, _, _ = firmwarelocal.tools()
    data = container()
    chunks, length = dat.readChunks(io.BytesIO(data))
    assert length == len(data)
    assert chunks[-1][1].read() == data[-4:]
    damaged = data[:-1] + bytes([data[-1] ^ 1])
    with pytest.raises(ValueError, match='checksum'):
        dat.readChunks(io.BytesIO(damaged))


@pytest.mark.parametrize('data', [
    b'', container()[:12], container()[:-9], container()[:-1],
    container() + b'additional bytes',
], ids=['empty', 'partial-header', 'partial-DEND', 'partial-crc', 'trailing-data'])
def test_incomplete_or_nonterminal_dat_rejected(data):
    with pytest.raises(ValueError, match='DAT'):
        read(data)


@pytest.mark.parametrize('chunks', [
    CHUNKS[:-1], (*CHUNKS, CHUNKS[-1]), (*CHUNKS, CHUNKS[0]),
    ((b'DATV', b''), *CHUNKS[1:]),
    (CHUNKS[0], (b'PROV', b''), *CHUNKS[2:]),
    (*CHUNKS[:2], (b'UDID', b''), CHUNKS[-1]),
    (*CHUNKS[:2], (b'UDID', struct.pack('>I', 1)), CHUNKS[-1]),
    (*CHUNKS[:2], (b'UDID', struct.pack('>IHHBxxx', 1, 0x0e8a, 0x054c, 3)), CHUNKS[-1]),
], ids=['missing-FDAT', 'duplicate-FDAT', 'duplicate-DATV', 'short-DATV',
        'short-PROV', 'short-UDID', 'short-descriptor-table', 'unknown-descriptor-mode'])
def test_required_dat_metadata_is_unambiguous_and_complete(chunks):
    with pytest.raises(ValueError, match='DAT'):
        read(container(chunks))
