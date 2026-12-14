"""Encrypt and sign an already-built local C2 FDAT, with no device access.

Produces a research DAT for a separately initialized owner trust policy. A
cryptographically correct container does not establish target trust or boot.
"""
from __future__ import annotations

from array import array
import io
import os
from pathlib import Path
import struct
import sys
import zlib

from .firmwarelocal import MODEL, tools

try:
    import numpy as _np
except ImportError:
    _np = None


def crypto():
    try:
        from Cryptodome.Cipher import AES
        from Cryptodome.Hash import SHA256
        from Cryptodome.PublicKey import RSA
        from Cryptodome.Signature import pkcs1_15
        from Cryptodome.Random import get_random_bytes
    except ImportError:
        from Crypto.Cipher import AES
        from Crypto.Hash import SHA256
        from Crypto.PublicKey import RSA
        from Crypto.Signature import pkcs1_15
        from Crypto.Random import get_random_bytes
    return AES, SHA256, RSA, pkcs1_15, get_random_bytes


def _read_batch(source, limit):
    chunk = source.read(limit)
    if not chunk or len(chunk) == limit:
        return chunk
    parts = [chunk]
    got = len(chunk)
    while got < limit:
        more = source.read(limit - got)
        if not more:
            break
        parts.append(more)
        got += len(more)
    return b''.join(parts)


def encrypt_stream(source, destination, private_key, *, iv=None):
    """CXD90057 k8: 1020-byte payloads, native sums/end flag, CBC, IV, signature."""
    AES, SHA256, _, pkcs1_15, random_bytes = crypto()
    tools()
    from fwtool.sony import constants
    np = _np
    iv = random_bytes(16) if iv is None else iv
    if len(iv) != 16:
        raise ValueError('AES IV must contain 16 bytes')
    cbc = AES.new(constants.key_cxd90057_k8, AES.MODE_CBC, iv)
    ecb = AES.new(constants.key_aes, AES.MODE_ECB)
    digest = SHA256.new()
    plaintext_bytes = 0
    first = True
    batch_plain = 4096 * 1020
    raw = _read_batch(source, batch_plain)
    if not raw:
        raise ValueError('Empty FDAT')
    while raw:
        following = _read_batch(source, batch_plain)
        is_last = not following
        plaintext_bytes += len(raw)
        full, rem = divmod(len(raw), 1020)
        n_blocks = full + (1 if rem else 0)
        if np is not None and n_blocks >= 4:
            frames = np.full((n_blocks, 1024), 0xff, dtype=np.uint8)
            if full:
                frames[:full, 4:] = np.frombuffer(raw, dtype=np.uint8, count=full * 1020).reshape(full, 1020)
            if rem:
                frames[full, 4:4 + rem] = np.frombuffer(raw, dtype=np.uint8, offset=full * 1020, count=rem)
            words = frames.view('<u2')
            words[:, 1] = 1020
            if rem:
                words[full, 1] = rem
            if is_last:
                words[-1, 1] |= 0x8000
            words[:, 0] = words[:, 1:].sum(axis=1, dtype=np.uint64) & 0xffff
            batch_bytes = frames.tobytes()
        else:
            batch = bytearray()
            for idx in range(n_blocks):
                part = raw[idx * 1020 : (idx + 1) * 1020]
                last_block = is_last and idx == n_blocks - 1
                block = struct.pack('<H', len(part) | (0x8000 if last_block else 0)) + part
                if len(block) < 1022:
                    block += b'\xff' * (1022 - len(block))
                words = array('H', block)
                if sys.byteorder != 'little':
                    words.byteswap()
                batch += struct.pack('<H', sum(words) & 0xffff) + block
            batch_bytes = bytes(batch)
        if first:
            encrypted = ecb.encrypt(batch_bytes[:512]) + cbc.encrypt(batch_bytes[512:])
            first = False
        else:
            encrypted = cbc.encrypt(batch_bytes)
        destination.write(encrypted)
        digest.update(encrypted)
        raw = following
    destination.write(iv)
    digest.update(iv)
    signature = pkcs1_15.new(private_key).sign(digest)
    if len(signature) != 256:
        raise ValueError('Expected an RSA-2048 signature')
    destination.write(signature)
    return dict(plaintext_bytes=plaintext_bytes)


def verify_container(path, public_bytes, *, expected_plaintext=None):
    """Verify outer CRC, actual RSA signature and every native encrypted block."""
    _, SHA256, RSA, pkcs1_15, _ = crypto()
    fdat, dat, _, _ = tools()
    public = RSA.import_key(public_bytes)
    with Path(path).open('rb') as stream:
        outer = dat.readDat(stream)
        payload = outer.firmwareData
        payload.seek(0, 2)
        size = payload.tell()
        if size < 1296 or (size-272) % 1024:
            raise ValueError('Invalid signed C2 FDAT length')
        payload.seek(0)
        digest = SHA256.new()
        remaining = size-256
        while remaining:
            block = payload.read(min(4<<20,remaining))
            if not block:
                raise ValueError('Truncated signed stream')
            digest.update(block)
            remaining -= len(block)
        pkcs1_15.new(public).verify(digest,payload.read(256))
        # Use the pre-existing independent fwtool decrypter for readback.
        decoded = fdat._crypters['CXD90057_k8']().decrypt(payload)
        decoded.seek(0)
        prefix = decoded.read(fdat.FdatHeader.size)
        plaintext_bytes = len(prefix)
        expected = Path(expected_plaintext).open('rb') if expected_plaintext is not None else None
        try:
            if expected is not None and expected.read(len(prefix)) != prefix:
                raise ValueError('Signed candidate plaintext readback differs')
            while block := decoded.read(4 << 20):
                plaintext_bytes += len(block)
                if expected is not None and expected.read(len(block)) != block:
                    raise ValueError('Signed candidate plaintext readback differs')
            if expected is not None and expected.read(1):
                raise ValueError('Signed candidate plaintext readback differs')
        finally:
            if expected is not None:
                expected.close()
        # Only the header is buffered. Validate its extents against all decoded bytes.
        header = fdat.readFdat(io.BytesIO(prefix), fileSize=plaintext_bytes)
        if header.model != MODEL:
            raise ValueError('Signed candidate is not ILCE-7CM2')
    return dict(model='ILCE-7CM2',version=header.version,outer_crc_valid=True,
                rsa_signature_valid=True,native_block_checksums_valid=True,
                plaintext_bytes=plaintext_bytes,plaintext_byte_readback=expected_plaintext is not None)


def sign_candidate(plaintext, official_container, private_key_path, public_key_path, output):
    """Preserve the source DAT metadata and replace only FDAT and its outer CRC."""
    _, _, RSA, _, _ = crypto()
    fdat, dat, _, _ = tools()
    plaintext, official_container, output = map(Path, (plaintext,official_container,output))
    private = RSA.import_key(Path(private_key_path).read_bytes())
    public_bytes = Path(public_key_path).read_bytes()
    public = RSA.import_key(public_bytes)
    if not private.has_private() or public.has_private() or private.size_in_bits()!=2048:
        raise ValueError('Select a paired RSA-2048 private key and public-only PEM')
    if (private.n,private.e)!=(public.n,public.e):
        raise ValueError('Signing private key does not match the selected public key')
    with plaintext.open('rb') as source:
        header = fdat.readFdat(source)
        if header.model!=MODEL:
            raise ValueError('Select an ILCE-7CM2 FDAT')
    plaintext_size = plaintext.stat().st_size
    if not plaintext_size:
        raise ValueError('Empty FDAT')
    encrypted_size = ((plaintext_size+1019)//1020)*1024+272
    output.parent.mkdir(parents=True,exist_ok=True)
    created=False
    try:
        with official_container.open('rb') as original,output.open('xb') as dest:
            created=True
            dat.readDat(original)
            original.seek(0)
            chunks,_ = dat.readChunks(original)
            if [kind for kind,_ in chunks].count(b'FDAT')!=1 or chunks[-1][0]!=b'DEND':
                raise ValueError('Expected exactly one FDAT and a final DEND')
            crc = 0
            def write(data):
                nonlocal crc
                dest.write(data)
                crc = zlib.crc32(data,crc)
            write(dat.datHeaderMagic)
            for kind,contents in chunks:
                if kind==b'DEND':
                    dest.write(struct.pack('>I4sI',4,b'DEND',crc&0xffffffff))
                elif kind==b'FDAT':
                    write(struct.pack('>I4s',encrypted_size,kind))
                    written = 0
                    class Sink:
                        def write(self, data):
                            nonlocal written
                            written += len(data)
                            write(data)
                    with plaintext.open('rb') as source:
                        result=encrypt_stream(source,Sink(),private)
                    if written != encrypted_size or result['plaintext_bytes'] != plaintext_size:
                        raise ValueError('Plaintext FDAT changed length during encryption')
                else:
                    contents.seek(0,2);size=contents.tell();contents.seek(0)
                    write(struct.pack('>I4s',size,kind))
                    while block:=contents.read(65536):write(block)
            dest.flush()
            os.fsync(dest.fileno())
        checked=verify_container(output,public_bytes,expected_plaintext=plaintext)
    except BaseException:
        if created:output.unlink(missing_ok=True)
        raise
    return dict(schema='a7c2-owner-signed-candidate/1',camera_io=False,phase='SIGNED_OFFLINE_CANDIDATE',
                candidate=str(output),
                trust_policy_required='same owner public-key pin installed separately',
                device_trust_initialized=False,card_flash_verified=False,device_ready=False,
                **(checked|result))
