"""Offline AArch64 emulation checks for the shipped probe.so and runtime.so workers."""
import hashlib
import json
from pathlib import Path
import struct

import pytest

from native_worker_fixture import run_worker

ROOT = Path(__file__).resolve().parents[2]
FL23_ASSETS = ROOT / 'src/fl23/assets'
RUNTIME_ASSETS = ROOT / 'src/camera_runtime/assets'

BASE = 0x7f00000000
MAPS = (
    f'{BASE:x}-{BASE + 0x51a7000:x} r-xp 00000000 00:01 12 /usr/lib/appFw.so\n'
    f'{BASE + 0x51b7000:x}-{BASE + 0x9900000:x} rw-p 051a7000 00:01 12 /usr/lib/appFw.so\n'
).encode()
OFFSETS = (0x3528804, 0x4b2ed19, 0x59892b8, 0x5989370, 0x4b4a5e4, 0x4b3b544)
LENGTHS = (112, 2, 40, 40, 12, 12)
PROBE_HEADER = '<8sIIqqqqQIIII'
RUNTIME_HEADER = '<8sIIqqqQII'


def _cstr(cpu, ptr):
    out = bytearray()
    while True:
        b = bytes(cpu.mem_read(ptr + len(out), 1))
        if b == b'\0':
            return out.decode('ascii')
        out += b


def _emulate(worker_path, *, eintr_pread=0, split_pread=False, eintr_write=0, split_write=False, truncate_region=None):
    files = {
        '/proc/self/maps': MAPS,
        '/proc/mounts': b'/dev/root / ext4 ro 0 0\n',
        '/proc/self/cmdline': b'/usr/bin/app\0',
        '/sys/power/image_mode': b'snapshot\n',
        '/sys/power/image_dev': b'0:0\n',
        '/proc/uptime': b'123.45 234.56\n',
        '/proc/sys/kernel/random/boot_id': b'11111111-2222-3333-4444-555555555555\n',
        '/tmp/jiritsu/libJit.so': b'own',
    }
    mem_regions = {BASE + 0x5bc35b0: struct.pack('<I', 16)}
    disk_regions = {}
    for idx, (off, length) in enumerate(zip(OFFSETS, LENGTHS)):
        va = BASE + off + (0x10000 if off >= 0x51a7718 else 0)
        blob = bytes(((idx + 1) * 17 + j) & 0xff for j in range(length))
        if truncate_region == idx:
            blob = blob[: max(1, length // 2)]
        mem_regions[va] = blob
        disk_regions[off] = blob

    handles = {}
    outputs = {}
    eintr_pread_left = [eintr_pread]
    eintr_write_left = [eintr_write]
    pread_calls = [0]
    write_calls = [0]

    def read_region(regions, addr, size):
        for start, data in regions.items():
            if start <= addr < start + len(data):
                chunk = data[addr - start : addr - start + size]
                if split_pread and len(chunk) > 1:
                    chunk = chunk[: max(1, len(chunk) // 2)]
                return chunk
        for start, data in regions.items():
            if start + len(data) <= addr <= start + 128:
                return b''
        raise AssertionError(f'unexpected pread offset {hex(addr)}')

    def syscall(uc, op, args):
        if op == 172:
            return 47
        if op == 175:
            return 0
        if op == 35:
            assert _cstr(uc, args[1]) == '/tmp/jiritsu/libJit.so'
            files.pop('/tmp/jiritsu/libJit.so', None)
            return 0
        if op == 56:
            path = _cstr(uc, args[1])
            flags = args[2]
            if flags:
                assert flags == 0x241 and path in (
                    '/tmp/jiritsu/a7c2.probe.result',
                    '/tmp/jiritsu/a7c2.runtime.result',
                )
                outputs[path] = bytearray()
            else:
                assert path in files or path in ('/proc/self/mem', '/usr/lib/appFw.so')
            fd = 10 + len(handles)
            handles[fd] = [path, 0]
            return fd
        if op == 63:
            path, pos = handles[args[0]]
            data = files[path][pos : pos + args[2]]
            handles[args[0]][1] += len(data)
            uc.mem_write(args[1], data)
            return len(data)
        if op == 67:
            pread_calls[0] += 1
            if eintr_pread_left[0] > 0:
                eintr_pread_left[0] -= 1
                return -4
            path = handles[args[0]][0]
            regions = mem_regions if path == '/proc/self/mem' else disk_regions
            data = read_region(regions, args[3], args[2])
            uc.mem_write(args[1], data)
            return len(data)
        if op == 64:
            write_calls[0] += 1
            path = handles[args[0]][0]
            assert path in outputs
            if eintr_write_left[0] > 0 and path == '/tmp/jiritsu/a7c2.runtime.result':
                eintr_write_left[0] -= 1
                return -4
            count = min(args[2], 300) if split_write and path == '/tmp/jiritsu/a7c2.runtime.result' else args[2]
            outputs[path].extend(uc.mem_read(args[1], count))
            return count
        if op in (57, 82):
            return 0
        raise AssertionError(f'unexpected syscall {op}')

    run_worker(worker_path, syscall)
    return outputs, mem_regions, pread_calls[0], write_calls[0]


def test_shipped_probe_and_runtime_match_manifests():
    for name in ('probe.so', 'runtime.so'):
        a = (FL23_ASSETS / name).read_bytes()
        b = (RUNTIME_ASSETS / name).read_bytes()
        assert a == b
        digest = hashlib.sha256(a).hexdigest()
        for folder in (FL23_ASSETS, RUNTIME_ASSETS):
            manifest = json.loads((folder / 'manifest.json').read_text(encoding='utf-8'))
            assert manifest['files'][name] == digest


def test_probe_worker_handles_eintr_and_split_model_read():
    outputs, _, _, _ = _emulate(FL23_ASSETS / 'probe.so', eintr_pread=2, split_pread=True)
    raw = bytes(outputs['/tmp/jiritsu/a7c2.probe.result'])
    magic, version, index, status, euid, pid, cleanup, base, maps_len, mounts_len, cmd_len, _ = struct.unpack_from(
        PROBE_HEADER, raw, 0
    )
    assert (magic, version, index, status, euid, pid, cleanup, base) == (b'A7PRB001', 1, 16, 0, 0, 47, 0, BASE)
    assert (maps_len, mounts_len, cmd_len) == (len(MAPS), 24, 13)


def test_runtime_worker_handles_eintr_split_pread_and_split_result_write():
    outputs, mem_regions, pread_calls, write_calls = _emulate(
        FL23_ASSETS / 'runtime.so',
        eintr_pread=2,
        split_pread=True,
        eintr_write=2,
        split_write=True,
    )
    raw = bytes(outputs['/tmp/jiritsu/a7c2.runtime.result'])
    assert len(raw) == 1832
    assert write_calls >= 7
    assert pread_calls > 13
    magic, version, count, status, euid, pid, base, index, _ = struct.unpack_from(RUNTIME_HEADER, raw, 0)
    assert (magic, version, count, status, euid, pid, base, index) == (b'A7RUN001', 1, 6, 0, 0, 47, BASE, 16)
    pos = struct.calcsize(RUNTIME_HEADER)
    for i, (off, length) in enumerate(zip(OFFSETS, LENGTHS)):
        va = BASE + off + (0x10000 if off >= 0x51a7718 else 0)
        expected = mem_regions[va]
        mem_slot = raw[pos : pos + 128]
        disk_slot = raw[pos + 128 : pos + 256]
        assert mem_slot[:length] == expected
        assert disk_slot[:length] == expected
        pos += 256


def test_runtime_worker_bounds_eintr_retries_and_reports_truncated_read():
    outputs, _, _, _ = _emulate(FL23_ASSETS / 'runtime.so', eintr_pread=10)
    raw = bytes(outputs['/tmp/jiritsu/a7c2.runtime.result'])
    _, _, _, status, *_ = struct.unpack_from(RUNTIME_HEADER, raw, 0)
    assert status == -4

    outputs_eof, _, _, _ = _emulate(FL23_ASSETS / 'runtime.so', truncate_region=0)
    raw_eof = bytes(outputs_eof['/tmp/jiritsu/a7c2.runtime.result'])
    _, _, _, status_eof, *_ = struct.unpack_from(RUNTIME_HEADER, raw_eof, 0)
    assert status_eof == -5
