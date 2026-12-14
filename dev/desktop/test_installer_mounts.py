"""Exercise the bundled installer on synthetic mount-table reads."""
from hashlib import sha256
import json
import struct

import pytest

from desktopapp.paths import ROOT
from native_worker_fixture import run_worker


ASSETS = ROOT / 'src/fl23/assets'
MOUNT = b'/dev/nflasha15 /usr ext2 ro,nosuid,nodev,noatime 0 0\n'
OTHER = b'none /misc tmpfs ro,nosuid 0 0\n'
REQUEST = '/tmp/jiritsu/a7c2.install.request'
RESULT = '/tmp/jiritsu/a7c2.install.result'


def test_bundled_installers_match_their_manifests():
    other = ROOT / 'src/camera_runtime/assets'
    installer = (ASSETS / 'installer.so').read_bytes()
    assert installer == (other / 'installer.so').read_bytes()
    for folder in (ASSETS, other):
        manifest = json.loads((folder / 'manifest.json').read_text())
        assert manifest['files']['installer.so'] == sha256(installer).hexdigest()


def run_preflight(mounts, read_limit, interruptions):
    handles = {}
    report = bytearray()
    inspected = []

    def call(uc, op, args):
        result = 0
        if op == 56:
            raw = bytes(uc.mem_read(args[1], 128))
            path = raw.split(b'\0', 1)[0].decode()
            if path == '/usr/lib/appFw.so':
                inspected.append(path)
                result = -2
            else:
                assert path in {REQUEST, RESULT, '/proc/mounts'}
                result = 10 + len(handles)
                handles[result] = [path, 0, interruptions]
        elif op == 67:
            assert handles[args[0]][0] == REQUEST
            uc.mem_write(args[1], struct.pack('<8sII', b'A7INS001', 0, 0))
            result = 16
        elif op == 63:
            handle = handles[args[0]]
            assert handle[0] == '/proc/mounts'
            if handle[2]:
                handle[2] -= 1
                result = -4
            else:
                offset = handle[1]
                block = mounts[offset:offset + min(args[2], read_limit)]
                if block:
                    uc.mem_write(args[1], block)
                result = len(block)
                handle[1] += result
        elif op == 64:
            assert handles[args[0]][0] == RESULT
            report.extend(uc.mem_read(args[1], args[2]))
            result = args[2]
        elif op == 57:
            del handles[args[0]]
        else:
            assert op in {35, 82, 172, 175}, op
        return result

    run_worker(ASSETS / 'installer.so', call)
    assert len(report) == 240 and report[:8] == b'A7IRP001' and not handles
    status = struct.unpack_from('<q', report, 24)[0]
    readonly = struct.unpack_from('<q', report, 48)[0]
    return status, readonly, len(inspected)


@pytest.mark.parametrize(('mounts', 'chunk', 'interruptions', 'expected'), [
    (MOUNT, 8192, 0, (-2, 0, 1)),
    (OTHER * 150 + MOUNT, 4096, 0, (-2, 0, 1)),
    (MOUNT, 13, 0, (-2, 0, 1)),
    (MOUNT, 8192, 1, (-2, 0, 1)),
    (MOUNT, 8192, 4, (-4, -4, 0)),
    (MOUNT + OTHER * 150 + MOUNT, 4096, 0, (-22, -22, 0)),
    (MOUNT.rstrip(b'\n'), 8192, 0, (-75, -75, 0)),
    (MOUNT + OTHER * 300, 4096, 0, (-75, -75, 0)),
    (MOUNT.replace(b' ro,', b' rw,'), 8192, 0, (-30, -30, 0)),
], ids=['normal', 'late-usr', 'split-record', 'interrupted', 'repeated-eintr',
        'later-duplicate', 'truncated-row', 'oversize', 'wrong-mode'])
def test_installer_checks_complete_mount_table(mounts, chunk, interruptions, expected):
    assert run_preflight(mounts, chunk, interruptions) == expected


PROGRAMS = ('/usr/lib/appFw.so', '/cp/cpapp-b.bin')
ORIGINAL = (b'abcdefgh', b'ijklmnop')
PATCHED = (b'XYcdUVgh', b'ABklmnop')


@pytest.fixture(scope='module', params=['windows', 'hashes'])
def rollback_worker(tmp_path_factory, request):
    pytest.importorskip('unicorn')
    pytest.importorskip('elftools')
    from looktool.nativebuild import compile_worker, zig_command

    try:
        zig_command()
    except ValueError:
        pytest.skip('Zig is required to build the installer fixture')
    folder = tmp_path_factory.mktemp('installer-rollback')
    header = folder / 'windows.h'
    configuration = '''
static const struct Window windows[] = {
    {0, 2, 1, (const u8 *)"ij", (const u8 *)"AB"},
    {0, 2, 0, (const u8 *)"ab", (const u8 *)"XY"},
    {4, 2, 0, (const u8 *)"ef", (const u8 *)"UV"}
};
static const u32 window_count = 3;
static const u64 file_sizes[] = {8, 8};
'''
    if request.param == 'windows':
        configuration += '#define BYTE_WINDOWS_ONLY 1\n'
    else:
        for label, programs in (('original', ORIGINAL), ('final', PATCHED)):
            hashes = ','.join('{' + ','.join(map(str, sha256(p).digest())) + '}' for p in programs)
            configuration += f'static const u8 {label}_hashes[2][32] = {{{hashes}}};\n'
    header.write_text(configuration, encoding='ascii')
    worker = folder / 'installer.so'
    compile_worker(ROOT / 'src/fl23/native/installer.c', header, worker, fingerprints=False)
    return worker


@pytest.mark.parametrize('mode', [1, 2], ids=['install', 'restore'])
@pytest.mark.parametrize('fault', ['partial', 'sync'])
def test_installer_rolls_back_only_attempted_windows(rollback_worker, mode, fault):
    before = ORIGINAL if mode == 1 else PATCHED
    programs = [bytearray(value) for value in before]
    handles, writes = {}, []
    report = bytearray()
    readonly = True
    failed = False

    def syscall(cpu, op, args):
        nonlocal readonly, failed
        fd, address, size, offset = args
        if op == 56:
            path = bytes(cpu.mem_read(address, 128)).split(b'\0', 1)[0].decode()
            handle = 10 + len(handles)
            handles[handle] = [path, 0]
            if path in PROGRAMS:
                assert size == (0 if readonly else 2)
            return handle
        if op == 40:
            assert bytes(cpu.mem_read(address, 5)) == b'/usr\0'
            readonly = bool(offset & 1)
            return 0
        if op == 57:
            del handles[fd]
            return 0
        if op in (35, 172, 175):
            return 0
        name, cursor = handles[fd]
        if op == 63:
            assert name == '/proc/mounts'
            value = MOUNT if readonly else MOUNT.replace(b' ro,', b' rw,')
            data = value[cursor:cursor + size]
            handles[fd][1] += len(data)
        elif op == 67:
            value = (struct.pack('<8sII', b'A7INS001', mode, 0) if name == REQUEST
                     else programs[PROGRAMS.index(name)])
            data = value[offset:offset + size]
        elif op == 80:
            chip = PROGRAMS.index(name)
            cpu.mem_write(address, struct.pack('<QQII24xq72x', chip + 1, 20 + chip, 0o100644, 1, 8))
            return 0
        elif op == 68:
            assert not readonly
            chip = PROGRAMS.index(name)
            data = bytes(cpu.mem_read(address, size))
            writes.append((chip, offset, data))
            if fault == 'partial' and chip == 0:
                if offset == 1 or (failed and offset == 4):
                    failed = True
                    return -5
                if not failed and offset == 0:
                    data = data[:1]
            programs[chip][offset:offset + len(data)] = data
            return len(data)
        elif op == 64:
            assert name == RESULT
            report.extend(cpu.mem_read(address, size))
            return size
        elif op == 82:
            if fault == 'sync' and name == PROGRAMS[0] and not failed:
                failed = True
                return -5
            return 0
        else:
            pytest.fail(f'Unexpected installer syscall {op}')
        if data:
            cpu.mem_write(address, bytes(data))
        return len(data)

    run_worker(rollback_worker, syscall)
    assert readonly and not handles and len(report) == 240
    magic, version, actual_mode, phase, count, status, rollback = struct.unpack_from('<8s4I2q', report)
    assert (magic, version, actual_mode, phase, status, rollback) == (b'A7IRP001', 1, mode, 6, -5, 0)
    assert tuple(programs) == before
    offsets = [(chip, offset) for chip, offset, _ in writes]
    if fault == 'partial':
        assert offsets == [(1, 0), (0, 0), (0, 1), (0, 0), (1, 0)] and count == 4
    else:
        assert offsets == [(1, 0), (0, 0), (0, 4), (0, 4), (0, 0), (1, 0)] and count == 6
