"""Exercise USB API receipt publication with an emulated AArch64 worker."""
import struct

import pytest

from desktopapp.paths import ROOT
from looktool.nativebuild import compile_worker, zig_command
from native_worker_fixture import run_worker


RESULT = '/tmp/jiritsu/a7c2.api.result'
STAGED = RESULT + '.new'
DIRECTORY = '/tmp/jiritsu/'


@pytest.fixture(scope='module')
def receipt_worker(tmp_path_factory):
    pytest.importorskip('unicorn')
    pytest.importorskip('elftools')
    try:
        zig_command()
    except ValueError:
        pytest.skip('Zig is required for the AArch64 receipt worker')
    folder = tmp_path_factory.mktemp('usb-api-result')
    header = folder / 'api.h'
    header.write_text('#define USB_API_TEST 1\n', encoding='ascii')
    worker = folder / 'api.so'
    compile_worker(ROOT / 'src/camera_api/usb_command.c', header, worker, fingerprints=False)
    return worker


@pytest.mark.parametrize('failure', [None, 'write', 'sync', 'close', 'rename'])
def test_usb_receipt_is_visible_only_after_complete_write_and_sync(receipt_worker, failure):
    handles, files, events = {}, {}, []

    def path(cpu, address):
        return bytes(cpu.mem_read(address, 96)).split(b'\0', 1)[0].decode()

    def syscall(cpu, op, args):
        fd, address, size, other_address = args
        if op == 35:
            assert path(cpu, address) == DIRECTORY + 'libJit.so'
            return 0
        if op == 56:
            name = path(cpu, address)
            if name == DIRECTORY + 'a7c2.api.request':
                return -2
            assert name in (STAGED, RESULT, DIRECTORY)
            if name == STAGED:
                assert size == 0x880c1
            if name != DIRECTORY:
                files[name] = bytearray()
            handle = len(handles) + 10
            handles[handle] = name
            events.append(('open', name))
            return handle
        if op == 64:
            name = handles[fd]
            assert name in (STAGED, RESULT)
            if files[name] and failure == 'write':
                return -5
            part = bytes(cpu.mem_read(address, min(size, 3)))
            files[name].extend(part)
            return len(part)
        if op in (57, 82):
            name = handles.pop(fd) if op == 57 else handles[fd]
            operation = 'close' if op == 57 else 'sync'
            events.append((operation, name))
            return -5 if name != DIRECTORY and failure == operation else 0
        if op == 38:
            source, destination = path(cpu, address), path(cpu, other_address)
            assert (source, destination) == (STAGED, RESULT)
            assert RESULT not in files and not handles
            events.append(('rename', destination))
            if failure == 'rename':
                return -5
            files[destination] = files.pop(source)
            return 0
        pytest.fail(f'Unexpected syscall {op}')

    run_worker(receipt_worker, syscall)
    assert not handles
    if failure is None:
        assert files == {RESULT: struct.pack('<q', -22)}
        assert events == [('open', STAGED), ('sync', STAGED), ('close', STAGED),
                          ('rename', RESULT), ('open', DIRECTORY), ('sync', DIRECTORY),
                          ('close', DIRECTORY)]
    else:
        assert RESULT not in files
        assert len(files[STAGED]) == (3 if failure == 'write' else 8)
        assert ('open', DIRECTORY) not in events
