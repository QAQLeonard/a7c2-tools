"""Run the shipped WBI worker against synthetic sysfs and kernel-log reads."""
from collections import deque
from hashlib import sha256
import json
import struct

import pytest

from desktopapp.paths import ROOT
from native_worker_fixture import run_worker


ASSETS = ROOT / 'src/fl23/assets'
REQUEST = '/tmp/jiritsu/a7c2.wbi.request'
RESULT = '/tmp/jiritsu/a7c2.wbi.result'
MODE = '/sys/power/image_mode'
DEVICE = '/sys/power/image_dev'
DROP = '/sys/power/image_drop'
LOG = '/dev/kmsg'
MARKER = b'6,42,1234,-;dropped wbi\n'


def test_packaged_wbi_digests_match():
    data = (ASSETS / 'wbi.so').read_bytes()
    other = ROOT / 'src/camera_runtime/assets'
    assert (other / 'wbi.so').read_bytes() == data
    for path in (ASSETS, other):
        assert json.loads((path / 'manifest.json').read_text())['files']['wbi.so'] == sha256(data).hexdigest()


def run_snapshot(log=(), limit=32, text_interruptions=0, drop_result=1, drop_close=0, mode=1,
                 result_writes=(), result_size=192):
    handles = {}
    records = deque(log)
    writes = []
    report = bytearray()
    result_steps = deque(result_writes)
    mode_value = b'2\n'
    log_reads = 0
    positioned = False

    def syscall(cpu, op, args):
        nonlocal mode_value, log_reads, positioned
        fd, address, size, _ = args
        if op == 56:
            path = bytes(cpu.mem_read(address, 128)).split(b'\0', 1)[0].decode()
            assert path in (REQUEST, RESULT, MODE, DEVICE, DROP, LOG)
            if path == LOG:
                assert size == 0x800
            fd = 10 + len(handles)
            handles[fd] = [path, 0, text_interruptions]
            return fd
        if op == 57:
            path = handles.pop(fd)[0]
            return drop_close if path == DROP else 0
        if op == 62:
            assert handles[fd][0] == LOG and address == 0 and size == 2
            positioned = True
            return 0
        if op == 63:
            handle = handles[fd]
            path, offset, pending = handle
            if path == LOG:
                assert positioned
                log_reads += 1
                block = records.popleft() if records else -11
                if isinstance(block, int):
                    return block
            elif path == REQUEST:
                block = struct.pack('<8sII', b'A7WBI001', mode, 0)
            else:
                assert path in (MODE, DEVICE)
                if pending:
                    handle[2] -= 1
                    return -4
                value = mode_value if path == MODE else b'*wbi4\n'
                block = value[offset:offset + min(size, limit)]
            if block:
                cpu.mem_write(address, block)
            handle[1] += len(block)
            return len(block)
        if op == 64:
            path = handles[fd][0]
            if path == RESULT:
                count = result_steps.popleft() if result_steps else size
                if count <= 0:
                    return count
                count = min(size, count)
                report.extend(cpu.mem_read(address, count))
                return count
            block = bytes(cpu.mem_read(address, size))
            assert positioned and path in (DROP, MODE)
            writes.append((path, block))
            if path == DROP:
                return drop_result
            mode_value = block + b'\n'
            return len(block)
        assert op in (35, 82, 172, 175), op
        return 0

    run_worker(ASSETS / 'wbi.so', syscall)
    assert not handles
    assert len(report) == result_size
    assert not result_steps
    if result_size != 192:
        return None, writes, log_reads
    fields = struct.unpack('<8sII9q16s16s32s32sII', report)
    assert fields[:3] == (b'A7WBR001', 1, mode)
    return (fields[3], fields[11], bool(fields[16])), writes, log_reads


@pytest.mark.parametrize('records, expected, reads', [
    ([MARKER], (0, 0, True), 1),
    ([-4, -32, MARKER], (0, 0, True), 3),
    ([MARKER, -5], (0, 0, True), 1),
    ([-32, b'6,43,1235,-;unrelated\n'], (-61, -32, False), 3),
    ([-32] * 32 + [MARKER], (-61, -32, False), 32),
    ([-5, MARKER], (-61, -5, False), 1),
    ([], (-61, 0, False), 1),
], ids=['normal', 'retry-interrupt-and-overrun', 'no-extra-read-after-marker',
        'missing-after-overrun', 'bounded-overruns', 'hard-error', 'missing'])
def test_fresh_log_evidence_is_required(records, expected, reads):
    status, writes, log_reads = run_snapshot(log=records)
    assert (status, writes, log_reads) == (expected, [(DROP, b'1'), (MODE, b'0')], reads)


def test_sysfs_text_survives_short_reads_and_eintr():
    status, writes, log_reads = run_snapshot(log=[MARKER], limit=1, text_interruptions=1)
    assert (status, writes, log_reads) == ((0, 0, True), [(DROP, b'1'), (MODE, b'0')], 1)


def test_unconfirmed_drop_is_never_replayed():
    status, writes, _ = run_snapshot(log=[MARKER], drop_result=-4)
    assert status[0] != 0
    assert writes == [(DROP, b'1')]


def test_drop_close_error_keeps_existing_transition_and_fails_report():
    status, writes, _ = run_snapshot(log=[MARKER], drop_close=-5)
    assert status == (-5, 0, True)
    assert writes == [(DROP, b'1'), (MODE, b'0')]


@pytest.mark.parametrize('chunks', [(-4,), (7, 11), (7, -4, 11, -4)])
def test_drop_receipt_survives_recoverable_short_or_interrupted_writes(chunks):
    status, writes, _ = run_snapshot(log=[MARKER], result_writes=chunks)
    assert status == (0, 0, True)
    assert writes == [(DROP, b'1'), (MODE, b'0')]


@pytest.mark.parametrize('failure', [(0,), (-5,), (-4, -4, -4, -4)])
def test_incomplete_receipt_does_not_repeat_the_wbi_transition(failure):
    status, writes, _ = run_snapshot(log=[MARKER], result_writes=(7, *failure), result_size=7)
    assert status is None
    assert writes == [(DROP, b'1'), (MODE, b'0')]


def test_inspection_does_not_write_or_open_the_log():
    status, writes, reads = run_snapshot(mode=0)
    assert (status, writes, reads) == ((0, 0, False), [], 0)
