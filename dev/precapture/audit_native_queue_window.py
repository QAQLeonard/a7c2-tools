"""Original/native rolling-window execution across counter wrap, offline only.

Frames, clock samples, task contexts and logger policy are explicit inputs.
The actual holder allocator, queue insertion, prune and processing handoff
execute. No sensor, exposure-end, completed processing, writer or camera I/O.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path
from unicorn.arm_const import UC_ARM_REG_R0

from support.native_handoff import audit, QUEUE, LOCK_TABLE, LOCK, OWNER
from support.capture_native import BASE, STOP
from support.native_queue_window import window
from support.reference import SPECS


PROFILES = (
    ('ordinary', (10000000, 10600000, 11200000)),
    ('exact_boundary', (10000000, 11000000)),
    ('one_tick_expired', (10000000, 11000001)),
    ('early_clock', (1, 600001)),
    ('counter_wrap', (0xfff00000, 0xfff927c0, 0x25000, 0x115fc0)),
    ('sign_transition', (0x7ff00000, 0x7ff927c0, 0x80025000)),
)


def scenarios(cp, patch):
    def execute(n, u, reset, run, get, put, extend):
        extend(((0x35000000, 0x20000), (0x36000000, 0x7000),
                (0x1a31000, 0xa000)))
        original = bytes(u.mem_read(BASE + patch[0], len(patch[1])))
        assert original == patch[1]
        cases = []
        for modified in (False, True):
            u.mem_write(BASE + patch[0], patch[2] if modified else patch[1])
            u.ctl_remove_cache(BASE + patch[0], BASE + patch[0] + len(patch[1]))
            for name, ticks in PROFILES:
                reset(0)
                put(LOCK_TABLE + 54 * 4, LOCK + 0x80)
                assert run(0xa09cce)['address'] == STOP
                assert run(0xa0195a)['address'] == STOP
                put(QUEUE + 0x14, 0)
                put(QUEUE + 0x18, 500)
                for index, tick in enumerate(ticks):
                    assert run(0xa01858, (0x1a31f40, OWNER + 0x200))['address'] == STOP
                    assert get(OWNER + 0x200) == 0
                    holder = u.reg_read(UC_ARM_REG_R0)
                    frame = 0x35000000 + index * 0x7000
                    data = bytearray(0x6800)
                    for offset, value in ((0, 0xe75694), (4, 1), (0x208, index),
                            (0x210, 0x13), (0xb98, tick), (0x5adc, 0x8400 + index),
                            (0x66e8, 2), (0x66ec, 0xffffffff), (0x66f4, tick)):
                        struct.pack_into('<I', data, offset, value)
                    u.mem_write(frame, bytes(data))
                    u.mem_write(holder, struct.pack('<I', frame) + bytes(64))
                    assert run(0xa09b6e, (holder,))['address'] == STOP
                node, end = get(QUEUE + 4), QUEUE + 4
                retained = []
                while node != end:
                    assert len(retained) < len(ticks)
                    retained.append(get(get(get(node + 8)) + 0x208))
                    node = get(node)
                expected = [i for i, tick in enumerate(ticks)
                    if ((ticks[-1] - tick) & 0xffffffff) <= 1000000]
                assert len(retained) == get(QUEUE + 12)
                if modified:
                    assert retained == expected, (name, retained, expected)
                cases.append(dict(case=name, modular_compare=modified, ticks=ticks,
                    retained=retained, expected_under_continuous_clock=expected,
                    matches_modular_window=retained == expected))
        u.mem_write(BASE + patch[0], original)
        negatives = [c for c in cases if not c['modular_compare'] and
                     not c['matches_modular_window']]
        assert {c['case'] for c in negatives} == {'early_clock', 'counter_wrap'}
        return dict(cases=cases, original_counterexamples=len(negatives),
            native_holder_allocation_insertion_prune_and_handoff_executed=True,
            clock_and_frame_inputs_are_fixtures=True, physical_clock_qualified=False,
            no_sensor_writer_or_physical_precapture=True)
    return audit(cp, scenario=execute)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('cp', 'current-cp', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    a = p.parse_args()
    cp, current = a.cp.read_bytes(), a.current_cp.read_bytes()
    assert hashlib.sha256(cp).hexdigest() == SPECS['a7c2-2.01']['sha256']
    patch = window(cp, current)
    result = scenarios(cp, patch)
    for row in result['source_spans']:
        at = int(row['offset'], 16)
        assert cp[at:at + row['bytes']] == current[at:at + row['bytes']]
    result.update(schema='OFFLINE_NATIVE_QUEUE_MODULAR_WINDOW/1', camera_IO=False,
        candidate=dict(file_offset=patch[0], before=patch[1].hex(), after=patch[2].hex()),
        limits=['Only the offline emulator applies the compare candidate',
            'Continuous common clock and frame ages below 2**31 ticks are prerequisites',
            'No timer reset, physical clock rate, exposure-end or native scheduler proof',
            'Expired holders enter processing; this is not final Frame/RAW release',
            'No camera candidate is installed or authorized by this report'])
    with a.output.open('x', encoding='utf-8') as f:
        json.dump(result, f, indent=2)
    print(len(result['cases']), 'native clock-window cases; no camera I/O')


if __name__ == '__main__':
    main()
