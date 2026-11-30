"""Compare compiled MR wait decision to the complete original donor helper.

Original native flag/data getters execute on explicit RAM. Only the callback
is an observer actor; no exposure, device or application of MR is simulated.
"""
import argparse
import itertools
import json
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import UC_HOOK_CODE
from unicorn import arm_const as R
from support.build import compile_shared
from support.elf import image_loader, STACK, STOP

STATE, FIRST, SECOND, FORCED, CALLBACK = 0x45000000, 0x45000100, 0x45000104, 0x45000108, 0x45001000


def verify(zig, donor, cp, output):
    output.mkdir(exist_ok=False)
    source = Path(__file__).resolve().parent
    elf = output / 'mr-wait.elf'
    compile_shared(zig, 'arm', elf, [source / 'cp_native_mr_wait.c'], optimization='-O2')
    u, symbols = image_loader(elf, 'arm', ('pc_mr_wait_update','pc_native_mr_wait_update'))
    raw = donor.read_bytes()
    pages = set()

    def map_region(address, size):
        for page in range(address & ~4095, (address + size + 4095) & ~4095, 4096):
            if page not in pages and not any(lo <= page <= hi for lo, hi, _ in u.mem_regions()):
                u.mem_map(page, 4096)
            pages.add(page)

    for at, size in ((0x90a336, 0xc4), (0x8dae06, 10), (0xb9bed0, 24)):
        map_region(at, size)
        u.mem_write(at, raw[at - 0x108000:at - 0x108000 + size])
    c2 = cp.read_bytes()
    map_region(0xb0885c, 24)
    u.mem_write(0xb0885c, c2[0xb0885c-0x108000:0xb0885c-0x108000+24])
    map_region(0x1b1d000,4096)
    d = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    getter = list(d.disasm(raw[0x8dae06 - 0x108000:0x8dae10 - 0x108000], 0x8dae06))
    assert [i.mnemonic for i in getter] == ['movw', 'movt', 'bx']
    diagnostic = int(getter[0].op_str.split('#')[1], 0) | (int(getter[1].op_str.split('#')[1], 0) << 16)
    map_region(diagnostic, 0x2000)
    map_region(0x1a07000, 4096)
    map_region(STATE, 0x2000)
    observed = dict(calls=0, mutate=False, activity_reads=[])

    def put(at, value):
        u.mem_write(at, struct.pack('<I', value))

    def callback(cpu, at, size, unused):
        if at in (0xb9bed0,0xb0885c):observed['activity_reads'].append('capturing')
        if at in (0xb9bedc,0xb08868):observed['activity_reads'].append('precapturing')
        if at != CALLBACK:
            return
        observed['calls'] += 1
        if observed['mutate']:
            # Reentry can change shared fields. The original helper clears
            # callback/flags/force/age AFTER return, while preserving pending.
            u.mem_write(STATE, b'\x7f')
            put(STATE + 4, CALLBACK | 1)
            u.mem_write(STATE + 8, struct.pack('<H', 123))
            u.mem_write(FIRST, b'\xff')
            u.mem_write(SECOND, b'\xff')
            put(FORCED, 2)
        cpu.reg_write(R.UC_ARM_REG_PC, cpu.reg_read(R.UC_ARM_REG_LR))

    u.hook_add(UC_HOOK_CODE, callback)

    def run(entry, first_ready, second_ready, force, age, first_flag, second_flag, capturing, precapturing, has_callback, mutate):
        u.mem_write(STATE, struct.pack('<4BIHH', 1, 0, 0, 0, CALLBACK | 1 if has_callback else 0, age, 0))
        u.mem_write(FIRST, bytes([first_flag]))
        u.mem_write(SECOND, bytes([second_flag]))
        put(FORCED, force)
        u.mem_write(0x1a07041, bytes([capturing, precapturing]))
        u.mem_write(0x1b1dea4,bytes([capturing,precapturing]))
        observed.update(calls=0, mutate=mutate, activity_reads=[])
        sp = STACK + 0x3000
        args = (first_ready, second_ready, FORCED, STATE, FIRST, SECOND, capturing, precapturing)
        for i in range(13):
            u.reg_write(getattr(R, 'UC_ARM_REG_R' + str(i)), 0xabc00000 + i)
        for i, value in enumerate(args):
            if i < 4:
                u.reg_write(getattr(R, 'UC_ARM_REG_R' + str(i)), value)
            else:
                put(sp + (i - 4) * 4, value)
        u.reg_write(R.UC_ARM_REG_SP, sp)
        u.reg_write(R.UC_ARM_REG_LR, STOP)
        u.emu_start(entry, STOP, count=1000)
        assert u.reg_read(R.UC_ARM_REG_PC) == STOP
        assert u.reg_read(R.UC_ARM_REG_SP) == sp
        assert [u.reg_read(getattr(R, 'UC_ARM_REG_R' + str(i))) for i in range(4, 12)] == [0xabc00000 + i for i in range(4, 12)]
        return (bytes(u.mem_read(STATE, 12)).hex(), bytes(u.mem_read(FIRST, 1)).hex(),
                bytes(u.mem_read(SECOND, 1)).hex(), bytes(u.mem_read(FORCED, 4)).hex(), observed['calls'], tuple(observed['activity_reads']))

    cases = invoked = retained = 0
    for inputs in itertools.product((0, 1), (0, 1), (0, 1, 2), (0, 58, 59, 65535), (0, 1), (0, 1), (0, 1, 2), (0, 1, 2), (0, 1), (False, True)):
        expected = run(0x90a337, *inputs)
        actual = run(symbols['pc_mr_wait_update'], *inputs)
        if actual[:-1] != expected[:-1] or actual[-1]:
            fault = dict(inputs=inputs, expected=expected, actual=actual)
            (output / 'failure.private.json').write_text(json.dumps(fault, indent=2))
            raise AssertionError(fault)
        native = run(symbols['pc_native_mr_wait_update'], *inputs)
        if native != expected:
            fault = dict(inputs=inputs, expected=expected, C2_native_adapter=native)
            (output / 'failure.private.json').write_text(json.dumps(fault, indent=2))
            raise AssertionError(fault)
        cases += 1
        invoked += expected[-2]
        retained += bool(struct.unpack_from('<I', bytes.fromhex(expected[0]), 4)[0])
    report = dict(camera_IO=False, installed=False, original_donor_helper_cases=cases,
                  callback_invocations=invoked, retained_callbacks=retained,
                  original_flag_and_diagnostic_getters_executed=True,
                  C2_native_activity_adapter_cases=cases,
                  original_C2_capturing_and_LV_getters_executed=True,
                  native_getter_order_and_conditional_reads_match_donor=True,
                  counter_wrap_and_native_60_update_deadline_preserved=True,
                  callback_reentry_and_after_return_clear_order_preserved=True,
                  callee_saved_and_stack_ABI_preserved=True,
                  callback_only_is_observer_actor=True,
                  linked_into_controller=False, native_C2_caller_fields_bound=False,
                  complete_precapture=False)
    (output / 'report.private.json').write_text(json.dumps(report, indent=2))
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('zig', 'donor', 'cp', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    args = p.parse_args()
    print(json.dumps(verify(args.zig, args.donor, args.cp, args.output), indent=2))
