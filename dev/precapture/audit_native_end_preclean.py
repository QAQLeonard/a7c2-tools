"""Execute original EndCapture preclean branches and the donor kind10 source.

RAM is explicit synthetic input. No cleanup/transport actor is used in the
preclean slice: the real DisableBBOut byte store executes. Sequence admission
and mode selection execute original ROM, stopping before the cache constructor
or readiness callback. These are bounded slices, not a complete capture.
"""
import argparse
import hashlib
import itertools
import json
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_INVALID
from unicorn import arm_const as R

BASE, STACK, STOP = 0x108000, 0x34000000, 0x35000000


class Native:
    def __init__(self, path, output):
        self.raw = path.read_bytes()
        self.output = output
        self.cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.pages = set()
        self.cpu.mem_map(BASE, (len(self.raw) + 4095) & ~4095)
        self.pages.update(range(BASE, (BASE + len(self.raw) + 4095) & ~4095, 4096))
        self.cpu.mem_write(BASE, self.raw)
        self.map(STACK, 0x10000)
        self.map(STOP, 4096)
        self.visits = []
        self.end = STOP
        self.cpu.hook_add(UC_HOOK_CODE, self.step)
        self.cpu.hook_add(UC_HOOK_MEM_INVALID, self.fault)

    def map(self, at, size):
        for page in range(at & ~4095, (at + size + 4095) & ~4095, 4096):
            if page not in self.pages:
                self.cpu.mem_map(page, 4096)
                self.pages.add(page)

    def put(self, at, *values):
        self.cpu.mem_write(at, struct.pack('<' + 'I' * len(values), *values))

    def word(self, at):
        return struct.unpack('<I', self.cpu.mem_read(at, 4))[0]

    def step(self, cpu, at, size, unused):
        self.visits.append(at)
        if at == self.end:
            cpu.emu_stop()

    def fault(self, cpu, access, at, size, value, unused):
        report = dict(PC=hex(cpu.reg_read(R.UC_ARM_REG_PC)),
                      LR=hex(cpu.reg_read(R.UC_ARM_REG_LR)), address=hex(at), size=size)
        (self.output / 'fault.private.json').write_text(json.dumps(report, indent=2))
        return False

    def run(self, entry, end=STOP, regs=(), stack_delta=0):
        self.end = end
        self.visits = []
        for i in range(13):
            self.cpu.reg_write(getattr(R, 'UC_ARM_REG_R' + str(i)), 0xabc00000 + i)
        self.cpu.reg_write(R.UC_ARM_REG_SP, STACK + 0x8000)
        self.cpu.reg_write(R.UC_ARM_REG_LR, STOP | 1)
        for index, value in regs:
            self.cpu.reg_write(getattr(R, 'UC_ARM_REG_R' + str(index)), value)
        self.cpu.emu_start(entry | 1, end, count=10000)
        assert self.cpu.reg_read(R.UC_ARM_REG_PC) == end
        assert self.cpu.reg_read(R.UC_ARM_REG_SP) == STACK + 0x8000 + stack_delta
        return self.cpu.reg_read(R.UC_ARM_REG_R0)


def audit(cp, donor, output):
    output.mkdir(exist_ok=False)
    c, a = Native(cp, output), Native(donor, output)
    models = (
        ('C2', c, 0x476a60, 0x476a7e, 5, 0x171f4e0, 0x1d0,
         0x1a3ab08, 0x46df34, 0x1b1dea6, 0x1a5344b),
        ('A1II', a, 0x4bd2e4, 0x4bd306, 4, 0x15ff178, 0x1e0,
         0x1923e7c, 0x4b3cf4, 0x1a07044, 0x1938753),
    )
    rows = []
    for name, n, start, end, reg, cache, field, mode, disable, flag, debug in models:
        for at, size in ((cache, 0x200), (mode, 4), (flag, 1), (debug, 1)):
            n.map(at, size)
        # Debug output stays disabled, so the native leaf returns directly.
        n.cpu.mem_write(debug, b'\0')
        for kind, pending, current, initial in itertools.product(
                (0, 1, 7, 8, 9, 10, 11, 0xffffffff), (0, 1), (0, 6, 7), (0, 1)):
            n.put(cache + 8, kind)
            n.put(cache + field, pending)
            n.put(mode, current)
            n.cpu.mem_write(flag, bytes([initial]))
            before = bytes(n.cpu.mem_read(cache, 0x200))
            n.run(start, end, ((reg, cache),))
            called = disable in n.visits
            expected = bool(pending and kind not in ((8, 10) if name == 'A1II' else (8,)) and current != 6)
            assert called == expected, (name, kind, pending, current)
            assert n.cpu.mem_read(flag, 1) == bytes([1 if called else initial])
            assert bytes(n.cpu.mem_read(cache, 0x200)) == before
            rows.append(dict(model=name, kind=kind, pending=pending, current_mode=current,
                             initial_disable=initial, native_DisableBBOut_called=called))
    (output / 'preclean-cases.private.json').write_text(json.dumps(rows, indent=2))

    # Bind the ROM table using the actual donor getter + native initializer.
    # Stop before the next subsystem initializer; no synthetic service return.
    for at, size in ((0x1606060, 0x100), (0x1937000, 4096), (0x1a07000, 4096)):
        a.map(at, size)
    a.run(0xbb35f2, 0xbb360c)
    table, count = a.word(0x1606060), a.word(0x1606064)
    assert (table, count) == (0xe4945c, 322)
    records = [struct.unpack('<4I', a.cpu.mem_read(table + i * 16, 16)) for i in range(count)]
    additions = [r for r in records if r[1] == 0x3049]
    assert additions == [(2, 0x3049, 0x94e1f7, 0x3049), (8, 0x3049, 0x94e201, 0x3049)]
    c2records = [struct.unpack_from('<4I', c.raw, 0xd97468 - BASE + i * 16) for i in range(320)]
    assert not any(r[1] == 0x3049 for r in c2records)
    routes = []
    for state, command, callback, following in additions:
        a.put(0x1937db0, state)
        a.put(0x1937db8, state)
        assert a.run(0xbb3b0e, regs=((0, 0x1606060), (1, state), (2, command), (3, 0))) == 1
        sequence, index, next_command = struct.unpack('<3I', a.cpu.mem_read(0x1606068, 12))
        assert index == 1 and next_command == following
        assert struct.unpack('<3H', a.cpu.mem_read(sequence, 6)) == (2, 0x88, state)
        # Actual getter -> original global store -> original current-mode getter.
        a.run(0x4fc5ad, 0x4fc5d4)
        assert a.word(0x1937db8) == 0x88
        assert a.run(0xbb396e) == 0x88
        # Original kind selection executes its real getter, stops at ctor entry.
        kind = a.run(0x50a7ae, 0xba2196)
        assert kind == 10
        # Explicit post-readiness slice copies current to previous before
        # native sequence advance. Readiness itself has not been executed.
        a.run(0xbb38ae, 0xbb38c2)
        a.run(0xbb3b74, regs=((0, 0x1606060),))
        a.run(0x4fc5ad, 0x4fc5d4)
        assert a.word(0x1937db8) == state
        routes.append(dict(source_state=state, command=command, native_callback=callback,
                           sequence=[0x88, state], cache_constructor_kind=kind,
                           constructor_executed=False, readiness_callback_executed=False))
    report = dict(camera_IO=False, installed=False,
                  firmware_sha256=dict(C2=hashlib.sha256(c.raw).hexdigest(), A1II=hashlib.sha256(a.raw).hexdigest()),
                  preclean_original_instruction_cases=len(rows), actual_DisableBBOut_store_executed=True,
                  preclean_cache_unchanged=True, preclean_external_services_executed=False,
                  original_donor_command_routes=routes,
                  original_C2_command_3049_rows=0, original_A1II_command_3049_rows=2,
                  mode_88_semantic_name_proven=False, precapture_membership_proven=False,
                  early_snapshot_replacement_qualified=False,
                  production_changes=False, complete_precapture=False)
    (output / 'report.private.json').write_text(json.dumps(report, indent=2))
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for name, n, start, end, *_ in models:
        text = '\n'.join(f'{i.address:x} {i.mnemonic} {i.op_str}'
                         for i in decoder.disasm(n.raw[start - BASE:end - BASE], start))
        (output / (name + '-original-preclean.private.txt')).write_text(text)
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('cp', 'donor', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    args = p.parse_args()
    print(json.dumps(audit(args.cp, args.donor, args.output), indent=2))
