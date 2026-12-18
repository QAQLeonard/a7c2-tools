"""Exercise the composed profile in memory, independent of cameras and build tools."""
import io
from pathlib import Path
import struct

if __package__:
    from .photo_profile import CALL, CP_BASE, END, PROPERTIES, WAIT, compose
else:
    from photo_profile import CALL, CP_BASE, END, PROPERTIES, WAIT, compose


def check_ap(ap):
    """Run the model-specific readers and the value validator including look redirects."""
    from elftools.elf.elffile import ELFFile
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_UNMAPPED
    from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                                     UC_ARM64_REG_X3, UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP)
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    elf = ELFFile(io.BytesIO(ap))
    loads = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']

    def load(uc, access, address, size, value, user):
        page = address & ~4095
        for seg in loads:
            delta = page - seg['p_vaddr']
            if delta <= -4096 or delta >= seg['p_memsz']:
                continue
            uc.mem_map(page, 4096)
            lo, hi = max(0, delta), min(delta+4096, seg['p_filesz'])
            if lo < hi:
                start = seg['p_offset'] + lo
                uc.mem_write(seg['p_vaddr']+lo, ap[start:start+hi-lo])
            return True
        return False

    cpu.hook_add(UC_HOOK_MEM_UNMAPPED, load)
    load(cpu, None, 0x5BC35B0, 4, 0, None)
    cpu.mem_write(0x5BC35B0, struct.pack('<I', 16))  # C2 family model input
    cpu.mem_map(0x10000000, 0x10000)

    def call(entry, x0, x1=0):
        for reg, value in ((UC_ARM64_REG_X0, x0), (UC_ARM64_REG_X1, x1 & 0xffffffff),
                           (UC_ARM64_REG_X2, 0), (UC_ARM64_REG_X3, 0),
                           (UC_ARM64_REG_LR, 0x10000000), (UC_ARM64_REG_SP, 0x1000F000)):
            cpu.reg_write(reg, value)
        cpu.emu_start(entry, 0x10000000, count=350)
        if cpu.reg_read(UC_ARM64_REG_PC) != 0x10000000 or cpu.reg_read(UC_ARM64_REG_SP) != 0x1000F000:
            raise ValueError('AP getter did not return normally')
        return cpu.reg_read(UC_ARM64_REG_X0)

    if call(0x1B76520, 0x5A3C338) != 1:
        raise ValueError('Pixel Shift parent is hidden')
    for i in range(3):
        if call(0x1B76980, 0x59F0810 + 184*i) != 1:
            raise ValueError('Pixel Shift mode is hidden')
    cases = 0
    for key, upper in PROPERTIES.items():
        for val in range(-1, upper+2):
            if call(0x28BBCC8, key, val) != int(0 <= val <= upper):
                raise ValueError(f'Unexpected AP result for {key:#x} value {val}')
            cases += 1
    return dict(menu_readers=4, property_cases=cases)


def check_wait(cp):
    """Run the call site and wrapper. Bound the original call and the OS delay."""
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
    from unicorn.arm_const import (UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_R0,
                                   UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R4, UC_ARM_REG_R5,
                                   UC_ARM_REG_R6, UC_ARM_REG_CPSR)
    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for at in (CALL, WAIT, 0xAC15DE, 0xB3A222, 0x5F4144):
        page = at & ~4095
        u.mem_map(page, 4096)
        u.mem_write(page, cp[page-CP_BASE:page-CP_BASE+4096])
    u.mem_map(0x171B000, 4096)
    obj, stack = 0x30000000, 0x30002000
    u.mem_map(obj, 0x2000)
    events = []

    def observe(cpu, addr, size, unused):
        if addr not in (0xB3A222, 0x5F4144):
            return
        if cpu.reg_read(UC_ARM_REG_SP) & 7:
            raise ValueError('Unaligned nested call')
        if addr == 0xB3A222:
            args = [cpu.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2)]
            if args != [obj, 0x1234, 0x5678]:
                raise ValueError('Original capture arguments changed')
            events.append('capture')
        else:
            if cpu.reg_read(UC_ARM_REG_CPSR) & 0x20:
                raise ValueError('Expected ARM state at the delay boundary')
            events.append(cpu.reg_read(UC_ARM_REG_R0))
        cpu.reg_write(UC_ARM_REG_R0, 0x50F0 if addr == 0xB3A222 else 0xBAD)
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    u.hook_add(UC_HOOK_CODE, observe)
    for flag, index, expected in [(0, 0, []), (1, 0, [600]), (1, 1, []), (2, 0, [])]:
        events.clear()
        u.mem_write(0x171BA5C, bytes([flag]))
        u.mem_write(obj+0x1E8, struct.pack('<I', index))
        saved = (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6)
        for reg in saved:
            u.reg_write(reg, 0x6543 + reg)
        u.reg_write(UC_ARM_REG_R0, obj)
        u.reg_write(UC_ARM_REG_R1, 0x1234)
        u.reg_write(UC_ARM_REG_R2, 0x5678)
        u.reg_write(UC_ARM_REG_SP, stack)
        u.emu_start(CALL | 1, CALL + 4, count=60)
        if (u.reg_read(UC_ARM_REG_PC) != CALL + 4 or events != ['capture'] + expected
                or u.reg_read(UC_ARM_REG_R0) != 0x50F0 or u.reg_read(UC_ARM_REG_SP) != stack
                or any(u.reg_read(r) != 0x6543+r for r in saved)):
            raise ValueError('Unexpected wait, return value or calling convention')
    return dict(wait_cases=4, delay_executed=False)


def check_packets(cp):
    """Run the actual producer and 40-byte formatter with synthetic frame inputs."""
    from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ,
                         UC_PROT_EXEC, UC_PROT_WRITE, UC_HOOK_CODE, UC_HOOK_MEM_WRITE)
    from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP
    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    # Map only formatter, producer and their in-memory getters. No peripheral model.
    for page in (0x418000, 0xAA7000, 0xAA8000, 0xAA9000, 0xAAA000, 0xAAB000, 0xAAC000,
                 0xAAD000, 0xAAF000, 0xAC0000):
        u.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
        u.mem_write(page, cp[page-CP_BASE:page-CP_BASE+4096])
    for page in (0x171A000, 0x171B000, 0x1A05000, 0x1A06000, 0x1A07000, 0x1A09000,
                 0x1B1A000, 0x1B1B000, 0x1AC2000, 0x1108000, 0x30010000, 0x1A0A000):
        u.mem_map(page, 4096, UC_PROT_READ | UC_PROT_WRITE)
    output, packet, stack, stop = 0x1A05E40, 0x171A7F0, 0x30010F00, 0x418FF0
    writable = [(stack-256, stack), (0x1AC293A, 0x1AC2940), (0x1B1AFF5, 0x1B1AFFA),
                (0x1B1B69F, 0x1B1B6A0), (output, output+13), (packet, packet+40)]

    def guard(uc, access, address, size, value, unused):
        if not any(lo <= address and address+size <= hi for lo, hi in writable):
            raise ValueError('Unexpected write in native control replay')

    def unexpected_wait(uc, address, size, unused):
        raise ValueError('Vector production entered the delay wrapper')

    u.hook_add(UC_HOOK_MEM_WRITE, guard)
    u.hook_add(UC_HOOK_CODE, unexpected_wait, begin=WAIT, end=END-1)

    def run(entry):
        u.reg_write(UC_ARM_REG_SP, stack)
        u.reg_write(UC_ARM_REG_LR, stop | 1)
        u.emu_start(entry | 1, stop, count=1700)
        if u.reg_read(UC_ARM_REG_PC) != stop or u.reg_read(UC_ARM_REG_SP) != stack:
            raise ValueError('Native CP function did not return normally')

    # Output coordinates from the independent fixed-scale 4.28 trace.
    grid = [(0, 0), (2, 0), (2, 2), (0, 2), (0, 1), (2, 1), (2, 3), (0, 3),
            (1, 0), (3, 0), (3, 2), (1, 2), (1, 1), (3, 1), (3, 3), (1, 3)]
    u.mem_write(0x171AA38 + 0x6F, b'\1')
    cases = 0
    for exponent in (0, 12):
        for seed, scales in ((123456, bytes(3)), (-654321, bytes([3, 5, 7]))):
            u.mem_write(0x1A059F8 + 0x8C, bytes([0, exponent]))
            u.mem_write(0x1A0969C, scales)
            for ordinal, (x, y) in enumerate(grid):
                u.mem_write(0x171AB20 + 12, struct.pack('<I', ordinal))
                u.mem_write(output, struct.pack('<3iB', seed, seed, seed, 0x7E))
                u.mem_write(packet, b'\xcd' * 40)
                run(0xAA846C)
                run(0x418D64)
                data = bytes(u.mem_read(packet, 40))
                factor = 1 << (exponent or 13)
                expected = (x * 105 * factor, y * 106 * factor, 0)
                if (data[:4] != bytes([57, 8, 8, 1]) or data[28] != 0
                        or struct.unpack_from('<3i', data, 4) != expected
                        or bytes(u.mem_read(output, 13)) != struct.pack('<3iB', *expected, 1)):
                    raise ValueError(f'Unexpected control packet at {ordinal=} {exponent=}')
                cases += 1
    # Same producer state after an active group, next input is ordinary capture.
    # Feed distinct native fallback words so an accidental last-vector reuse fails.
    fallback = struct.pack('<3i', 32768, -65536, 9012)
    u.mem_write(0x171AC10, fallback)
    for flag in (0, 2, 255):
        u.mem_write(0x171AA38 + 0x6F, bytes([flag]))
        run(0xAA846C)
        run(0x418D64)
        ordinary = bytes(u.mem_read(packet, 40))
        if ordinary[4:16] != fallback or ordinary[28] != flag or ordinary[3] != 1:
            raise ValueError(f'Non-shift state {flag} lost its native target or flag')
        if flag and ordinary[17] != 4:
            raise ValueError('Non-shift state lost the original selector')
    return dict(packet_cases=cases, first_four_positions=4, full_grid_positions=16,
                ordinary_fallback_verified=True, non_shift_flags=[0, 2, 255],
                transport_executed=False, physical_shift_verified=False)


def check_pair(ap, cp):
    """Run the photo profile in a private, in-memory copy of an unmodified pair."""
    patched = compose(ap, cp, enabled=True)
    if compose(*patched, enabled=False) != (ap, cp):
        raise ValueError('Profile did not round-trip to the original AP/CP pair')
    if compose(*patched, enabled=True) != patched:
        raise ValueError('Duplicate profile application changed bytes')
    return dict(**check_ap(patched[0]), **check_wait(patched[1]), **check_packets(patched[1]),
                inverse_verified=True, camera_io=False, firmware_output=False)


if __name__ == '__main__':
    import argparse
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ap', type=Path)
    parser.add_argument('cp', type=Path)
    args = parser.parse_args()
    print(json.dumps(check_pair(args.ap.read_bytes(), args.cp.read_bytes()), indent=2))
