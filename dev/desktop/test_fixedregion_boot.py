"""Verify fixedregion CP pre-MMU bootstrap copies payloads without 4 MiB uncached zeroing."""
import struct
import pytest

from looktool import fixedlayout, fixedregion


def _synthetic_cp():
    ks = pytest.importorskip('keystone')
    engine = ks.Ks(ks.KS_ARCH_ARM, ks.KS_MODE_ARM)
    asm = lambda lines, at: bytes(engine.asm(';'.join(lines), addr=at)[0])
    cp = bytearray(0x1140B80)
    struct.pack_into('<3I', cp, 0x20124, 0, 0xB07490, 0x128000)
    struct.pack_into('<3I', cp, 0x20130, 0xB08000, 0x496B84, 0xC30000)
    struct.pack_into('<3I', cp, 0x2013C, 0xF9F000, 0x141B80, 0x10C7000)
    struct.pack_into('<3I', cp, 0x20148, 0x10E2000, 0x97BF5C, 0x120A000)
    struct.pack_into('<3I', cp, 0x20154, 0, 0x4000, 0x1B88000)
    struct.pack_into('<3I', cp, 0x20160, 0, 0x8000, 0x1B8C000)
    # 19-row SOLID region table at TABLE_SOURCE_VA.
    table_off = fixedregion.TABLE_SOURCE_VA - fixedregion.BASE
    struct.pack_into('<5I', cp, table_off + 4 * 20, 0x128000, 0x29D8000, 2, 0, 0x128000)
    struct.pack_into('<5I', cp, table_off + 5 * 20, fixedlayout.REGION_END, 0x900000, 0, 0, fixedlayout.REGION_END)
    # Predecessor instructions at 0x1083A0, 0x108520, 0x6314A8, 0x6314C0.
    cp[0x1083A0 - fixedregion.BASE:0x1083A4 - fixedregion.BASE] = asm(['bl 0x108974'], 0x1083A0)
    cp[0x108520 - fixedregion.BASE:0x108524 - fixedregion.BASE] = asm(['bl 0x108768'], 0x108520)
    getter = asm([
        f'movw r2,#{fixedregion.TABLE_SOURCE_VA & 0xffff}',
        f'movt r2,#{fixedregion.TABLE_SOURCE_VA >> 16}',
        'str r2,[r0]', 'mov r0,#19', 'str r0,[r1]', 'bx lr',
    ], 0x6314A8)
    cp[0x6314A8 - fixedregion.BASE:0x6314A8 - fixedregion.BASE + len(getter)] = getter
    optional = asm(['mov r2,#0', 'str r2,[r0]', 'str r2,[r1]', 'bx lr'], 0x6314C0)
    cp[0x6314C0 - fixedregion.BASE:0x6314C0 - fixedregion.BASE + len(optional)] = optional
    return bytes(cp)


@pytest.mark.parametrize('nor_mode', [0, 1])
@pytest.mark.parametrize('code_len,data_len', [(1140, 83456), (1018, 83457), (4096, 0x3D000)])
def test_fixedregion_copier_avoids_uncached_4mib_zeroing_and_preserves_state(nor_mode, code_len, data_len):
    uc = pytest.importorskip('unicorn')
    from unicorn.arm_const import (
        UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
        UC_ARM_REG_R4, UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR,
        UC_ARM_REG_PC, UC_ARM_REG_CPSR,
    )

    cp = _synthetic_cp()
    code = bytes((i * 37 + 11) & 0xff for i in range(code_len))
    data = bytes((i * 53 + 7) & 0xff for i in range(data_len))
    target, report = fixedregion.prepare(cp, code, data)

    # Emulate copier stub from 0x1083A0 with hooks at 0x108974 / 0x108a04 / 0x108c54.
    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    cpu.mem_map(0x00108000, 0x00020000)  # BOOT + stub + source code
    cpu.mem_map(0x01208000, 0x00088000)  # RAM SOURCE_DATA_START window (0x120B000..0x128B000)
    cpu.mem_map(0xD1300000, 0x00088000)  # NOR SOURCE_DATA_START window (0xD1303000..0xD1383000)
    cpu.mem_map(0x03E42000, 0x00001000)  # RAM/NOR selector byte
    cpu.mem_map(fixedlayout.REGION_START, fixedlayout.REGION_END - fixedlayout.REGION_START)
    cpu.mem_map(0x00090000, 0x00010000)  # Stack + return sentinel

    cpu.mem_write(0x00108000, target[:0x20000])
    ram_data_va = fixedregion.BASE + fixedregion.SOURCE_DATA_START
    nor_data_va = fixedregion.NOR_FILE_BASE + fixedregion.SOURCE_DATA_START
    if nor_mode:
        cpu.mem_write(nor_data_va, data)
        cpu.mem_write(ram_data_va, b'\xee' * len(data))
    else:
        cpu.mem_write(ram_data_va, data)
        cpu.mem_write(nor_data_va, b'\xdd' * len(data))
    cpu.mem_write(0x03E42000, bytes([nor_mode]))
    # Pre-fill entire A7_FIXED with non-zero sentinel to verify deterministic zeroing.
    cpu.mem_write(fixedlayout.REGION_START, b'\xa5' * (fixedlayout.REGION_END - fixedlayout.REGION_START))

    calls = {'wait': 0, 'zero': [], 'copy': []}
    sentinel_ret = 0x001083A4

    def on_code(u, addr, size, user_data):
        if addr == 0x108974:
            calls['wait'] += 1
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
        elif addr == 0x108c54:
            dst = u.reg_read(UC_ARM_REG_R0)
            length = u.reg_read(UC_ARM_REG_R1)
            calls['zero'].append((dst, length))
            if length:
                u.mem_write(dst, bytes(length))
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
        elif addr == 0x108a04:
            dst = u.reg_read(UC_ARM_REG_R0)
            src = u.reg_read(UC_ARM_REG_R1)
            length = u.reg_read(UC_ARM_REG_R2)
            calls['copy'].append((dst, src, length))
            if length:
                u.mem_write(dst, bytes(u.mem_read(src, length)))
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
        elif addr == sentinel_ret:
            u.emu_stop()

    cpu.hook_add(uc.UC_HOOK_CODE, on_code)
    saved_regs = {
        UC_ARM_REG_R0: 0x11111111,
        UC_ARM_REG_R1: 0x22222222,
        UC_ARM_REG_R2: 0x33333333,
        UC_ARM_REG_R3: 0x44444444,
        UC_ARM_REG_R4: 0x55555555,
        UC_ARM_REG_R12: 0x66666666,
        UC_ARM_REG_SP: 0x0009f000,
    }
    for reg, val in saved_regs.items():
        cpu.reg_write(reg, val)
    cpsr_before = (cpu.reg_read(UC_ARM_REG_CPSR) & 0x0fffffff) | 0xa0000000
    cpu.reg_write(UC_ARM_REG_CPSR, cpsr_before)

    cpu.emu_start(0x1083A0, sentinel_ret + 4, count=2000)

    assert cpu.reg_read(UC_ARM_REG_PC) == sentinel_ret
    assert calls['wait'] == 1
    for reg, val in saved_regs.items():
        assert cpu.reg_read(reg) == val, f'register {reg} clobbered'
    assert (cpu.reg_read(UC_ARM_REG_CPSR) & 0xf8000000) == (cpsr_before & 0xf8000000)

    # Pre-MMU uncached Strongly-Ordered zeroing must stay tiny (<= 16 KiB), never 4 MiB.
    total_zeroed = sum(length for _, length in calls['zero'])
    assert total_zeroed <= 16384, f'pre-MMU uncached zeroing too large: {total_zeroed} bytes'

    # Copied code and data payloads must match byte-for-byte.
    assert bytes(cpu.mem_read(fixedlayout.CODE_START, code_len)) == code
    assert bytes(cpu.mem_read(fixedlayout.DATA_START, data_len)) == data

    # Active page tails and STATE_START 4 KiB header must be deterministically zeroed.
    code_tail = (-code_len) & 4095
    if code_tail:
        assert bytes(cpu.mem_read(fixedlayout.CODE_START + code_len, code_tail)) == bytes(code_tail)
    data_tail = min((-data_len) & 4095, fixedlayout.REGION_END - (fixedlayout.DATA_START + data_len))
    if data_tail:
        assert bytes(cpu.mem_read(fixedlayout.DATA_START + data_len, data_tail)) == bytes(data_tail)
    assert bytes(cpu.mem_read(fixedlayout.STATE_START, 4096)) == bytes(4096)
    assert report['exact_inverse'] is True


def _run_synthetic_copier(target):
    """Run the copier of a synthetic CP and return A7_FIXED as it is after the boot."""
    uc = pytest.importorskip('unicorn')
    from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP
    size = fixedlayout.REGION_END - fixedlayout.REGION_START
    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    cpu.mem_map(0x00100000, 0x01200000)
    cpu.mem_write(fixedregion.BASE, target)
    cpu.mem_map(0x03E42000, 0x1000)  # source selector 0: RAM
    cpu.mem_map(0x00090000, 0x10000)
    cpu.mem_map(fixedlayout.REGION_START, size)
    cpu.mem_write(fixedlayout.REGION_START, b'\xa5' * size)

    def on_code(u, addr, length, user_data):
        dst, src, count = (u.reg_read(reg) for reg in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2))
        if addr == 0x108C54 and src:
            u.mem_write(dst, bytes(src))
        elif addr == 0x108A04 and count:
            u.mem_write(dst, bytes(u.mem_read(src, count)))
        if addr in (0x108974, 0x108A04, 0x108C54):
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    cpu.hook_add(uc.UC_HOOK_CODE, on_code)
    cpu.reg_write(UC_ARM_REG_SP, 0x0009F000)
    cpu.reg_write(UC_ARM_REG_LR, 0x001083A4)
    cpu.emu_start(0x1083A0, 0x1083A4, count=5000)
    assert cpu.reg_read(UC_ARM_REG_PC) == 0x1083A4
    return bytes(cpu.mem_read(fixedlayout.REGION_START, size))


# 1140 -> 1387: the 245-byte 12/18-slot helper region; the others cross or end on a page.
@pytest.mark.parametrize('code_len', [1140, 1141, 1387, 4096, 4097, 9499])
def test_longer_code_copy_survives_its_own_page_tail_clear(code_len):
    """12/18-slot builds lengthen the copies of a finished copier.

    The copier clears the rest of the last page after each copy. While that clear still
    started at the old end, it erased the appended helper on every start and the CP
    then branched into zeroed memory.
    """
    from looktool import fixedbank

    old = bytes(range(1, 115)) * 10
    target, _ = fixedregion.prepare(_synthetic_cp(), old, b'\x5b' * 83456)
    code = old + b'\xc3' * (code_len - len(old))
    row = next(row for row in fixedbank.startup_copies(target) if row['destination'] == fixedlayout.CODE_START)
    assert row['tail']['start'] == fixedlayout.CODE_START + len(old)
    changed = bytearray(target)
    changed[row['source']:row['source'] + code_len] = code
    length_only = bytearray(changed)
    for index, (offset, word) in enumerate(fixedbank.copy_length_edits(row, code_len)):
        changed[offset:offset + 4] = word
        if index < 2:
            length_only[offset:offset + 4] = word

    fixedbank.check_startup(bytes(changed))
    region = _run_synthetic_copier(bytes(changed))
    assert region[:code_len] == code
    page_end = (code_len + 4095) & ~4095
    assert not any(region[code_len:page_end])
    assert region[page_end:page_end + 64] == b'\xa5' * 64

    if code_len > len(old):
        assert _run_synthetic_copier(bytes(length_only))[:code_len] != code
        with pytest.raises(ValueError, match='启动程序会清除'):
            fixedbank.check_startup(bytes(length_only))


def _real_cp():
    import os
    from pathlib import Path
    root = os.environ.get('A7C2_FIRMWARE_ROOT')
    if not root:
        pytest.skip('Set A7C2_FIRMWARE_ROOT to private official inputs')
    path = Path(root) / 'a7c2-2.01/components/cpapp-b.bin'
    if not path.is_file():
        pytest.skip('Official 2.01 cpapp-b.bin is unavailable')
    return path.read_bytes()


@pytest.mark.parametrize('nor_mode', [0, 1])
@pytest.mark.parametrize('slots', [6, 18])
def test_real_201_restart_copier_runs_sony_helpers_within_uncached_budget(nor_mode, slots):
    """Run the copier through Sony's own 2.01 wait/memcpy/memset code.

    The CP takes this path on every restart, including the DDR-retained power-switch
    start. Count bus writes into A7_FIXED: they happen before 0x108070 enables the
    MMU and caches, so each one is a serialized uncached access on hardware.
    """
    uc = pytest.importorskip('unicorn')
    pytest.importorskip('keystone')
    from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP
    from looktool import fixedbankcode

    cp = _real_cp()
    code = fixedbankcode.generate()[0]
    data = bytes((i * 53 + 7) & 0xff for i in range(0x2000 + slots * 0x3100))
    target, _ = fixedregion.prepare(cp, code, data)

    cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
    cpu.mem_map(0x00100000, 0x01200000)
    cpu.mem_write(fixedregion.BASE, target)
    ram_data = fixedregion.BASE + fixedregion.SOURCE_DATA_START
    nor_data = fixedregion.NOR_FILE_BASE + fixedregion.SOURCE_DATA_START
    cpu.mem_map(nor_data & ~0xfffff, 0x00100000)
    if nor_mode:
        cpu.mem_write(nor_data, data)
        cpu.mem_write(ram_data, b'\xee' * len(data))  # retained RAM is stale after restart
    else:
        cpu.mem_write(nor_data, b'\xdd' * len(data))
    cpu.mem_map(0x03E42000, 0x1000)
    cpu.mem_write(0x03E42000, bytes([nor_mode, 0]))  # source selector, transfer done
    size = fixedlayout.REGION_END - fixedlayout.REGION_START
    cpu.mem_map(fixedlayout.REGION_START, size)
    cpu.mem_write(fixedlayout.REGION_START, b'\xa5' * size)
    cpu.mem_map(0x00090000, 0x00010000)

    written = [0]

    def on_write(u, access, address, length, value, user_data):
        if fixedlayout.REGION_START <= address < fixedlayout.REGION_END:
            written[0] += length

    cpu.hook_add(uc.UC_HOOK_MEM_WRITE, on_write)
    cpu.reg_write(UC_ARM_REG_SP, 0x0009f000)
    cpu.reg_write(UC_ARM_REG_LR, 0x001083A4)
    cpu.emu_start(0x1083A0, 0x1083A4, count=5_000_000)

    assert cpu.reg_read(UC_ARM_REG_PC) == 0x1083A4
    assert bytes(cpu.mem_read(fixedlayout.CODE_START, len(code))) == code
    assert bytes(cpu.mem_read(fixedlayout.DATA_START, len(data))) == data
    assert bytes(cpu.mem_read(fixedlayout.STATE_START, 4096)) == bytes(4096)
    # Only the payloads, their page tails and one state page; the previous
    # copier wrote the whole 4 MiB region on every start.
    assert written[0] <= len(code) + len(data) + 3 * 4096
