"""Offline static, factory-layout, and Thumb-2 emulation tests for thirdpartylens."""
from hashlib import sha256
import json
import struct
import pytest

from desktopapp import firmwarefeatures
from desktopapp.paths import ROOT
from looktool import thirdpartylens, whitebalance


def _synthetic_cp():
    """Minimal CP image populated with the verified 2.01 guard and window bytes."""
    size = 0x992000
    cp = bytearray(size)
    for at, raw in thirdpartylens.CONTEXT:
        cp[at:at + len(raw)] = raw
    for at, original, _ in thirdpartylens.WINDOWS:
        cp[at:at + len(original)] = original
    for at, raw in whitebalance.CONTEXT:
        cp[at:at + len(raw)] = raw
    for at, original, _ in whitebalance.WINDOWS:
        cp[at:at + len(original)] = original
    return bytes(cp)


def test_third_party_lens_default_off_and_opt_in():
    default = firmwarefeatures.options({})
    assert default['third_party_lens'] is False
    enabled = firmwarefeatures.options({'third_party_lens': True})
    assert enabled['third_party_lens'] is True


def test_third_party_lens_exact_toggle_inverse_and_composition():
    stock = _synthetic_cp()
    assert thirdpartylens.active(stock) is False
    patched = thirdpartylens.plan(stock, True)
    assert len(patched) == len(stock)
    assert thirdpartylens.active(patched) is True
    assert thirdpartylens.plan(patched, False) == stock

    # Footprint is the 4-byte z_mask[8..11] data window; z_mask[10] stays 0x00.
    # No instruction bytes are written.
    assert sum(len(old) for _, old, _ in thirdpartylens.WINDOWS) == 4
    changed = [i for i, (a, b) in enumerate(zip(stock, patched)) if a != b]
    assert changed == [0x2fce70, 0x2fce71, 0x2fce73]
    sanitizer = slice(thirdpartylens.SANITIZER_OFFSET,
                      thirdpartylens.SANITIZER_OFFSET + len(thirdpartylens.SANITIZER))
    assert patched[sanitizer] == stock[sanitizer] == thirdpartylens.SANITIZER

    # Zero overlap with whitebalance in Composition.
    comp = firmwarefeatures.Composition({'cpapp-b.bin': stock})
    comp.apply('whitebalance', {'cpapp-b.bin': whitebalance.plan(stock, True)})
    comp.apply('third-party-lens-afc', {'cpapp-b.bin': thirdpartylens.plan(comp.current['cpapp-b.bin'], True)})
    assert whitebalance.active(comp.current['cpapp-b.bin']) is True
    assert thirdpartylens.active(comp.current['cpapp-b.bin']) is True


def test_third_party_lens_guards_reject_corrupt_context_conflict_or_partial_state():
    stock = _synthetic_cp()
    # 1. Context mismatch fails closed.
    for at, _ in thirdpartylens.CONTEXT:
        bad = bytearray(stock)
        bad[at] ^= 0xff
        with pytest.raises(ValueError, match='differs'):
            thirdpartylens.active(bytes(bad))

    # 2. Unknown byte inside any window fails closed.
    for at, _, _ in thirdpartylens.WINDOWS:
        bad = bytearray(stock)
        bad[at] = 0x5a
        with pytest.raises(ValueError, match='conflicts'):
            thirdpartylens.active(bytes(bad))

    # 3. A sanitizer edited by the withdrawn 10-byte revision is never planned over,
    #    neither to enable nor to disable; factory recovery owns those bytes.
    for at, size in thirdpartylens.RETIRED_FACTORY_WINDOWS:
        for enabled in (True, False):
            old_revision = bytearray(thirdpartylens.plan(stock, True))
            old_revision[at:at + size] = b'\x00\xbf'
            with pytest.raises(ValueError, match='differs'):
                thirdpartylens.plan(bytes(old_revision), enabled)


def test_factory_layout_covers_all_third_party_lens_windows():
    layout = json.loads((ROOT / 'src/looks/assets/factory-layout-2.01.json').read_text(encoding='utf-8'))
    cp_rows = layout['programs']['cpapp-b.bin']['regions']
    for at, old, _ in thirdpartylens.WINDOWS:
        matches = [r for r in cp_rows if r['offset'] == at and r['bytes'] == len(old)]
        assert len(matches) == 1, f'Missing exact factory-layout entry for {hex(at)}'
        assert matches[0]['sha256'] == sha256(old).hexdigest()
    # Bytes written by the withdrawn revision stay restorable from the stock sanitizer.
    base = thirdpartylens.SANITIZER_OFFSET
    for at, size in thirdpartylens.RETIRED_FACTORY_WINDOWS:
        original = thirdpartylens.SANITIZER[at - base:at - base + size]
        matches = [r for r in cp_rows if r['offset'] == at and r['bytes'] == size]
        assert len(matches) == 1, f'Missing retired factory-layout entry for {hex(at)}'
        assert matches[0]['sha256'] == sha256(original).hexdigest()


def test_thumb2_emulation_zmask_and_cmd3d_sanitizer():
    """Emulate actual 2.01 Thumb-2 filter (0x404e10) and cmd 0x3d sanitizer (0xa99352)."""
    unicorn = pytest.importorskip('unicorn')
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
    from unicorn.arm_const import (
        UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R4,
        UC_ARM_REG_R5, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
    )

    BASE = 0x108000
    # Complete 0x404e10..0x404e88 slice (with full filter prologue/epilogue for emulation).
    filter_code_stock = bytes.fromhex(
        '200028b38bf2aaf510bb661e012106f0070001fa00f4'
        '94f200f12a68c6f3c4010a445278224010b192b10ba00be0'
        '7ab14af2ae704ff69712c0f2b110c0f2f802007802eb4010'
        '405c204018bf012000e000205df804bbf0bd'
        'ffffffffffffffff000c0000000000000000000000000000'
        '0000000000000000'
    )
    cp_stock = bytearray(_synthetic_cp())
    cp_stock[0x2fce10:0x2fce10 + len(filter_code_stock)] = filter_code_stock
    cp_patched = thirdpartylens.plan(bytes(cp_stock), True)

    def run_cmd_filter(cp_img, cmd_id, *, z_flag, lens_bitmap):
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x404000, 0x2000)
        mu.mem_map(0xa90000, 0x10000)
        mu.mem_map(0xf8f000, 0x2000)
        mu.mem_map(0x1b1a000, 0x2000)
        mu.mem_map(0x2000000, 0x4000)

        # Load filter function + z_mask at VA 0x404e10.
        mu.mem_write(0x404e10, cp_img[0x2fce10:0x2fce88])
        # Stub 0xa9096c (mount check -> 0) and 0xa9902a (Z-flag getter -> z_flag).
        mu.mem_write(0xa9096c, bytes.fromhex('00207047'))  # movs r0, #0; bx lr
        z_stub = bytes.fromhex('01207047') if z_flag else bytes.fromhex('00207047')
        mu.mem_write(0xa9902a, z_stub)
        # Normal mask[0] at 0xf8f997 (Sony native lenses), index at 0x1b1a7ae = 0.
        mu.mem_write(0xf8f997, bytes.fromhex('ffffffffffffffffffefffff07000000'))
        mu.mem_write(0x1b1a7ae, b'\x00')
        # Lens struct pointer at [r5] -> struct where +1.. is cmd 0x01 bitmap.
        struct_addr = 0x2000100
        ptr_addr = 0x2000080
        mu.mem_write(ptr_addr, struct.pack('<I', struct_addr))
        mu.mem_write(struct_addr + 1, lens_bitmap.ljust(32, b'\x00'))

        # Caller stack frame matching epilogue: ldr fp,[sp],#4; pop {r4,r5,r6,r7,pc}
        sentinel = 0x404000
        sp = 0x2003000
        mu.mem_write(sp, struct.pack('<6I', 0, 0, 0, 0, 0, sentinel | 1))
        mu.reg_write(UC_ARM_REG_SP, sp)
        mu.reg_write(UC_ARM_REG_R4, cmd_id)
        mu.reg_write(UC_ARM_REG_R5, ptr_addr)
        mu.emu_start(0x404e10 | 1, sentinel)
        return mu.reg_read(UC_ARM_REG_R0)

    all_ones = b'\xff' * 16
    all_zeros = b'\x00' * 16

    # 1. Third-party lens (Z=1) advertising all commands: the z_mask change unlocks ONLY 0x41..0x4a & 0x5f.
    unlocked_cmds = set(range(0x41, 0x4b)) | {0x5f}
    for cmd in range(0x41, 0x64):
        stock_r = run_cmd_filter(bytes(cp_stock), cmd, z_flag=1, lens_bitmap=all_ones)
        patch_r = run_cmd_filter(cp_patched, cmd, z_flag=1, lens_bitmap=all_ones)
        if cmd in (0x4b, 0x4c):
            assert (stock_r, patch_r) == (1, 1), hex(cmd)
        elif cmd in unlocked_cmds:
            assert (stock_r, patch_r) == (0, 1), hex(cmd)
        else:
            # Non-AF-C extended commands (0x4d..0x5e, 0x60..0x63) stay strictly blocked.
            assert (stock_r, patch_r) == (0, 0), hex(cmd)

    # 2. Legacy third-party lens (Z=1) that does NOT advertise cmd 0x41..0x5f falls back to 0.
    for cmd in unlocked_cmds:
        assert run_cmd_filter(cp_patched, cmd, z_flag=1, lens_bitmap=all_zeros) == 0

    # 3. Sony native lens (Z=0) is 100% identical between stock and patched.
    for cmd in range(0x01, 0x65):
        assert run_cmd_filter(bytes(cp_stock), cmd, z_flag=0, lens_bitmap=all_ones) == \
               run_cmd_filter(cp_patched, cmd, z_flag=0, lens_bitmap=all_ones)

    # 4. Emulate cmd 0x3d sanitizer 0xa99352: it stays stock and clears P[0x15c..0x178].
    #    while continuing to zero P[0x15c..0x15f], P[0x161], and P[0x163..0x175] (incl. P[0x16b]).
    def run_cmd3d_sanitizer(cp_img):
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0xa99000, 0x2000)
        mu.mem_map(0x61e000, 0x2000)
        mu.mem_map(0x2000000, 0x4000)
        mu.mem_write(0xa99352, cp_img[0x991352:0x991392])
        # ARM-mode bzero(r0=dst, r1=len) stub at 0x61ed00 (called via Thumb-2 blx #0x61ed00):
        # loop: cmp r1,#0; bxeq lr; mov r2,#0; strb r2,[r0],#1; sub r1,r1,#1; b loop
        bzero_arm = struct.pack(
            '<6I',
            0xe3510000,  # cmp r1, #0
            0x012fff1e,  # bxeq lr
            0xe3a02000,  # mov r2, #0
            0xe4c02001,  # strb r2, [r0], #1
            0xe2411001,  # sub r1, r1, #1
            0xeafffff9,  # b loop
        )
        mu.mem_write(0x61ed00, bzero_arm)

        # buf corresponds to P + 0x139 (length 0x40 -> P[0x139..0x178]).
        buf_addr = 0x2000100
        initial = bytes(0x80 | (i & 0x7f) for i in range(0x40))
        mu.mem_write(buf_addr, initial)
        sentinel = 0xa99f00
        mu.reg_write(UC_ARM_REG_SP, 0x2003000)
        mu.reg_write(UC_ARM_REG_R0, buf_addr)
        mu.reg_write(UC_ARM_REG_LR, sentinel | 1)
        mu.emu_start(0xa99352 | 1, sentinel)
        return initial, bytes(mu.mem_read(buf_addr, 0x40))

    init_buf, stock_out = run_cmd3d_sanitizer(bytes(cp_stock))
    _, patch_out = run_cmd3d_sanitizer(cp_patched)

    # The sanitizer is untouched: every cmd 0x3d byte is sanitized exactly as stock.
    # buf = P + 0x139, so P[0x15c..0x178] = buf[0x23..0x3f] stays fully zeroed.
    assert patch_out == stock_out
    assert patch_out[0x23:0x40] == b'\x00' * 0x1d
    assert patch_out != init_buf


def test_official_cpapp_changes_only_z_mask_data_bytes():
    """Private official 2.01 input: only z_mask[8..11] changes and the sanitizer stays stock."""
    import os
    from pathlib import Path
    root = os.environ.get('A7C2_FIRMWARE_ROOT')
    if not root:
        pytest.skip('Set A7C2_FIRMWARE_ROOT to private official inputs')
    cp = (Path(root) / 'a7c2-2.01/components/cpapp-b.bin').read_bytes()
    assert thirdpartylens.active(cp) is False
    patched = thirdpartylens.plan(cp, True)
    assert [i for i, (a, b) in enumerate(zip(cp, patched)) if a != b] == [0x2fce70, 0x2fce71, 0x2fce73]
    assert thirdpartylens.plan(patched, False) == cp
