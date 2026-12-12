"""Offline unit, factory-layout, objdump, and Unicorn Thumb-2 emulation tests for screencolor."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / 'src'), str(ROOT / 'src/looks')]

from desktopapp import firmwarefeatures
from looktool import __main__ as looktool_cli
from looktool import screencolor, whitebalance

HAS_UNICORN = importlib.util.find_spec('unicorn') is not None
HAS_OBJDUMP = Path('/usr/bin/objdump').is_file()
CP_PARTITION = ROOT.parent / 'a7c2-qemu/runtime/analysis/unpacked/tar/0700_part_image/dev/nflasha8'


def _synthetic_cp():
    buf = bytearray(0x1140B80)
    for at, expected in screencolor.CONTEXT:
        buf[at:at + len(expected)] = expected
    for at, orig_bl, _ in screencolor.HOOK_SPECS:
        buf[at:at + len(orig_bl)] = orig_bl
    for at, expected in whitebalance.CONTEXT:
        buf[at:at + len(expected)] = expected
    for at, orig_wb, _ in whitebalance.WINDOWS:
        buf[at:at + len(orig_wb)] = orig_wb
    return bytes(buf)


def _real_cp_201():
    sys.path.insert(0, str(ROOT / 'src/desktopapp/vendor'))
    from fwtool.archive import fat
    with CP_PARTITION.open('rb') as stream:
        for entry in fat.readFat(stream):
            if entry.path == '/cpapp-b.bin':
                return entry.contents.read()
    raise FileNotFoundError('/cpapp-b.bin missing in unpacked partition')


def test_screencolor_plan_inspect_and_exact_revert():
    cp = _synthetic_cp()
    assert not screencolor.active(cp)
    assert screencolor.inspect(cp) is None

    cfg = {'temp_ab': 3, 'tint_gm': -2, 'saturation': 2, 'gamma': 'srgb_22'}
    patched = screencolor.plan(cp, cfg)
    assert len(patched) == len(cp)
    assert screencolor.active(patched)

    info = screencolor.inspect(patched)
    assert info is not None
    assert info['gain_bgr_q7'] == (114, 134, 137)
    assert info['gain_en'] and info['gamma_en'] and info['mat2_en']
    assert info['cave_va'] == screencolor.CAVE_VA

    allowed = {at + i for at, orig, _ in screencolor.HOOK_SPECS for i in range(len(orig))}
    allowed |= set(range(screencolor.CAVE_FILE, screencolor.CAVE_FILE + screencolor.CAVE_SIZE))
    changed = {i for i, (a, b) in enumerate(zip(cp, patched)) if a != b}
    assert changed <= allowed
    assert len(changed) > 100

    assert screencolor.plan(patched, None) == cp
    assert screencolor.plan(patched, False) == cp
    assert screencolor.plan(patched, {'temp_ab': 0, 'tint_gm': 0, 'saturation': 0, 'gamma': 'stock'}) == cp


def test_screencolor_guards_reject_corruption_and_partial_state():
    cp = _synthetic_cp()
    bad_ctx = bytearray(cp)
    bad_ctx[screencolor.CONTEXT[0][0]] ^= 1
    with pytest.raises(ValueError, match='differs'):
        screencolor.active(bytes(bad_ctx))

    bad_hook = bytearray(cp)
    bad_hook[screencolor.HOOK_SPECS[0][0]] ^= 1
    with pytest.raises(ValueError, match='conflicts'):
        screencolor.active(bytes(bad_hook))

    patched = bytearray(screencolor.plan(cp, {'gamma': 'srgb_22'}))
    # Revert a single hook without reverting the rest -> incomplete transaction
    at, orig, _ = screencolor.HOOK_SPECS[0]
    patched[at:at + len(orig)] = orig
    with pytest.raises(ValueError, match='Incomplete'):
        screencolor.active(bytes(patched))


def test_screencolor_math_gamma_and_saturation_invariants():
    for preset, exponent in screencolor.GAMMA_PRESETS.items():
        coeffs = screencolor.fit_gamma_poly(exponent)
        curve = screencolor.eval_gamma_curve(coeffs)
        assert curve[0] == 0
        assert curve[40] == 1024
        assert curve[41:] == screencolor.FACTORY_GAMMA49[41:]
        assert all(b >= a for a, b in zip(curve, curve[1:]))

    # Grayscale preservation: each row of Matrix2 must sum cleanly to 256 (1.0 in Q8)
    for sat in (-5, -2.5, 0, 2.5, 5):
        mat = screencolor.saturation_matrix(sat)
        assert sum(mat[0:3]) == 256
        assert sum(mat[3:6]) == 256
        assert sum(mat[6:9]) == 256


def test_screencolor_no_overlap_with_whitebalance_or_factory_layout():
    layout = json.loads((ROOT / 'src/looks/assets/factory-layout-2.01.json').read_text(encoding='utf-8'))
    owned = set()
    for region in layout['programs']['cpapp-b.bin']['regions']:
        owned.update(range(region['offset'], region['offset'] + region['bytes']))
    for at, old, _ in whitebalance.WINDOWS:
        owned.update(range(at, at + len(old)))

    sc_bytes = {at + i for at, orig, _ in screencolor.HOOK_SPECS for i in range(len(orig))}
    sc_bytes |= set(range(screencolor.CAVE_FILE, screencolor.CAVE_FILE + screencolor.CAVE_SIZE))
    assert not (sc_bytes & owned)

    cp = _synthetic_cp()
    comp = firmwarefeatures.Composition({'cpapp-b.bin': cp})
    wb_cp = whitebalance.plan(comp.current['cpapp-b.bin'], True)
    comp.apply('whitebalance', {'cpapp-b.bin': wb_cp})
    sc_cp = screencolor.plan(comp.current['cpapp-b.bin'], {'temp_ab': 2, 'gamma': 'srgb_22'})
    comp.apply('screen-color', {'cpapp-b.bin': sc_cp})
    assert whitebalance.active(comp.current['cpapp-b.bin'])
    assert screencolor.active(comp.current['cpapp-b.bin'])


def test_firmwarefeatures_options_and_cli_screen_color(tmp_path, capsys):
    opts_off = firmwarefeatures.options({})
    assert opts_off['screen_color'] is None

    opts_on = firmwarefeatures.options({'screen_color': {'temp_ab': 2, 'gamma': 'srgb_22'}})
    assert opts_on['screen_color']['gain_en'] and opts_on['screen_color']['gamma_en']

    src_cp = tmp_path / 'cpapp-b.bin'
    out_cp = tmp_path / 'cpapp-patched.bin'
    rev_cp = tmp_path / 'cpapp-reverted.bin'
    src_cp.write_bytes(_synthetic_cp())

    assert looktool_cli.main(['screen-color', str(src_cp)]) == 0
    assert json.loads(capsys.readouterr().out)['active'] is False

    assert looktool_cli.main([
        'screen-color', str(src_cp), '--output', str(out_cp),
        '--temp-ab', '3', '--tint-gm', '-2', '--saturation', '2', '--gamma', 'srgb_22',
    ]) == 0
    res = json.loads(capsys.readouterr().out)
    assert res['active'] is True and res['camera_io'] is False and res['physical_validation_required'] is True

    assert looktool_cli.main(['screen-color', str(out_cp), '--output', str(rev_cp), '--disable']) == 0
    assert json.loads(capsys.readouterr().out)['active'] is False
    assert rev_cp.read_bytes() == src_cp.read_bytes()


@pytest.mark.skipif(not HAS_OBJDUMP, reason='/usr/bin/objdump required')
def test_emitted_thumb2_disassembles_cleanly():
    cfg_bytes = screencolor.encode_config(screencolor.normalize({'temp_ab': 2, 'tint_gm': -1, 'saturation': 1, 'gamma': 'srgb_22'}))
    cave, meta = screencolor.assemble_cave(cfg_bytes)
    code_only = cave[:meta['code_bytes']]

    e_ident = b'\x7fELF\x01\x01\x01' + b'\x00' * 9
    ehdr = struct.pack('<16sHHIIIIIHHHHHH', e_ident, 2, 40, 1, screencolor.CAVE_VA | 1, 52, 0, 0x05000000, 52, 32, 1, 0, 0, 0)
    phdr = struct.pack('<IIIIIIII', 1, 84, screencolor.CAVE_VA, screencolor.CAVE_VA, len(code_only), len(code_only), 5, 4)
    import tempfile
    with tempfile.NamedTemporaryFile(suffix='.elf') as tf:
        tf.write(ehdr + phdr + code_only)
        tf.flush()
        proc = subprocess.run(['/usr/bin/objdump', '-d', '--triple=thumbv7-none-eabi', tf.name], capture_output=True, text=True, check=True)
    assert '<unknown>' not in proc.stdout
    assert '0xbcec16' in proc.stdout
    assert '0xbe6e56' in proc.stdout


@pytest.mark.skipif(not (HAS_UNICORN and CP_PARTITION.is_file()), reason='unicorn and local unpacked CP 2.01 required')
def test_unicorn_emulation_on_real_cp_201():
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
    from unicorn.arm_const import (
        UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC,
        UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
        UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
        UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_SP,
    )

    stock_cp = _real_cp_201()
    assert not screencolor.active(stock_cp)
    cfg = {'temp_ab': 3, 'tint_gm': -2, 'saturation': 2, 'gamma': 'srgb_22'}
    norm = screencolor.normalize(cfg)
    patched_cp = screencolor.plan(stock_cp, cfg)
    assert screencolor.active(patched_cp)

    def make_emu(cp_bytes):
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        # Map CP binary + RO tables (VA 0x108000..0x124c000)
        cp_end = (screencolor.BASE + len(cp_bytes) + 0xFFF) & ~0xFFF
        uc.mem_map(screencolor.BASE, cp_end - screencolor.BASE)
        uc.mem_write(screencolor.BASE, cp_bytes)

        # Map RAM for VPH profiles (0x0226a420..), VPH state (0x0229bc50..), vtable ptrs (0x01a7e800..), stack, and MMIO
        uc.mem_map(0x01A70000, 0x00020000)
        uc.mem_map(0x01B10000, 0x00010000)
        uc.mem_map(0x02260000, 0x00050000)
        uc.mem_map(0x03000000, 0x00010000)  # Stack + output scratch
        uc.mem_map(0xF42A7000, 0x00002000)  # VPH MMIO 0xf42a7000..0xf42a9000

        # Populate factory slot 0 (LCD) and slot 2 (EVF) defaults:
        # gain_en=0 -> returns stock neutral (0x80, 0x80, 0x80); mat2 = identity; gam49 = FACTORY_GAMMA49
        for slot in (0, 2):
            base = 0x0226A420 + slot * 0x84BA
            uc.mem_write(base + 0x82AE, b'\x01')  # hw_ch = 1 (VPH_PNL)
            struct.pack_into('<I', mem := bytearray(4), 0, 1)
            uc.mem_write(0x01A7E808 + slot * 4, bytes(mem))
            mat_id = struct.pack('<9H', 0x100, 0, 0, 0, 0x100, 0, 0, 0, 0x100)
            uc.mem_write(base + 0x575E, mat_id)
            gam_bytes = struct.pack('<49H', *screencolor.FACTORY_GAMMA49)
            uc.mem_write(base + 0x61B6, gam_bytes)
            uc.mem_write(base + 0x6226, gam_bytes)
            uc.mem_write(base + 0x6296, gam_bytes)
        return uc

    SENTINEL = 0x0300FFF0

    def run_rgbgain(cp_bytes, slot):
        uc = make_emu(cp_bytes)
        sp = 0x03008000
        out_b, out_g, out_r = 0x03009000, 0x03009004, 0x03009008
        uc.reg_write(UC_ARM_REG_SP, sp)
        uc.reg_write(UC_ARM_REG_R0, out_b)
        uc.reg_write(UC_ARM_REG_R1, out_g)
        uc.reg_write(UC_ARM_REG_R2, out_r)
        uc.reg_write(UC_ARM_REG_R3, slot)
        uc.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
        # Execute the exact BL at 0x5594ca up to the next instruction 0x5594ce!
        uc.emu_start(0x5594CA | 1, 0x5594CE)
        b = uc.mem_read(out_b, 1)[0]
        g = uc.mem_read(out_g, 1)[0]
        r = uc.mem_read(out_r, 1)[0]
        # Feed those values through real VPH setter 0xbe75b8(b, g, r, hw_ch=1) to verify MMIO 0xf42a7328!
        uc.reg_write(UC_ARM_REG_R0, b)
        uc.reg_write(UC_ARM_REG_R1, g)
        uc.reg_write(UC_ARM_REG_R2, r)
        uc.reg_write(UC_ARM_REG_R3, 1)
        uc.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
        uc.emu_start(0xBE75B8 | 1, SENTINEL)
        mmio_7328 = struct.unpack('<I', uc.mem_read(0xF42A7328, 4))[0]
        return (b, g, r), mmio_7328

    # Check slot=0 (LCD) -> adjusted; slot=2 (EVF) -> untouched!
    lcd_bgr, lcd_mmio = run_rgbgain(patched_cp, 0)
    evf_bgr, evf_mmio = run_rgbgain(patched_cp, 2)
    stock_bgr, stock_mmio = run_rgbgain(stock_cp, 0)
    assert stock_bgr == (128, 128, 128) and stock_mmio == 0x00808080
    assert evf_bgr == (128, 128, 128) and evf_mmio == 0x00808080
    assert lcd_bgr == norm['rgb_gain_q7']  # exact Q7 of 128 -> 1.0 * mul
    assert lcd_mmio == ((lcd_bgr[2] << 16) | (lcd_bgr[1] << 8) | lcd_bgr[0])

    def run_mat2_and_gam49(cp_bytes, slot):
        uc = make_emu(cp_bytes)
        sp = 0x03008000
        uc.reg_write(UC_ARM_REG_SP, sp)
        uc.reg_write(UC_ARM_REG_R4, slot)
        uc.reg_write(UC_ARM_REG_R5, 0x55555555)
        uc.reg_write(UC_ARM_REG_R6, 0x66666666)
        uc.reg_write(UC_ARM_REG_R7, 0x77777777)
        uc.reg_write(UC_ARM_REG_R9, 1)  # hw_ch = 1 (VPH_PNL)
        # First populate stack mat2 ([sp+0x13c]) and gam49 ([sp+0x14]) using real CP getters 0x558b90..0x558ba0
        uc.emu_start(0x558B90 | 1, 0x558BA0)
        # Check stack buffers then execute real convergence call sequence 0x55938c..0x55939c!
        uc.reg_write(UC_ARM_REG_SP, sp)
        uc.reg_write(UC_ARM_REG_R4, slot)
        uc.reg_write(UC_ARM_REG_R5, 0x55555555)
        uc.reg_write(UC_ARM_REG_R6, 0x66666666)
        uc.reg_write(UC_ARM_REG_R7, 0x77777777)
        uc.reg_write(UC_ARM_REG_R9, 1)
        uc.emu_start(0x55938C | 1, 0x55939C)
        # Verify callee-saved registers survived intact!
        assert uc.reg_read(UC_ARM_REG_SP) == sp
        assert uc.reg_read(UC_ARM_REG_R4) == slot
        assert uc.reg_read(UC_ARM_REG_R5) == 0x55555555
        assert uc.reg_read(UC_ARM_REG_R6) == 0x66666666
        assert uc.reg_read(UC_ARM_REG_R7) == 0x77777777
        # Read MMIO Matrix2 (0xf42a7340..0xf42a7350) and Gamma49 (R=0x7400, G=0x7480, B=0x7c00)
        words = struct.unpack('<5I', uc.mem_read(0xF42A7340, 20))
        def s10(v):
            v &= 0x3FF
            return v - 1024 if v >= 512 else v
        mmio_mat2 = (
            s10(words[0] >> 16), s10(words[0]),
            s10(words[1] >> 16), s10(words[1]),
            s10(words[2] >> 16), s10(words[2]),
            s10(words[3] >> 16), s10(words[3]),
            s10(words[4]),
        )
        def read_gam_mmio(base_addr):
            raw_words = struct.unpack('<25I', uc.mem_read(base_addr, 100))
            nodes = []
            for idx in range(49):
                w = raw_words[idx >> 1]
                nodes.append(((w >> 16) if (idx & 1) else w) & 0x7FF)
            return tuple(nodes)
        return mmio_mat2, (
            read_gam_mmio(0xF42A7400),
            read_gam_mmio(0xF42A7480),
            read_gam_mmio(0xF42A7C00),
        )

    lcd_mat2, lcd_gams = run_mat2_and_gam49(patched_cp, 0)
    evf_mat2, evf_gams = run_mat2_and_gam49(patched_cp, 2)

    assert evf_mat2 == (256, 0, 0, 0, 256, 0, 0, 0, 256)
    assert all(g == screencolor.FACTORY_GAMMA49 for g in evf_gams)

    assert lcd_mat2 == norm['matrix2_q8']
    expected_gam = screencolor.eval_gamma_curve(norm['gamma_poly_q10'])
    assert all(g == expected_gam for g in lcd_gams)
