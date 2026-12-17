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
    assert info['gain_bgr_q7'] == screencolor.normalize(cfg)['rgb_gain_q7'] == (119, 128, 127)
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

    # A patched CP inspects without --output; options without --output are refused, not ignored.
    assert looktool_cli.main(['screen-color', str(out_cp)]) == 0
    assert json.loads(capsys.readouterr().out)['screen_color'] == res['screen_color']
    assert looktool_cli.main(['screen-color', str(src_cp), '--temp-ab', '4']) == 2
    assert looktool_cli.main(['screen-color', str(src_cp), '--in-camera-menu']) == 2
    assert looktool_cli.main(['screen-color', str(out_cp), '--output', str(rev_cp), '--disable', '--temp-ab', '2']) == 2
    capsys.readouterr()

    # CLI normalizes before checking in_camera_menu, so bad types raise type errors and enabled=False reverts
    bad_menu_json = tmp_path / 'bad_menu.json'
    bad_menu_json.write_text('{"in_camera_menu": "yes"}', encoding='utf-8')
    assert looktool_cli.main(['screen-color', str(src_cp), '--output', str(rev_cp), '--config-json', str(bad_menu_json)]) == 2
    assert 'true or false' in capsys.readouterr().err
    off_menu_json = tmp_path / 'off_menu.json'
    off_menu_json.write_text('{"enabled": false, "in_camera_menu": true}', encoding='utf-8')
    assert looktool_cli.main(['screen-color', str(out_cp), '--output', str(rev_cp), '--config-json', str(off_menu_json)]) == 0
    assert rev_cp.read_bytes() == src_cp.read_bytes()

    # Refuse patching or disabling a CP carrying live in-camera menu hooks via CLI
    from looktool import screencolormenu
    live_cp_path = tmp_path / 'live_cp.bin'
    live_buf = bytearray(src_cp.read_bytes())
    live_buf[screencolormenu.CP_IPC_HOOK_FILE:screencolormenu.CP_IPC_HOOK_FILE + 4] = screencolor._bl(
        screencolormenu.CP_BASE + screencolormenu.CP_IPC_HOOK_FILE, screencolor.CAVE_VA + 16
    )
    live_cp_path.write_bytes(bytes(live_buf))
    assert looktool_cli.main(['screen-color', str(live_cp_path), '--output', str(rev_cp), '--disable']) == 2
    assert 'live in-camera screen color menu' in capsys.readouterr().err


@pytest.mark.skipif(not HAS_OBJDUMP, reason='/usr/bin/objdump required')
def test_emitted_thumb2_disassembles_cleanly():
    cfg_bytes = screencolor.encode_config(screencolor.normalize({'temp_ab': 2, 'tint_gm': -1, 'saturation': 1, 'gamma': 'srgb_22'}))
    cave, meta = screencolor.assemble_cave(cfg_bytes)
    assert meta['code_bytes'] <= screencolor.CFG_VA - 4 - screencolor.CAVE_VA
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
        # gain_en=0 -> stock neutral gains; mat2 = Sony's LCD record (valid only in through mode)
        for slot in (0, 2):
            base = 0x0226A420 + slot * 0x84BA
            uc.mem_write(base + 0x82AE, b'\x01')  # hw_ch = 1 (VPH_PNL)
            struct.pack_into('<I', mem := bytearray(4), 0, 1)
            uc.mem_write(0x01A7E808 + slot * 4, bytes(mem))
            mat_id = struct.pack('<9H', *((0x1000, 0, 0, 0, 0x1000, 0, 0, 0, 0x100) if slot == 0 else (150, 29, 77, 939, 128, 981, 917, 1003, 128)))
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
        uc.mem_write(0xF42A7340, struct.pack('<I', 1 << 31))  # display-mode set: Matrix2 through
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
        return (b, g, r), mmio_7328, struct.unpack('<I', uc.mem_read(0xF42A7340, 4))[0] >> 31

    # Check slot=0 (LCD) -> adjusted; slot=2 (EVF) -> untouched!
    lcd_bgr, lcd_mmio, lcd_through = run_rgbgain(patched_cp, 0)
    evf_bgr, evf_mmio, evf_through = run_rgbgain(patched_cp, 2)
    stock_bgr, stock_mmio, stock_through = run_rgbgain(stock_cp, 0)
    assert (lcd_through, evf_through, stock_through) == (0, 1, 1)  # Matrix2 active only for the adjusted LCD
    gamma_only = screencolor.plan(stock_cp, {'gamma': 'srgb_22'})
    assert run_rgbgain(gamma_only, 0)[2] == 1  # unused matrix stays in through mode
    assert stock_bgr == (128, 128, 128) and stock_mmio == 0x00808080
    assert evf_bgr == (128, 128, 128) and evf_mmio == 0x00808080
    assert lcd_bgr == norm['rgb_gain_q7']  # exact Q7 of 128 -> 1.0 * mul
    assert lcd_mmio == ((lcd_bgr[2] << 16) | (lcd_bgr[1] << 8) | lcd_bgr[0])

    # Unassigned/out-of-range hw_ch (>= 2) skips VPH_SET_MAT2_THROUGH instead of indexing past vtable[0..1]
    for bad_hw_ch in (2, 3):
        uc = make_emu(patched_cp)
        out_b, out_g, out_r = 0x03009000, 0x03009004, 0x03009008
        uc.mem_write(0x01A7E808, struct.pack('<I', bad_hw_ch))
        uc.mem_write(0xF42A7340, struct.pack('<I', 1 << 31))
        uc.reg_write(UC_ARM_REG_SP, 0x03008000)
        uc.reg_write(UC_ARM_REG_R0, out_b)
        uc.reg_write(UC_ARM_REG_R1, out_g)
        uc.reg_write(UC_ARM_REG_R2, out_r)
        uc.reg_write(UC_ARM_REG_R3, 0)
        uc.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
        uc.emu_start(0x5594CA | 1, 0x5594CE)
        assert (uc.mem_read(out_b, 1)[0], uc.mem_read(out_g, 1)[0], uc.mem_read(out_r, 1)[0]) == norm['rgb_gain_q7']
        assert struct.unpack('<I', uc.mem_read(0xF42A7340, 4))[0] >> 31 == 1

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

    assert evf_mat2 == (150, 29, 77, 939 - 1024, 128, 981 - 1024, 917 - 1024, 1003 - 1024, 128)
    assert all(g == screencolor.FACTORY_GAMMA49 for g in evf_gams)

    assert lcd_mat2 == screencolor.matrix_to_hw(norm['matrix2_q8'])
    expected_gam = screencolor.eval_gamma_curve(norm['gamma_poly_q10'])
    assert all(g == expected_gam for g in lcd_gams)


def test_white_point_keeps_headroom_and_moves_along_locus():
    assert screencolor.white_point_gains(0, 0) == (1.0, 1.0, 1.0)
    previous = None
    for step in (-5, -3, -1, 1, 3, 5):
        r, g, b = screencolor.white_point_gains(step, 0)
        assert max(r, g, b) == pytest.approx(1.0)  # never boosts a channel past unity
        if previous is not None:
            assert r / b > previous  # A (warm) monotonically raises R/B
        previous = r / b
    r, g, b = screencolor.white_point_gains(0, 2)  # M: green is lowest relative to R and B
    assert g < r and g < b
    r, g, b = screencolor.white_point_gains(0, -2)  # G: green is the unity channel
    assert g == pytest.approx(1.0) and r < 1.0 and b < 1.0
    for temp in (-5, 0, 5):
        for tint in (-5, 0, 5):
            norm = screencolor.normalize({'temp_ab': temp, 'tint_gm': tint, 'in_camera_menu': True})
            assert max(norm['rgb_gain_q7']) == 128


def test_rgb_trim_multiplies_white_point():
    warm = screencolor.normalize({'temp_ab': 2})['rgb_gain_q7']
    trimmed = screencolor.normalize({'temp_ab': 2, 'rgb_gain_q7': (128, 128, 115)})['rgb_gain_q7']
    assert trimmed[:2] == warm[:2] and trimmed[2] == round(115 * warm[2] / 128)
    assert screencolor.normalize({'rgb_gain_q7': (130, 120, 140)})['rgb_gain_q7'] == (130, 120, 140)


def test_matrix_preserves_white_and_luma():
    assert screencolor.color_matrix(0, 0) == screencolor.IDENTITY_Q8
    assert screencolor.normalize({'hue': 0, 'saturation': 0}) is None
    for sat in (-5, -2.5, 0, 2.5, 5):
        for hue in (-15, -4, 0, 4, 15):
            mat = screencolor.color_matrix(sat, hue)
            rows = [mat[i:i + 3] for i in (0, 3, 6)]
            assert all(sum(row) == 256 for row in rows)
            # Luma of the output equals luma of the input (Rec.709), within Q8 rounding.
            for c in range(3):
                luma = sum(screencolor.LUMA709[r] * rows[r][c] for r in range(3)) / 256.0
                assert luma == pytest.approx(screencolor.LUMA709[c], abs=0.02)
    assert screencolor.normalize({'hue': 6})['mat2_en']


def test_contrast_is_exact_and_tone_curves_stay_monotonic():
    for contrast in (-5, -2, 2, 5):
        k = screencolor.CONTRAST_PER_STEP * contrast
        assert screencolor.fit_tone_poly(1.0, contrast) == (round(1024 * k), round(-2048 * k), 0)
    stronger = screencolor.eval_gamma_curve(screencolor.fit_tone_poly(1.0, 3))
    assert stronger[10] < screencolor.FACTORY_GAMMA49[10] and stronger[30] > screencolor.FACTORY_GAMMA49[30]
    for gamma in ('stock', 'srgb_22', 'soft_20', 'vivid_24', 'dark_28', 0.65, 1.4):
        for contrast in (-5, -2.5, 0, 2.5, 5):
            norm = screencolor.normalize({'gamma': gamma, 'contrast': contrast, 'in_camera_menu': True})
            dense = screencolor.eval_gamma_curve(norm['gamma_poly_q10'], tuple(range(1025)))
            assert all(b >= a for a, b in zip(dense, dense[1:]))
    with pytest.raises(ValueError):
        screencolor.normalize({'contrast': 6})
    with pytest.raises(ValueError):
        screencolor.normalize({'hue': float('nan')})


def test_normalize_is_idempotent_for_composition():
    # firmwarefeatures.options() normalizes once; plan() and the live menu normalize again.
    for cfg in ({'temp_ab': 3, 'tint_gm': -1.5, 'in_camera_menu': True},
                {'temp_ab': -2, 'rgb_gain_q7': (120, 128, 110), 'hue': 4, 'contrast': -1, 'gamma': 'srgb_22'},
                {'saturation': 2}):
        once = screencolor.normalize(cfg)
        assert screencolor.normalize(once) == once
        assert screencolor.plan(_synthetic_cp(), once) == screencolor.plan(_synthetic_cp(), cfg)
    assert screencolor.normalize(dict(screencolor.normalize({'in_camera_menu': True}), in_camera_menu=False)) is None


def test_matrix_register_order_matches_sony_ycbcr_coefficients():
    # BT.601 RGB -> YCbCr rows sent on the G (Y), B (Cb) and R (Cr) lanes.
    rgb_order = (128, -107, -21, 77, 150, 29, -43, -85, 128)
    sony = (150, 29, 77, 939 - 1024, 128, 981 - 1024, 917 - 1024, 1003 - 1024, 128)
    assert screencolor.matrix_to_hw(rgb_order) == sony
    assert screencolor.matrix_from_hw(sony) == rgb_order
    mat = screencolor.normalize({'saturation': 3, 'hue': -4})['matrix2_q8']
    assert screencolor.matrix_from_hw(screencolor.matrix_to_hw(mat)) == mat


def test_white_point_gains_apply_to_gamma_encoded_codes():
    # 5 mired per step must be the displayed shift after the ~2.6 panel gamma.
    r, g, b = (c ** screencolor.PANEL_GAMMA for c in screencolor.white_point_gains(4, 0))
    ref = screencolor._uv_to_linear_rgb(*screencolor._daylight_uv(screencolor.D65_MIRED))
    target = screencolor._uv_to_linear_rgb(*screencolor._daylight_uv(screencolor.D65_MIRED + 20))
    assert b / r == pytest.approx((target[2] / ref[2]) / (target[0] / ref[0]))
    assert screencolor.normalize({'temp_ab': 10})['rgb_gain_q7'][0] > 96


def test_rejects_ignored_or_unsafe_options():
    for cfg in ({'saturtion': 2}, {'matrix2_q8': screencolor.IDENTITY_Q8, 'saturation': 1},
                {'gamma_poly_q10': (10, 0, 0), 'contrast': 1}, {'gamma_poly_q10': (10, 0, 0), 'gamma': 'srgb_22'},
                {'gamma_poly_q10': (4000, 0, 0)}, {'gamma_poly_q10': (-3000, 0, 0)}, {'temp_ab': 10.5}):
        with pytest.raises(ValueError):
            screencolor.normalize(cfg)


def test_hue_direction_matches_its_label():
    def skin(hue):
        mat = screencolor.color_matrix(0, hue)
        return [sum(mat[3 * r + c] * (200, 150, 120)[c] for c in range(3)) / 256 for r in range(3)]
    redder, yellower = skin(-6), skin(6)
    assert redder[0] > 200 and redder[1] < 150 and redder[2] > 120
    assert yellower[0] < 200 and yellower[1] > 150 and yellower[2] < 120


def test_configuration_types_are_checked(tmp_path, capsys):
    bad = (
        {'temp_ab': '3'}, {'temp_ab': True}, {'tint_gm': [1]}, {'hue': float('nan')}, {'contrast': 10 ** 400},
        {'gamma': 10 ** 400}, {'gamma': [1]}, {'in_camera_menu': 'false'}, {'enabled': 'no', 'hue': 3},
        {'rgb_gain_q7': 100}, {'rgb_gain_q7': [100, 100]}, {'rgb_gain_q7': [100.5, 100, 100]},
        {'rgb_gain_q7': [True, 100, 100]}, {'gamma_poly_q10': ['1', 0, 0]}, {'matrix2_q8': [256] * 8},
        {'normalized': True}, {'normalized': True, 'rgb_gain_q7': [128, 128, 128]},
    )
    for config in bad:
        with pytest.raises(ValueError):
            screencolor.normalize(config)
    assert screencolor.normalize({'temp_ab': None, 'in_camera_menu': None}) is None
    assert screencolor.normalize({'gamma': '   '}) is None
    assert screencolor.normalize({'rgb_gain_q7': [100.0, 128, 128]})['rgb_gain_q7'] == (100, 128, 128)

    cp = tmp_path / 'cp.bin'
    cp.write_bytes(bytes(16))
    config = tmp_path / 'config.json'
    for text in ('[1]', 'null', '"x"'):
        config.write_text(text, encoding='utf-8')
        assert looktool_cli.main(['screen-color', str(cp), '--output', str(tmp_path / 'o.bin'), '--config-json', str(config)]) == 2
        assert 'must contain an object' in capsys.readouterr().err
