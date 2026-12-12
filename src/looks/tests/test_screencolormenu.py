"""Offline, objdump, UXC, GUI, and dual-arch Unicorn emulation tests for screencolormenu."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import pytest

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(ROOT / 'src'), str(ROOT / 'src/looks')]

from desktopapp import firmwarefeatures
from looktool import resources, screencolor, screencolormenu, voicelock

HAS_UNICORN = importlib.util.find_spec('unicorn') is not None
HAS_PYSIDE6 = importlib.util.find_spec('PySide6') is not None
HAS_OBJDUMP = Path('/usr/bin/objdump').is_file()
CP_PARTITION = ROOT.parent / 'a7c2-qemu/runtime/analysis/unpacked/tar/0700_part_image/dev/nflasha8'
USR_PARTITION = ROOT.parent / 'a7c2-qemu/runtime/analysis/unpacked/tar/0700_part_image/dev/nflasha15'


def _synthetic_ap():
    buf = bytearray(0x59A0000)
    buf[screencolormenu.AP_SPEECH_GATE:screencolormenu.AP_SPEECH_GATE + len(screencolormenu.AP_SPEECH_GATE_OFF)] = (
        screencolormenu.AP_SPEECH_GATE_OFF
    )
    for at, expected in screencolormenu.AP_CONTEXT:
        buf[at:at + len(expected)] = expected
    for at, orig8 in screencolormenu.AP_HELPER_SITES:
        buf[at:at + 8] = orig8
    for at, orig_inst, _ in screencolormenu.AP_CLAMP_WINDOWS:
        buf[at:at + len(orig_inst)] = orig_inst
    for (attr, at), label in zip(voicelock.WB_PRESET_ROWS, voicelock.WB_PRESET_LABELS):
        struct.pack_into('<3I', buf, at, attr, attr, label)
        buf[at + 0x2C:at + 0x2C + 26] = b'\x01\x00' * 13
    return bytes(buf)


def _synthetic_cp():
    buf = bytearray(0x1140B80)
    for at, expected in screencolormenu.CP_LIVE_CONTEXT:
        buf[at:at + len(expected)] = expected
    for at, orig_bl, _ in screencolor.HOOK_SPECS:
        buf[at:at + len(orig_bl)] = orig_bl
    buf[screencolormenu.CP_IPC_HOOK_FILE:screencolormenu.CP_IPC_HOOK_FILE + 4] = screencolormenu.CP_IPC_ORIG_BL
    return bytes(buf)


def _read_usr_files(*paths):
    sys.path.insert(0, str(ROOT / 'src/desktopapp/vendor'))
    from fwtool.archive import ext2
    wanted = set(paths)
    out = {}
    with contextlib.redirect_stdout(io.StringIO()):
        with USR_PARTITION.open('rb') as stream:
            for entry in ext2.readExt2(stream):
                if entry.path in wanted:
                    out[entry.path] = entry.contents.read()
    return out


def _read_cp_201():
    sys.path.insert(0, str(ROOT / 'src/desktopapp/vendor'))
    from fwtool.archive import fat
    with CP_PARTITION.open('rb') as stream:
        for entry in fat.readFat(stream):
            if entry.path == '/cpapp-b.bin':
                return entry.contents.read()
    raise FileNotFoundError('/cpapp-b.bin missing')


def test_ap_cp_live_guards_and_composition():
    ap = _synthetic_ap()
    assert not screencolormenu.active_ap(ap)
    patched_ap = screencolormenu.patch_ap(ap)
    assert screencolormenu.active_ap(patched_ap)
    # Speech gate 0x17b06ec stays strictly locked OFF
    assert patched_ap[screencolormenu.AP_SPEECH_GATE:screencolormenu.AP_SPEECH_GATE + 8] == screencolormenu.AP_SPEECH_GATE_OFF
    # 0x7d1 setter clamp windows restored and WB presets untouched
    for at, orig_inst, _ in screencolormenu.AP_CLAMP_WINDOWS:
        assert patched_ap[at:at + len(orig_inst)] == orig_inst
    assert not voicelock.wb_presets_hidden(patched_ap)

    # Refuses patching if speech gate was weakened
    unsafe_ap = bytearray(ap)
    unsafe_ap[screencolormenu.AP_SPEECH_GATE] ^= 1
    with pytest.raises(ValueError, match='Speech gate'):
        screencolormenu.active_ap(bytes(unsafe_ap))

    # CP live guards and inspect
    cp = _synthetic_cp()
    assert not screencolormenu.active_cp_live(cp)
    assert screencolormenu.inspect_cp_live(cp) is None
    patched_cp = screencolormenu.patch_cp_live(cp, {'gamma': 'srgb_22', 'tint_gm': -1.5, 'in_camera_menu': True})
    assert screencolormenu.active_cp_live(patched_cp)
    info = screencolormenu.inspect_cp_live(patched_cp)
    assert info is not None and info['in_camera_menu'] is True
    assert info['gamma_en'] and info['gain_en']
    assert info['live_code_va'] == screencolormenu.LIVE_CODE_VA
    assert '0x6d3bb4' in info['hooks']
    assert screencolormenu.patch_cp_live(patched_cp, enabled=False) == cp

    # options dependency check: in_camera_menu requires fixed_looks/custom_looks
    with pytest.raises(ValueError, match='固定外观'):
        firmwarefeatures.options({'custom_looks': False, 'screen_color': {'in_camera_menu': True}})
    opts = firmwarefeatures.options({'custom_looks': True, 'screen_color': {'in_camera_menu': True}})
    assert opts['screen_color']['in_camera_menu'] is True

    # Composition check between voice-disable & screen-color-menu-ap
    comp = firmwarefeatures.Composition({'appFw.so': ap, 'cpapp-b.bin': cp})
    comp.apply('voice-disable', {'appFw.so': voicelock.patch(ap)})
    comp.apply('screen-color-menu-ap', {'appFw.so': screencolormenu.patch_ap(comp.current['appFw.so'])}, replaces=('voice-disable',))
    comp.apply('screen-color-menu-cp', {'cpapp-b.bin': screencolormenu.patch_cp_live(cp, opts['screen_color'])})
    assert screencolormenu.active_ap(comp.current['appFw.so'])
    assert screencolormenu.active_cp_live(comp.current['cpapp-b.bin'])


@pytest.mark.skipif(not (USR_PARTITION.is_file() and CP_PARTITION.is_file()), reason='local unpacked 2.01 firmware required')
def test_firmwarefeatures_compose_static_and_live_menu(tmp_path, monkeypatch):
    import types
    from desktopapp import fixedruntime
    from looktool import bundle, device_layout, extraap, fixedbankcode, verticalpersist

    if importlib.util.find_spec('elftools') is None:
        monkeypatch.setitem(
            sys.modules,
            'desktopapp.firmwareprecapture',
            types.SimpleNamespace(present=lambda ap: False, remove=lambda target: ({}, None)),
        )
        monkeypatch.setattr(extraap, 'inspect', lambda ap: None)

    usr = _read_usr_files(
        '/lib/appFw.so',
        '/share/app/string_simplifiedchinese_func_j.uxc',
        '/share/app/string_english_func_j.uxc',
    )
    stock_ap = usr['/lib/appFw.so']
    stock_cp = _read_cp_201()

    class _Rec:
        def __init__(self, size):
            self.data = bytes(size)

    records = [
        {
            voicelock.SETTING: _Rec(1),
            voicelock.TRIGGER: _Rec(1),
            0x02CF0474: _Rec(1),
            0x02CF0476: _Rec(1),
            verticalpersist.SETTING: _Rec(1),
        },
        {},
    ]
    current_static = {
        'appFw.so': stock_ap,
        'cpapp-b.bin': stock_cp,
        'settings-ram.bin': bytes(64),
        'settings-saved.bin': bytes(64),
    }

    # 1. Static screen_color mode via firmwarefeatures.compose(custom_looks=False)
    monkeypatch.setattr(
        bundle,
        'plan',
        lambda cur, recs, sel, init: ({**cur}, [{}, {}], {}),
    )
    _, wanted_static, _, files_static, meta_static = firmwarefeatures.compose(
        current_static,
        records,
        dict(
            workspace=str(tmp_path / 'static'),
            custom_looks=False,
            fl23=False,
            sound=False,
            whitebalance=False,
            screen_color={'gamma': 'srgb_22', 'tint_gm': -1.5, 'in_camera_menu': False},
        ),
    )
    assert meta_static['screen_color'] is not None and meta_static['screen_color']['gamma_en']
    assert wanted_static[0][voicelock.SETTING] == b'\x01'
    assert '/share/app/string_simplifiedchinese_func_j.uxc' not in files_static

    # 2. Live in-camera menu mode via firmwarefeatures.compose(custom_looks=True, custom_slots=6)
    monkeypatch.setattr(firmwarefeatures, 'neutral_looks', lambda cur, recs: [])
    monkeypatch.setattr(device_layout, 'structural', lambda ap, cp: {'structural': True})
    monkeypatch.setattr(fixedruntime, 'prepare_source', lambda cur, out, recs, init, *, extra_code=None: (
        (lambda buf: (
            buf.__setitem__(
                slice(0xA400 + extra_code[0], 0xA400 + extra_code[0] + len(extra_code[1])),
                extra_code[1],
            ),
            (bytes(buf), b'', {'code_bytes': extra_code[0] + len(extra_code[1])}),
        )[-1])(bytearray(cur['cpapp-b.bin']))
    ))
    current_live = dict(current_static)
    current_live['strings/string_simplifiedchinese_func_j.uxc'] = usr['/share/app/string_simplifiedchinese_func_j.uxc']
    current_live['strings/string_english_func_j.uxc'] = usr['/share/app/string_english_func_j.uxc']
    target_live, wanted_live, _, files_live, meta_live = firmwarefeatures.compose(
        current_live,
        records,
        dict(
            workspace=str(tmp_path / 'live'),
            custom_looks=True,
            custom_slots=6,
            fixed_looks=True,
            fl23=False,
            sound=False,
            whitebalance=False,
            screen_color={'gamma': 'srgb_22', 'tint_gm': -1.5, 'in_camera_menu': True},
        ),
    )
    assert screencolormenu.active_ap(target_live['appFw.so'])
    assert screencolormenu.active_cp_live(target_live['cpapp-b.bin'])
    assert not voicelock.wb_presets_hidden(target_live['appFw.so'])
    assert wanted_live[0][0x02CF0474] == b'\x00'
    assert wanted_live[0][voicelock.SETTING] == b'\x04'
    assert wanted_live[0][0x02CF0476] == b'\x08'
    assert meta_live['screen_color']['in_camera_menu'] is True
    assert meta_live['screen_color']['live_code_present'] is True
    assert '/share/app/string_simplifiedchinese_func_j.uxc' in files_live
    assert '/share/app/string_english_func_j.uxc' in files_live
    zh_dec = resources.decode(files_live['/share/app/string_simplifiedchinese_func_j.uxc'])
    assert zh_dec['entries'][0x02008776]['text'] == '屏幕色彩调节'

    # 3. Rejects overlaying in-camera live menu onto an existing 4.x resident firmware
    from desktopapp import lookidentity
    from looktool import fixedbank
    monkeypatch.setattr(lookidentity, 'resident', lambda cur: False)
    monkeypatch.setattr(fixedbankcode, 'present', lambda cp: True)
    monkeypatch.setattr(fixedbank, 'extract_cp', lambda cp: b'')
    monkeypatch.setattr(fixedbank, 'parse', lambda raw: {'count': 6})
    with pytest.raises(ValueError, match='2.01'):
        firmwarefeatures.compose(
            current_live,
            records,
            dict(
                workspace=str(tmp_path / 'resident'),
                custom_looks=True,
                custom_slots=6,
                fixed_looks=True,
                fl23=False,
                sound=False,
                whitebalance=False,
                screen_color={'gamma': 'srgb_22', 'in_camera_menu': True},
            ),
        )


def test_lookup_tables_combine_temp_and_color_profile():
    boot_norm = screencolor.normalize({'gamma': 'srgb_22', 'tint_gm': -1.5, 'in_camera_menu': True})
    # Boot defaults: temp_idx=4 (Standard 0), color_idx=8 (display=7 Boot Default)
    raw_boot = bytearray(screencolormenu.compute_active_config(boot_norm, 4, 8))
    raw_boot[3] = (raw_boot[3] & 0x0F) | screencolor.FLAG_MAGIC
    boot_active = screencolor.decode_config(bytes(raw_boot))
    assert boot_active['gain_bgr_q7'] == boot_norm['rgb_gain_q7']
    assert boot_active['gamma_poly_q10'] == boot_norm['gamma_poly_q10']

    # Switching temp_idx=1 (A3) on top of Saturation +2 (display=9 -> raw color_idx=6)
    warm_sat = screencolormenu.compute_active_config(boot_norm, 1, 6)
    b, g, r, flags = struct.unpack_from('<3BB', warm_sat, 0)
    assert r > g > b
    assert bool(flags & screencolor.FLAG_MAT2)


@pytest.mark.skipif(not HAS_OBJDUMP, reason='/usr/bin/objdump required')
def test_emitted_aarch64_and_thumb2_disassemble_cleanly():
    ap_code = screencolormenu.assemble_ap_helper()
    e64 = b'\x7fELF\x02\x01\x01' + b'\x00' * 9
    ehdr64 = struct.pack('<16sHHIQQQIHHHHHH', e64, 2, 183, 1, screencolormenu.AP_CAVE_VA, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    phdr64 = struct.pack('<IIQQQQQQ', 1, 5, 120, screencolormenu.AP_CAVE_VA, screencolormenu.AP_CAVE_VA, len(ap_code), len(ap_code), 4)
    with tempfile.NamedTemporaryFile(suffix='.elf') as tf:
        tf.write(ehdr64 + phdr64 + ap_code)
        tf.flush()
        out64 = subprocess.run(['/usr/bin/objdump', '-d', '--triple=aarch64-none-elf', tf.name], capture_output=True, text=True, check=True).stdout
    assert '<unknown>' not in out64
    assert '0x34e552c' in out64 and '0x2506ff0' in out64

    _, live_cp, meta = screencolormenu.assemble_live_cp({'gamma': 'srgb_22'})
    code_only = live_cp[:meta['temp_table_va'] - screencolormenu.LIVE_CODE_VA]
    e32 = b'\x7fELF\x01\x01\x01' + b'\x00' * 9
    ehdr32 = struct.pack('<16sHHIIIIIHHHHHH', e32, 2, 40, 1, screencolormenu.LIVE_CODE_VA | 1, 52, 0, 0x05000000, 52, 32, 1, 0, 0, 0)
    phdr32 = struct.pack('<IIIIIIII', 1, 84, screencolormenu.LIVE_CODE_VA, screencolormenu.LIVE_CODE_VA, len(code_only), len(code_only), 5, 4)
    with tempfile.NamedTemporaryFile(suffix='.elf') as tf:
        tf.write(ehdr32 + phdr32 + code_only)
        tf.flush()
        out32 = subprocess.run(['/usr/bin/objdump', '-d', '--triple=thumbv7-none-eabi', tf.name], capture_output=True, text=True, check=True).stdout
    assert '<unknown>' not in out32


@pytest.mark.skipif(not USR_PARTITION.is_file(), reason='local unpacked usr image required')
def test_uxc_func_j_relabel_and_exact_inverse_on_real_201():
    # Swap check: UXC A1 (0x02008779) vs A3 (0x0200877B) match AP menu IDs 0xc03 vs 0xc01
    assert screencolormenu.UXC_LABELS_ZH[0x02008779] == '暖色温 +1 (A1)'
    assert screencolormenu.UXC_LABELS_ZH[0x0200877B] == '暖色温 +3 (A3)'
    assert screencolormenu.UXC_LABELS_EN[0x02008779] == 'Warm color temp +1 (A1)'
    assert screencolormenu.UXC_LABELS_EN[0x0200877B] == 'Warm color temp +3 (A3)'
    raws = _read_usr_files('/share/app/string_simplifiedchinese_func_j.uxc', '/share/app/string_english_func_j.uxc')
    assert len(raws) == 2
    for full_path, raw in raws.items():
        fname = Path(full_path).name
        changed, plan = screencolormenu.relabel_uxc(raw, filename=fname)
        assert screencolormenu.invert_uxc(changed, plan) == raw
        dec = resources.decode(changed)
        expected = screencolormenu.UXC_LABELS_BY_FILE[fname]
        for rid, text in expected.items():
            assert dec['entries'][rid]['text'] == text


@pytest.mark.skipif(not (HAS_UNICORN and USR_PARTITION.is_file() and CP_PARTITION.is_file()), reason='unicorn and local unpacked 2.01 firmware required')
def test_dual_arch_unicorn_ap_to_cp_live_menu_flow():
    from unicorn import Uc, UC_ARCH_ARM, UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, UC_MODE_THUMB
    from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_W0, UC_ARM64_REG_W2, UC_ARM64_REG_W4, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X3, UC_ARM64_REG_X30
    from unicorn.arm_const import (
        UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
        UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R9, UC_ARM_REG_SP,
    )

    usr = _read_usr_files('/lib/appFw.so')
    ap_patched = screencolormenu.patch_ap(voicelock.patch(usr['/lib/appFw.so']))
    assert screencolormenu.active_ap(ap_patched)

    # 1. AArch64 Unicorn: run 0x17b06ec (speech gate) + 0x1c11e00 (0x7d1) + 0x1c11ef4 (0x7d2) + 0x1c11fe8 (0x7d3) + stock 0x1c120dc (0x7d4)
    uc64 = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for start, size in ((0x017B0000, 0x2000), (0x01C11000, 0x2000)):
        uc64.mem_map(start, size)
        uc64.mem_write(start, ap_patched[start:start + size])
    uc64.mem_map(0x02506000, 0x2000)  # stub 0x2506ff0 -> ret
    uc64.mem_map(0x034E5000, 0x2000)  # stub 0x34e552c -> ret
    uc64.mem_write(0x02506FF0, struct.pack('<I', 0xD65F03C0))  # ret
    uc64.mem_write(0x034E552C, struct.pack('<I', 0xD65F03C0))  # ret
    uc64.mem_map(0x10000000, 0x10000)  # stack & struct scratch

    captured_ipc = []
    captured_notify = []

    def _on_bb_or_notify(u, addr, size, _):
        if addr == 0x034E552C:
            msg = bytes(u.mem_read(u.reg_read(UC_ARM64_REG_X1), 10))
            captured_ipc.append((u.reg_read(UC_ARM64_REG_W0), msg, u.reg_read(UC_ARM64_REG_W2), u.reg_read(UC_ARM64_REG_W4)))
        elif addr == 0x02506FF0:
            captured_notify.append(u.reg_read(UC_ARM64_REG_W0))

    uc64.hook_add(UC_HOOK_CODE, _on_bb_or_notify, begin=0x02506FF0, end=0x034E5530)

    # Verify speech gate returns 0
    uc64.reg_write(UC_ARM64_REG_SP, 0x10008000)
    uc64.reg_write(UC_ARM64_REG_X30, 0x1000FFF0)
    uc64.emu_start(0x017B06EC, 0x1000FFF0)
    assert uc64.reg_read(UC_ARM64_REG_W0) == 0

    def run_ap_commit(entry_va, attr, val, *, expect_ipc=True):
        captured_ipc.clear()
        captured_notify.clear()
        uc64.reg_write(UC_ARM64_REG_SP, 0x10008000)
        uc64.mem_write(0x10009000, struct.pack('<i', val))  # int value
        uc64.mem_write(0x10009100, struct.pack('<QQII', 0x10009000, 0, attr, 0))
        uc64.reg_write(UC_ARM64_REG_X0, 0x10009100)
        uc64.reg_write(UC_ARM64_REG_X30, 0x1000FFF0)
        uc64.emu_start(entry_va, 0x1000FFF0)
        assert uc64.reg_read(UC_ARM64_REG_SP) == 0x10008000
        assert len(captured_notify) == 1 and captured_notify[0] == attr
        if not expect_ipc:
            assert captured_ipc == []
            return None
        assert len(captured_ipc) == 1
        ep, msg, sz, rsz = captured_ipc[0]
        assert ep == 0x92840747 and sz == 10 and rsz == 12
        hdr = struct.unpack('<HHHHBB', msg)
        assert hdr[:5] == (0x200D, 0x0164, 0x000A, 0x8001, 1)
        return hdr[5]

    cmd_temp_a3 = run_ap_commit(0x1C11EF4, 0x7D2, 1)    # 0x7d2 Speed raw=1 -> Warm A3
    cmd_prof_15 = run_ap_commit(0x1C11FE8, 0x7D3, 0)    # 0x7d3 Volume raw=0 -> display=15 (sRGB2.2+Green)
    cmd_prof_9 = run_ap_commit(0x1C11FE8, 0x7D3, 6)     # 0x7d3 Volume raw=6 -> display=9 (Sat+2)
    cmd_off = run_ap_commit(0x1C11E00, 0x7D1, 1)        # 0x7d1 Setting=1 -> OFF
    cmd_on = run_ap_commit(0x1C11E00, 0x7D1, 0)         # 0x7d1 Setting=0 -> ON
    assert run_ap_commit(0x1C120DC, 0x7D4, 1, expect_ipc=False) is None  # 0x7d4 Long Press stays unhooked
    assert (cmd_temp_a3, cmd_prof_15, cmd_prof_9, cmd_off, cmd_on) == (0x01, 0x10, 0x16, 0x21, 0x20)

    # 2. Thumb-2 CP Unicorn: load real 2.01 cpapp-b.bin + LIVE_CODE_VA + LIVE_STATE_VA + MMIO
    stock_cp = _read_cp_201()
    boot_cfg = {'gamma': 'srgb_22', 'tint_gm': -1.5, 'in_camera_menu': True}
    boot_norm = screencolor.normalize(boot_cfg)
    _, live_code, _ = screencolormenu.assemble_live_cp(boot_cfg)
    patched_cp = screencolormenu.patch_cp_live(stock_cp, boot_cfg)

    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    cp_end = (screencolor.BASE + len(patched_cp) + 0xFFF) & ~0xFFF
    uc.mem_map(screencolor.BASE, cp_end - screencolor.BASE)
    uc.mem_write(screencolor.BASE, patched_cp)
    uc.mem_map(screencolormenu.LIVE_CODE_VA, 0x4000)
    uc.mem_write(screencolormenu.LIVE_CODE_VA, live_code)
    uc.mem_map(screencolormenu.LIVE_STATE_VA, 0x1000)
    uc.mem_map(0x01A70000, 0x00020000)
    uc.mem_map(0x01B10000, 0x00010000)
    uc.mem_map(0x02260000, 0x00050000)
    uc.mem_map(0x03000000, 0x00010000)
    uc.mem_map(0xF42A7000, 0x00002000)

    for slot in (0, 2):
        base = 0x0226A420 + slot * 0x84BA
        uc.mem_write(base + 0x82AE, b'\x01')
        uc.mem_write(0x01A7E808 + slot * 4, struct.pack('<I', 1))  # hw_ch = 1 (VPH_PNL -> 0xF42A7xxx)
        uc.mem_write(base + 0x575E, struct.pack('<9H', 0x100, 0, 0, 0, 0x100, 0, 0, 0, 0x100))
        gam_bytes = struct.pack('<49H', *screencolor.FACTORY_GAMMA49)
        uc.mem_write(base + 0x61B6, gam_bytes)
        uc.mem_write(base + 0x6226, gam_bytes)
        uc.mem_write(base + 0x6296, gam_bytes)
    uc.mem_write(0x0229BC50 + 0x28, struct.pack('<I', 1))
    # Stub VPH OS queue & auxiliary 0xbe2866 sibling calls; let real 0xbe75b8 write MMIO 0xF42A7328!
    uc.mem_write(0x6E10DC, bytes.fromhex('00207047'))  # bx lr (movs r0,#0)
    for stub in (0x559510, 0x55885C, 0xBE2ED0):
        uc.mem_write(stub, bytes.fromhex('7047'))  # bx lr

    captured_ipc_calls = []
    captured_vdf_store = []

    def _on_cp_hook(u, addr, size, _):
        if addr == 0x1FA664:
            captured_ipc_calls.append((u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1)))
        elif addr == 0x0300A830:
            captured_vdf_store.append(u.reg_read(UC_ARM_REG_R1) & 0xFF)

    uc.hook_add(UC_HOOK_CODE, _on_cp_hook, begin=0x1FA664, end=0x1FA668)
    uc.hook_add(UC_HOOK_CODE, _on_cp_hook, begin=0x0300A830, end=0x0300A834)

    # Scratch C++ objects for real CP 0x6d3b8a (VDF::DevCmdSetPanelColor):
    #   0x0300A000 = r4 (this, [0x0300A000] = vtable 0x0300B000)
    #   0x0300A100 = r6 (msg_obj, [0x0300A100] = vtable 0x0300B900)
    #   0x0300A200 = dest_obj ([0x0300A200] = vtable 0x0300BA00)
    #   0x0300A300 = payload [dev, cmd]
    #   0x0300A400 = dest_id word (0x90590819 LCD or 0x9059081a EVF)
    # Tiny Thumb-2 stubs at 0x0300A800..0x0300A860:
    def _stub_ret_const(va, val):
        raw = screencolormenu._lit32(0, val) + b'\x70\x47'
        uc.mem_write(va, raw)

    _stub_ret_const(0x0300A800, 0x0300A300)  # msg->vtable[0x8] -> payload
    _stub_ret_const(0x0300A810, 0x0300A200)  # msg->vtable[0x2c] -> dest_obj
    # 0x0300A820: dest_obj->vtable[0x18] reads *(uint32_t*)0x0300A400 -> r0
    uc.mem_write(0x0300A820, screencolormenu._lit32(0, 0x0300A400) + b'\x00\x68\x70\x47')
    # 0x0300A830: vdf->vtable[0x594] captured by UC_HOOK_CODE -> bx lr
    uc.mem_write(0x0300A830, b'\x70\x47')
    # 0x0300A840: vdf->vtable[0x40c] reads *(uint32_t*)0x0300A404 -> r0 (1=active, 0=boot inactive)
    uc.mem_write(0x0300A840, screencolormenu._lit32(0, 0x0300A404) + b'\x00\x68\x70\x47')
    # 0x0300A850: vdf->vtable[0x8cc] -> returns 0 (needed by 0x1f8e3c for EVF dest_id)
    _stub_ret_const(0x0300A850, 0)

    uc.mem_write(0x0300A000, struct.pack('<I', 0x0300B000))
    uc.mem_write(0x0300B000 + 0x40C, struct.pack('<I', 0x0300A840 | 1))
    uc.mem_write(0x0300B000 + 0x594, struct.pack('<I', 0x0300A830 | 1))
    uc.mem_write(0x0300B000 + 0x8CC, struct.pack('<I', 0x0300A850 | 1))
    uc.mem_write(0x0300A100, struct.pack('<I', 0x0300B900))
    uc.mem_write(0x0300B900 + 0x08, struct.pack('<I', 0x0300A800 | 1))
    uc.mem_write(0x0300B900 + 0x2C, struct.pack('<I', 0x0300A810 | 1))
    uc.mem_write(0x0300A200, struct.pack('<I', 0x0300BA00))
    uc.mem_write(0x0300BA00 + 0x18, struct.pack('<I', 0x0300A820 | 1))

    SENTINEL = 0x0300FFF0

    def send_cp_ipc(dev, cmd, *, active_display=1):
        captured_ipc_calls.clear()
        captured_vdf_store.clear()
        dest_id = 0x90590819 if dev == 1 else 0x9059081A
        uc.mem_write(0x0300A300, struct.pack('<BB', dev, cmd))
        uc.mem_write(0x0300A400, struct.pack('<II', dest_id, active_display))
        uc.reg_write(UC_ARM_REG_SP, 0x03008000)
        uc.reg_write(UC_ARM_REG_R0, 0)
        uc.reg_write(UC_ARM_REG_R1, 0x0300A100)  # msg_obj
        uc.reg_write(UC_ARM_REG_R2, 0x0300A000)  # vdf this
        uc.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
        uc.emu_start(0x6D3B8A | 1, SENTINEL)
        if dev == 1:
            assert captured_vdf_store == [0]  # payload[1] sanitized before VDF[0x6c8c] store!
            assert captured_ipc_calls == ([(1, 0)] if active_display else [])
        else:
            assert captured_vdf_store == [cmd]  # non-LCD untouched!
            assert captured_ipc_calls == ([(2, cmd)] if active_display else [])

    def _decode_mmio():
        gain_word = struct.unpack('<I', uc.mem_read(0xF42A7328, 4))[0]
        gain_bgr = (gain_word & 0xFF, (gain_word >> 8) & 0xFF, (gain_word >> 16) & 0xFF)
        words = struct.unpack('<5I', uc.mem_read(0xF42A7340, 20))
        def s10(v):
            v &= 0x3FF
            return v - 1024 if v >= 512 else v
        mat2 = (
            s10(words[0] >> 16), s10(words[0]), s10(words[1] >> 16), s10(words[1]),
            s10(words[2] >> 16), s10(words[2]), s10(words[3] >> 16), s10(words[3]), s10(words[4]),
        )
        gam_words = struct.unpack('<25I', uc.mem_read(0xF42A7400, 100))
        gam = tuple(((gam_words[i >> 1] >> (16 if i & 1 else 0)) & 0x7FF) for i in range(49))
        return gain_bgr, mat2, gam

    def read_slot_hw(slot):
        uc.mem_write(0xF42A7328, bytes(4))
        uc.mem_write(0xF42A7340, bytes(20))
        uc.mem_write(0xF42A7400, bytes(100))
        sp = 0x03008000
        out_b, out_g, out_r = 0x03009000, 0x03009004, 0x03009008
        uc.reg_write(UC_ARM_REG_SP, sp)
        uc.reg_write(UC_ARM_REG_R0, out_b)
        uc.reg_write(UC_ARM_REG_R1, out_g)
        uc.reg_write(UC_ARM_REG_R2, out_r)
        uc.reg_write(UC_ARM_REG_R3, slot)
        uc.emu_start(0x5594CA | 1, 0x5594CE)
        b, g, r = uc.mem_read(out_b, 1)[0], uc.mem_read(out_g, 1)[0], uc.mem_read(out_r, 1)[0]
        uc.reg_write(UC_ARM_REG_SP, sp)
        uc.reg_write(UC_ARM_REG_R0, slot)
        uc.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
        uc.mem_write(0x0229BC50 + slot * 0xE8 + 0x28, struct.pack('<I', 1))
        uc.emu_start(0x558B1C | 1, SENTINEL)
        _, mat2, gam = _decode_mmio()
        return {'bgr': (b, g, r), 'mat2': mat2, 'gam': gam}

    def run_vph_tick_slot0():
        uc.mem_write(0xF42A7328, bytes(4))
        uc.mem_write(0xF42A7340, bytes(20))
        uc.mem_write(0xF42A7400, bytes(100))
        uc.reg_write(UC_ARM_REG_SP, 0x03008000)
        uc.reg_write(UC_ARM_REG_R0, 0)
        uc.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
        uc.emu_start(0xBE2866 | 1, SENTINEL)
        gain_bgr, mat2, gam = _decode_mmio()
        return {'setgain_hw': gain_bgr, 'mat2': mat2, 'gam': gam}

    # A) Boot defaults (before any IPC): LCD gets sRGB 2.2 + Green, EVF untouched
    lcd0 = read_slot_hw(0)
    evf0 = read_slot_hw(2)
    assert lcd0['bgr'] == boot_norm['rgb_gain_q7']
    assert lcd0['gam'] == screencolor.eval_gamma_curve(boot_norm['gamma_poly_q10'])
    assert evf0['bgr'] == (128, 128, 128) and evf0['gam'] == screencolor.FACTORY_GAMMA49

    # B) AP sends Warm A3 (cmd_temp_a3) + Sat +2 (cmd_prof_9): authentic VPH tick 0xbe2866(0) consumes 0x0229BD10!
    send_cp_ipc(1, cmd_temp_a3)
    send_cp_ipc(1, cmd_prof_9)
    assert uc.mem_read(screencolormenu.LIVE_STATE_VA + 7, 1)[0] == 1  # dirty set
    assert struct.unpack('<I', uc.mem_read(screencolormenu.VPH_SLOT0_DIRTY_VA, 4))[0] == 1
    tick1 = run_vph_tick_slot0()
    assert uc.mem_read(screencolormenu.LIVE_STATE_VA + 7, 1)[0] == 0  # dirty cleared by mat2_gam49_handler
    assert struct.unpack('<I', uc.mem_read(screencolormenu.VPH_SLOT0_DIRTY_VA, 4))[0] == 0  # cleared by 0xbe2866(0)
    expected1 = bytearray(screencolormenu.compute_active_config(boot_norm, 1, 6))
    expected1[3] = (expected1[3] & 0x0F) | screencolor.FLAG_MAGIC
    d1 = screencolor.decode_config(bytes(expected1))
    assert tick1['setgain_hw'] == d1['gain_bgr_q7']
    assert tick1['mat2'] == d1['matrix2_q8']
    evf1 = read_slot_hw(2)
    assert evf1['bgr'] == (128, 128, 128) and evf1['mat2'] == (256, 0, 0, 0, 256, 0, 0, 0, 256)

    # C) AP sends Profile 15 (cmd_prof_15) -> 0xbe2866(0) updates Gamma49 to sRGB 2.2 and gain to sRGB2.2+Green+A3
    send_cp_ipc(1, cmd_prof_15)
    tick2 = run_vph_tick_slot0()
    assert tick2['gam'] == screencolor.eval_gamma_curve(boot_norm['gamma_poly_q10'])

    # D) AP sends Setting OFF (cmd_off) -> 0xbe2866(0) pushes stock (128, 128, 128) via 0xbe75b8 + stock MMIO; ON restores!
    send_cp_ipc(1, cmd_off)
    tick_off = run_vph_tick_slot0()
    assert tick_off['setgain_hw'] == (128, 128, 128)
    assert tick_off['mat2'] == (256, 0, 0, 0, 256, 0, 0, 0, 256)
    assert tick_off['gam'] == screencolor.FACTORY_GAMMA49

    send_cp_ipc(1, cmd_on)
    tick_on = run_vph_tick_slot0()
    assert tick_on['gam'] == tick2['gam'] and tick_on['setgain_hw'] == tick2['setgain_hw']

    # E) Boot-time inactive display (vtable[0x40c] == 0): BK4 restore STILL updates LIVE_STATE_VA cleanly!
    send_cp_ipc(1, cmd_temp_a3, active_display=0)
    send_cp_ipc(1, cmd_prof_9, active_display=0)
    tick_boot_bk4 = run_vph_tick_slot0()
    assert tick_boot_bk4['setgain_hw'] == d1['gain_bgr_q7']
    assert tick_boot_bk4['mat2'] == d1['matrix2_q8']

    # F) Non-LCD EVF (dest_id 0x9059081a -> dev=2): passes through completely untouched
    before_state = bytes(uc.mem_read(screencolormenu.LIVE_STATE_VA, 36))
    send_cp_ipc(2, 5, active_display=1)
    assert bytes(uc.mem_read(screencolormenu.LIVE_STATE_VA, 36)) == before_state


@pytest.mark.skipif(not HAS_PYSIDE6, reason='PySide6 required for desktop GUI panel test')
def test_desktop_window_screen_color_panel():
    from PySide6 import QtWidgets as W
    from unittest.mock import patch
    from desktopapp import window

    app = W.QApplication.instance() or W.QApplication([])
    with patch.object(window, 'load_settings', return_value={}):
        view = window.Window(demo=True)
    try:
        view.timer.stop()
        # Unchecked by default -> screen_color is None
        assert view.firmware_args()['screen_color'] is None

        # Enable screen color panel
        view.local_screen_color.setChecked(True)
        args = view.firmware_args()
        sc = args['screen_color']
        assert sc['gamma'] == 'srgb_22' and sc['tint_gm'] == -1.5 and sc['in_camera_menu'] is True

        # Unchecking custom looks disables and unchecks in-camera menu automatically
        view.local_looks.setChecked(False)
        assert not view.local_screen_color_menu.isEnabled()
        assert view.firmware_args()['screen_color']['in_camera_menu'] is False

        # Custom RGB % mapping
        view.screen_rgb_custom.setChecked(True)
        view.screen_rgb_r.setValue(110)
        view.screen_rgb_g.setValue(95)
        view.screen_rgb_b.setValue(90)
        norm = firmwarefeatures.options(view.firmware_args())['screen_color']
        assert norm['rgb_gain_q7'] == (round(90 * 128 / 100), round(95 * 128 / 100), round(110 * 128 / 100))
    finally:
        view.process = None
        view.close()
