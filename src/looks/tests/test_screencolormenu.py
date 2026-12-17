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
    for at, original in screencolormenu.AP_HELPER_SITES + (screencolormenu.AP_SEQUENCE_SITE, screencolormenu.AP_ONOFF_SITE):
        buf[at:at + len(original)] = original
    for at, _, clamped in screencolormenu.AP_CLAMP_WINDOWS:
        buf[at:at + len(clamped)] = clamped  # voice lock already complete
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
    buf[screencolormenu.CP_TICK_HOOK_FILE:screencolormenu.CP_TICK_HOOK_FILE + 4] = screencolormenu.CP_TICK_ORIG_BL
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
    # Screen Reader 0x7d1 stays clamped Off and its notify stays stock; WB presets untouched
    for at, _, clamped in screencolormenu.AP_CLAMP_WINDOWS:
        assert patched_ap[at:at + len(clamped)] == clamped
    at, orig8 = screencolormenu.AP_ONOFF_SITE
    assert patched_ap[at:at + 8] == orig8
    assert not voicelock.wb_presets_hidden(patched_ap)
    assert voicelock.active(patched_ap) and screencolormenu.ap_menu_installed(patched_ap)
    # Re-applying the voice lock is a no-op; unlocking speech over the helper is refused
    assert voicelock.patch(patched_ap) == patched_ap
    with pytest.raises(ValueError, match='LCD color menu'):
        voicelock.patch(patched_ap, False)

    # An earlier/different helper revision at AP_CAVE_VA referenced by AP_HELPER_SITES is still locked
    legacy_ap = bytearray(patched_ap)
    legacy_ap[screencolormenu.AP_CAVE_VA:screencolormenu.AP_CAVE_VA + 4] = b'\x1f\x20\x03\xd5'
    assert screencolormenu.ap_menu_installed(bytes(legacy_ap))
    with pytest.raises(ValueError, match='LCD color menu'):
        voicelock.patch(bytes(legacy_ap), False)

    # Refuses patching if a 0x7d1 clamp was removed
    unclamped = bytearray(ap)
    at, original, _ = screencolormenu.AP_CLAMP_WINDOWS[0]
    unclamped[at:at + len(original)] = original
    with pytest.raises(ValueError, match='clamp'):
        screencolormenu.active_ap(bytes(unclamped))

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
    assert '0x1c45ca' in info['hooks']
    assert screencolormenu.patch_cp_live(patched_cp, enabled=False) == cp
    for bad_flags in (0xB0, 0xB3):
        bad_cp = bytearray(patched_cp)
        bad_cp[screencolor.CFG_FILE + 3] = bad_flags
        with pytest.raises(ValueError, match='Invalid live screen-color config signature'):
            screencolormenu.active_cp_live(bytes(bad_cp))
    # The earlier layout hooked a handler that message 0x0164 never reaches: name it, never reuse it
    legacy_cp = bytearray(patched_cp)
    at = screencolormenu.CP_IPC_HOOK_FILE
    legacy_cp[at:at + 4] = screencolormenu.CP_IPC_ORIG_BL
    at = screencolormenu.CP_LEGACY_IPC_HOOK_FILE
    legacy_cp[at:at + 4] = screencolor._bl(screencolormenu.CP_BASE + at, screencolor.CAVE_VA + 16)
    legacy_cp = bytes(legacy_cp)
    assert screencolormenu.live_hooks_present(legacy_cp) and not screencolormenu.legacy_menu_present(patched_cp)
    for call in (screencolormenu.active_cp_live, screencolormenu.inspect_any, screencolormenu.patch_cp_live):
        with pytest.raises(ValueError, match='earlier in-camera screen color menu'):
            call(legacy_cp)
    assert screencolormenu.inspect_any(cp) is None
    assert screencolormenu.inspect_any(patched_cp) == screencolormenu.inspect_cp_live(patched_cp)
    static_cp = screencolor.plan(cp, {'temp_ab': 4, 'saturation': 2})
    assert screencolormenu.inspect_any(static_cp) == screencolor.inspect(static_cp)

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

    if importlib.util.find_spec('elftools') is None or importlib.util.find_spec('keystone') is None:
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
            screencolormenu.TEMP_KEY: _Rec(1),
            screencolormenu.PROFILE_KEY: _Rec(1),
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
    assert wanted_live[0][voicelock.SETTING] == b'\x01'  # 0x7d1 Screen Reader stays Off
    for at, _, clamped in screencolormenu.AP_CLAMP_WINDOWS:
        assert target_live['appFw.so'][at:at + len(clamped)] == clamped
    assert wanted_live[0][0x02CF0476] == b'\x04' and wanted_live[0][0x02CF0477] == b'\x08'
    # Keys and attributes come from Sony's own tables, not from neighbouring records.
    for key, attribute in ((voicelock.SETTING, 0x7D1), (screencolormenu.TEMP_KEY, 0x7D2), (screencolormenu.PROFILE_KEY, 0x7D3)):
        row = 0x4BAC870 + (attribute - 0x7D1) * 0x38
        assert struct.unpack_from('<III', stock_ap, row) == (key, 0, attribute)
        descriptor = 0x57BB980 + (attribute - 0x7D1) * 0x20
        assert struct.unpack_from('<I', stock_ap, descriptor + 8)[0] == attribute
        assert struct.unpack_from('<II', stock_ap, descriptor + 16) == (3, key)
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


def _rows(preset):
    boot = screencolor.normalize(dict(preset, in_camera_menu=True))
    _, table = screencolormenu.encode_lookup_tables(boot)
    rows = []
    for display in range(16):
        raw = bytearray(table[display * 28:display * 28 + 28])
        raw[3] = (raw[3] & 0x0F) | screencolor.FLAG_MAGIC
        rows.append(screencolor.decode_config(bytes(raw)))
    return rows


@pytest.mark.parametrize('preset', [
    {}, {'gamma': 'srgb_22', 'tint_gm': -1.5},
    {'temp_ab': 4.0, 'tint_gm': -0.5, 'saturation': 1.0, 'hue': -3.0, 'gamma': 'soft_20'},
    {'tint_gm': -1.0, 'saturation': 1.5, 'contrast': 2.0, 'gamma': 'srgb_22'},
])
def test_profiles_change_only_what_they_are_named_after(preset):
    rows = _rows(preset)
    boot = rows[7]
    tone = lambda row, v: screencolor._eval_tone(row['gamma_poly_q10'], v)
    green = lambda row: row['gain_bgr_q7'][1] / sum(row['gain_bgr_q7'])
    stock = rows[0]
    assert not (stock['gain_en'] or stock['gamma_en'] or stock['mat2_en'])
    assert rows[15]['gain_bgr_q7'] == (88, 88, 128) and not (rows[15]['gamma_en'] or rows[15]['mat2_en'])
    # Tint: gains only, in order, without darkening the strongest channel
    assert green(rows[2]) > green(rows[1]) > green(boot) > green(rows[3]) > green(rows[4])
    # Saturation: matrix only; red's own coefficient grows step by step
    reds = [rows[i]['matrix2_q8'][0] for i in (5, 6, 7, 8, 9)]
    assert reds == sorted(set(reds))
    # Contrast: shadows and highlights move apart around a fixed middle
    low, high = 300, 800
    spread = [tone(rows[i], high) - tone(rows[i], low) for i in (10, 7, 11)]
    assert spread == sorted(set(spread))
    for index, changed in ((1, 'gain_bgr_q7'), (2, 'gain_bgr_q7'), (3, 'gain_bgr_q7'), (4, 'gain_bgr_q7'),
                           (5, 'matrix2_q8'), (6, 'matrix2_q8'), (8, 'matrix2_q8'), (9, 'matrix2_q8'),
                           (10, 'gamma_poly_q10'), (11, 'gamma_poly_q10'), (12, 'matrix2_q8')):
        for key in ('gain_bgr_q7', 'matrix2_q8', 'gamma_poly_q10'):
            assert (rows[index][key] != boot[key]) == (key == changed), (index, key)
        if changed == 'gain_bgr_q7':
            assert max(rows[index][changed]) == max(boot[changed])
        if changed == 'matrix2_q8':
            assert [sum(rows[index][changed][r:r + 3]) for r in (0, 3, 6)] == [256] * 3
    # Midtones: one step brighter or darker than any preset, never a repeat of it
    for index, ratio in ((13, 2.2 / 2.6), (14, 2.6 / 2.2)):
        assert rows[index]['matrix2_q8'] == boot['matrix2_q8']
        assert screencolor.tone_exponent(rows[index]['gamma_poly_q10']) == pytest.approx(
            screencolor.tone_exponent(boot['gamma_poly_q10']) * ratio, rel=0.02)
    assert tone(rows[13], 512) > tone(boot, 512) + 20 > tone(rows[14], 512) + 40


def test_temperature_steps_are_even():
    steps = [row['temp_ab'] for row in screencolormenu.TEMP_STEPS]
    assert [row['raw'] for row in screencolormenu.TEMP_STEPS] == list(range(7))
    assert {a - b for a, b in zip(steps, steps[1:])} == {2.5} and steps[screencolormenu.BOOT_TEMP_RAW] == 0.0


def test_white_point_gain_allows_for_the_tone_curve():
    plain = screencolor.normalize({'temp_ab': 4})['rgb_gain_q7']
    soft = screencolor.normalize({'temp_ab': 4, 'gamma': 'soft_20'})['rgb_gain_q7']
    assert soft[0] < plain[0] and soft[2] == plain[2] == 128
    # The same linear white ratio behind either curve
    assert (soft[0] / 128) ** (2.6 * screencolor.GAMMA_PRESETS['soft_20']) == pytest.approx((plain[0] / 128) ** 2.6, abs=0.02)


@pytest.mark.skipif(not USR_PARTITION.is_file(), reason='local unpacked 2.01 firmware required')
def test_menu_labels_match_sonys_option_records():
    """Each raw value is named by the string id in the option record before its own."""
    from looktool import resources
    files = _read_usr_files('/lib/appFw.so', *('/share/app/string_english_' + n for n in ('func_j.uxc', 'vertical.uxc')))
    ap = files['/lib/appFw.so']

    def string_id(first, value):
        record = first + value * 0xB8
        assert struct.unpack_from('<I', ap, record - 4)[0] == value
        return struct.unpack_from('<I', ap, record - 0xB8 + 0x5C)[0]

    for step in screencolormenu.TEMP_STEPS:
        rid = string_id(0x59D94EC, step['raw'])
        assert rid == step['id_suffix']
        assert screencolormenu.UXC_LABELS_EN[rid] == step['label_en']
        assert screencolormenu.UXC_LABELS_ZH[rid] == step['label_zh']
    entries = resources.decode(files['/share/app/string_english_vertical.uxc'])['entries']
    for raw in range(16):
        assert entries[string_id(0x59E0CC4, raw)]['text'] == str(15 - raw)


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
    # Unaligned UXC trailing bytes are rejected cleanly by resources.decode()
    sample_raw = next(iter(raws.values()))
    sample_fname = Path(next(iter(raws))).name
    with pytest.raises(ValueError, match='alignment'):
        screencolormenu.relabel_uxc(sample_raw + b'\x00', filename=sample_fname)


@pytest.mark.skipif(not (HAS_UNICORN and USR_PARTITION.is_file() and CP_PARTITION.is_file()), reason='unicorn and local unpacked 2.01 firmware required')
def test_dual_arch_unicorn_ap_to_cp_live_menu_flow():
    from unicorn import Uc, UcError, UC_ARCH_ARM, UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, UC_MODE_THUMB, arm64_const
    from unicorn.arm64_const import UC_ARM64_REG_SP, UC_ARM64_REG_W0, UC_ARM64_REG_W4, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X30
    from unicorn.arm_const import (
        UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
        UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6,
        UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R11, UC_ARM_REG_SP,
    )

    usr = _read_usr_files('/lib/appFw.so')
    ap_patched = screencolormenu.patch_ap(voicelock.patch(usr['/lib/appFw.so']))
    assert screencolormenu.active_ap(ap_patched)

    # 1. AArch64 Unicorn: the speech gate, the notify tails and the viewfinder colour sequence
    QUEUE, NOTIFY, SEND, EVF_SEND = (
        screencolormenu.AP_QUEUE_EVF_TEMP_FN, screencolormenu.AP_NOTIFY_FN,
        screencolormenu.AP_BB_SEND_FN, screencolormenu.AP_EVF_TEMP_SEND_FN)
    TEMP_VALUE, PROFILE_VALUE = 0x07E73060, 0x07E73088  # read by Sony's own getters
    uc64 = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for start, size in ((0x017B0000, 0x2000), (0x01C11000, 0x2000), (0x02779000, 0x1000), (0x034C6000, 0x1000)):
        uc64.mem_map(start, size)
        uc64.mem_write(start, ap_patched[start:start + size])
    ap_calls = []
    TRASH = [getattr(arm64_const, f'UC_ARM64_REG_X{i}') for i in range(1, 19)]
    SAVED = [getattr(arm64_const, f'UC_ARM64_REG_X{i}') for i in range(19, 30)]

    def _on_ap_call(u, addr, size, _):
        args = [u.reg_read(reg) for reg in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2)]
        message = bytes(u.mem_read(args[1], 10)) if addr == SEND else b''
        ap_calls.append((addr, args, message, u.reg_read(UC_ARM64_REG_W4)))
        for reg in TRASH:  # a callee may destroy every caller-saved register
            u.reg_write(reg, 0xDEAD0000DEAD0000)
        u.reg_write(UC_ARM64_REG_X0, 0x7E57)

    for stub in (QUEUE, NOTIFY, SEND, EVF_SEND, 0x03683324, 0x036833E4):
        with contextlib.suppress(UcError):
            uc64.mem_map(stub & ~0xFFF, 0x1000)
        uc64.mem_write(stub, struct.pack('<I', 0xD65F03C0))  # ret
        if stub in (QUEUE, NOTIFY, SEND, EVF_SEND):
            uc64.hook_add(UC_HOOK_CODE, _on_ap_call, begin=stub, end=stub)
    uc64.mem_map(0x07E73000, 0x1000)
    uc64.mem_map(0x10000000, 0x10000)  # stack & struct scratch

    def run_ap(entry, x0, x1=0):
        ap_calls.clear()
        uc64.mem_write(0x10000000, b'\xA5' * 0x8000)
        for i, reg in enumerate(SAVED):
            uc64.reg_write(reg, 0x1900 + i)
        uc64.reg_write(UC_ARM64_REG_SP, 0x10008000)
        uc64.reg_write(UC_ARM64_REG_X0, x0)
        uc64.reg_write(UC_ARM64_REG_X1, x1)
        uc64.reg_write(UC_ARM64_REG_X30, 0x1000FFF0)
        uc64.emu_start(entry, 0x1000FFF0)
        assert uc64.reg_read(UC_ARM64_REG_SP) == 0x10008000
        assert [uc64.reg_read(reg) for reg in SAVED] == [0x1900 + i for i in range(len(SAVED))]

    run_ap(0x017B06EC, 0)
    assert uc64.reg_read(UC_ARM64_REG_W0) == 0  # speech gate

    def run_ap_notify(entry, attr, *, null_ptr=False):
        uc64.mem_write(0x10009000, struct.pack('<i', 4))
        uc64.mem_write(0x10009100, struct.pack('<QQII', 0 if null_ptr else 0x10009000, 0, attr, 0))
        run_ap(entry, 0x10009100)
        assert ap_calls[-1][0] == NOTIFY and ap_calls[-1][1][0] == attr
        return [(addr, args) for addr, args, _, _ in ap_calls[:-1]]

    # boot_start_seq restores 0x7d2/0x7d3 on the boot thread: the tails may only queue Sony's
    # sequence there. A send would assert or wait forever if the CP is not answering yet.
    queued = [(QUEUE, [0, 1, 0])]
    assert run_ap_notify(0x1C11EF4, 0x7D2) == queued
    assert run_ap_notify(0x1C11FE8, 0x7D3) == queued
    assert run_ap_notify(0x1C11EF4, 0x7D2, null_ptr=True) == queued
    assert run_ap_notify(0x1C11E00, 0x7D1) == []  # Screen Reader stays unhooked
    assert run_ap_notify(0x1C120DC, 0x7D4) == []  # Long Press stays unhooked
    # The 0x7d2 tail is folded with attribute 0x1ce3 (and may carry NULL [x0]): never ours
    assert run_ap_notify(0x1C11EF4, 0x1CE3) == []
    assert run_ap_notify(0x1C11EF4, 0x1CE3, null_ptr=True) == []

    def run_ap_sequence(temp, profile):
        """Sony's sequence body 0x34c6118: its own request first, then both selections."""
        uc64.mem_write(TEMP_VALUE, struct.pack('<I', temp))
        uc64.mem_write(PROFILE_VALUE, struct.pack('<I', profile))
        run_ap(0x034C6118, 0x10009200, 0x10009208)
        assert ap_calls[0][:2] == (EVF_SEND, [0x10009200, 0x10009208, ap_calls[0][1][2]])
        assert [call[0] for call in ap_calls] == [EVF_SEND, SEND, SEND]
        values = []
        for _, args, message, reply_size in ap_calls[1:]:
            assert args[0] & 0xFFFFFFFF == 0x92840747 and args[2] & 0xFFFFFFFF == 10 and reply_size == 12
            header = struct.unpack('<HHHHBB', message)
            assert header[:5] == (0x200D, 0x0164, 0x000A, 0x8001, 1)
            values.append(header[5])
        return tuple(values)

    cmd_temp_a3, cmd_prof_15 = run_ap_sequence(1, 0)        # Warm A3, display=15 (red test)
    cmd_temp_std, cmd_prof_14 = run_ap_sequence(4, 1)       # Standard, display=14 (sRGB 2.2)
    _, cmd_prof_9 = run_ap_sequence(4, 6)                   # display=9 (Sat+2)
    _, cmd_prof_stock = run_ap_sequence(4, 15)              # display=0 (Stock)
    assert (cmd_temp_a3, cmd_prof_15, cmd_prof_14, cmd_prof_9, cmd_temp_std, cmd_prof_stock) == (0xA1, 0xB0, 0xB1, 0xB6, 0xA4, 0xBF)
    assert run_ap_sequence(0xFFFFFFFF, 0xFFFFFFF0) == (0xAF, 0xB0)  # out-of-range values keep their tag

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
    uc.mem_map(screencolormenu.LIVE_STATE_VA & ~0xFFF, 0x1000)
    uc.mem_map(0x01A70000, 0x00020000)
    uc.mem_map(0x01B10000, 0x00010000)
    uc.mem_map(0x02260000, 0x00050000)
    uc.mem_map(0x03000000, 0x00010000)
    uc.mem_map(0xF42A7000, 0x00002000)

    for slot in (0, 2):
        base = 0x0226A420 + slot * 0x84BA
        uc.mem_write(base + 0x82AE, b'\x01')
        uc.mem_write(0x01A7E808 + slot * 4, struct.pack('<I', 1))  # hw_ch = 1 (VPH_PNL -> 0xF42A7xxx)
        uc.mem_write(base + 0x575E, struct.pack('<9H', *((0x1000, 0, 0, 0, 0x1000, 0, 0, 0, 0x100) if slot == 0 else (0x100, 0, 0, 0, 0x100, 0, 0, 0, 0x100))))
        gam_bytes = struct.pack('<49H', *screencolor.FACTORY_GAMMA49)
        uc.mem_write(base + 0x61B6, gam_bytes)
        uc.mem_write(base + 0x6226, gam_bytes)
        uc.mem_write(base + 0x6296, gam_bytes)
    uc.mem_write(0x0229BC50 + 0x28, struct.pack('<I', 1))
    uc.mem_write(screencolormenu.VPH_SLOT0_ACTIVE_VA, struct.pack('<I', 1))  # the LCD is displayed
    # Stub VPH OS queue & auxiliary 0xbe2866 sibling calls; let real 0xbe75b8 write MMIO 0xF42A7328!
    for stub in (0x559510, 0x55885C, 0xBE2ED0):
        uc.mem_write(stub, bytes.fromhex('7047'))  # bx lr

    # Sony's message path around the hook runs for real; only OS services and logs are stubbed.
    RET0, RET = bytes.fromhex('00207047'), bytes.fromhex('7047')
    for log in (0x6AE14E, 0x6AE198, 0x6AE352, 0x6A2EB2, 0x69AF7E):
        uc.mem_write(log, RET)
    posted, vdf_sent, replies, freed = [], [], [], []

    def _arg(u, reg, size):
        return bytes(u.mem_read(u.reg_read(reg), size))

    services = {
        0x1C3F64: (RET, lambda u: posted.append(_arg(u, UC_ARM_REG_R2, 0x1C))),
        0x6AE3F8: (RET0, lambda u: vdf_sent.append((u.reg_read(UC_ARM_REG_R0), _arg(u, UC_ARM_REG_R1, 12)))),
        0x1C78E0: (RET0, lambda u: replies.append((u.reg_read(UC_ARM_REG_R0), _arg(u, UC_ARM_REG_R1, 12)))),
        0x565300: (RET0, lambda u: freed.append(u.reg_read(UC_ARM_REG_R1))),
        0xBEC02A: (RET, lambda u: u.reg_write(UC_ARM_REG_R0, 0x905A0048)),
    }
    for service, (stub, record) in services.items():
        uc.mem_write(service, stub)
        uc.hook_add(UC_HOOK_CODE, lambda u, addr, size, record: record(u), record, begin=service, end=service)

    SENTINEL = 0x0300FFF0
    MESSAGE, OPERATION, CONTEXT = 0x0300A000, 0x0300A100, 0x0300A200
    uc.mem_write(CONTEXT + 0xC, struct.pack('<I', 0x0A0B0C0D))  # where the answer goes

    def _call(entry, *args):
        saved = {UC_ARM_REG_R4: 0x44444444, UC_ARM_REG_R5: 0x55555555, UC_ARM_REG_R6: 0x66666666,
                 UC_ARM_REG_R7: 0x77777777, UC_ARM_REG_R8: 0x88888888, UC_ARM_REG_R11: 0xBBBBBBBB}
        for reg, value in saved.items():
            uc.reg_write(reg, value)
        for reg, value in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), args):
            uc.reg_write(reg, value)
        uc.reg_write(UC_ARM_REG_SP, 0x03008000)
        uc.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
        uc.emu_start(entry | 1, SENTINEL)
        assert uc.reg_read(UC_ARM_REG_SP) == 0x03008000
        assert {reg: uc.reg_read(reg) for reg in saved} == saved

    def send_cp_ipc(dev, cmd):
        """Deliver the exact AP message through Sony's classifier and its 0x0164 handler."""
        for record in (posted, vdf_sent, replies, freed):
            record.clear()
        message = struct.pack('<HHHHBB', 0x200D, 0x0164, 0x000A, 0x8001, dev, cmd)
        uc.mem_write(MESSAGE, message + bytes(6))
        _call(0x1C5300, MESSAGE, 0x905A0048, 0, 1)  # message id -> operation
        assert len(posted) == 1
        uc.mem_write(OPERATION, posted[0][4:])
        assert struct.unpack_from('<I', posted[0], 4)[0] == 0xAC
        assert struct.unpack_from('<I', posted[0], 16)[0] == MESSAGE
        _call(0x1C3FF0, CONTEXT, OPERATION)
        assert freed == [MESSAGE]  # exactly once in every case
        assert bytes(uc.mem_read(MESSAGE, 10)) == message
        if dev == 1 and cmd >> 4 in (0xA, 0xB):
            assert vdf_sent == []
            assert len(replies) == 1 and replies[0][0] == 0x0A0B0C0D
            # header of Sony's own 0x1164 answer, status 0
            assert struct.unpack('<HHHHI', replies[0][1]) == (0x200D, 0x1164, 0x000C, 0x8001, 0)
        else:
            assert replies == []  # the display task answers later
            assert len(vdf_sent) == 1 and vdf_sent[0][0] == 0x9059000E
            assert struct.unpack('<HHHHBB', vdf_sent[0][1][:10]) == (0x2001, 0x0117, 0x000C, 1, dev, cmd)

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
        uc.mem_write(0xF42A7340, struct.pack('<5I', 1 << 31, 0, 0, 0, 0))  # mode set: through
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
        return {'bgr': (b, g, r), 'mat2': mat2, 'gam': gam, 'through': uc.mem_read(0xF42A7343, 1)[0] >> 7}

    def run_vph_tick_slot0():
        uc.mem_write(0xF42A7328, bytes(4))
        uc.mem_write(0xF42A7340, struct.pack('<5I', 1 << 31, 0, 0, 0, 0))  # mode set: through
        uc.mem_write(0xF42A7400, bytes(100))
        uc.reg_write(UC_ARM_REG_SP, 0x03008000)
        uc.reg_write(UC_ARM_REG_R0, 0)
        uc.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
        uc.emu_start(0xBE2866 | 1, SENTINEL)
        gain_bgr, mat2, gam = _decode_mmio()
        return {'setgain_hw': gain_bgr, 'mat2': mat2, 'gam': gam, 'through': uc.mem_read(0xF42A7343, 1)[0] >> 7}

    # The boot copier's zeroed state page is the boot state; no first-use init writes it
    read_slot_hw(0)
    assert bytes(uc.mem_read(screencolormenu.LIVE_STATE_VA, screencolormenu.LIVE_STATE_BYTES)) == bytes(screencolormenu.LIVE_STATE_BYTES)

    # A) Boot defaults (before any IPC): LCD gets sRGB 2.2 + Green, EVF untouched
    lcd0 = read_slot_hw(0)
    evf0 = read_slot_hw(2)
    assert lcd0['bgr'] == boot_norm['rgb_gain_q7']
    assert lcd0['gam'] == screencolor.eval_gamma_curve(boot_norm['gamma_poly_q10'])
    assert evf0['bgr'] == (128, 128, 128) and evf0['gam'] == screencolor.FACTORY_GAMMA49

    # B) AP sends Warm A3 (cmd_temp_a3) + Sat +2 (cmd_prof_9): authentic VPH tick 0xbe2866(0) consumes 0x0229BD10!
    # Also confirm Matrix2 coefficients are committed BEFORE VPH_SET_MAT2_THROUGH clears the through bit.
    order = []

    def _on_mat2_order(u, addr, size, _):
        order.append('mat2' if addr == screencolor.VPH_SET_MAT2 else 'through')

    uc.ctl_remove_cache(screencolor.VPH_SET_MAT2, screencolor.VPH_SET_MAT2 + 4)
    uc.ctl_remove_cache(screencolor.VPH_SET_MAT2_THROUGH, screencolor.VPH_SET_MAT2_THROUGH + 4)
    order_h1 = uc.hook_add(UC_HOOK_CODE, _on_mat2_order, begin=screencolor.VPH_SET_MAT2, end=screencolor.VPH_SET_MAT2)
    order_h2 = uc.hook_add(UC_HOOK_CODE, _on_mat2_order, begin=screencolor.VPH_SET_MAT2_THROUGH, end=screencolor.VPH_SET_MAT2_THROUGH)
    send_cp_ipc(1, cmd_temp_a3)
    send_cp_ipc(1, cmd_prof_9)
    assert uc.mem_read(screencolormenu.LIVE_STATE_VA + 7, 1)[0] == 1  # dirty set
    assert struct.unpack('<I', uc.mem_read(screencolormenu.VPH_SLOT0_DIRTY_VA, 4))[0] == 1
    tick1 = run_vph_tick_slot0()
    uc.hook_del(order_h1)
    uc.hook_del(order_h2)
    assert order == ['mat2', 'through']
    assert uc.mem_read(screencolormenu.LIVE_STATE_VA + 7, 1)[0] == 0  # dirty cleared by mat2_gam49_handler
    assert struct.unpack('<I', uc.mem_read(screencolormenu.VPH_SLOT0_DIRTY_VA, 4))[0] == 0  # cleared by 0xbe2866(0)
    expected1 = bytearray(screencolormenu.compute_active_config(boot_norm, 1, 6))
    expected1[3] = (expected1[3] & 0x0F) | screencolor.FLAG_MAGIC
    d1 = screencolor.decode_config(bytes(expected1))
    assert tick1['setgain_hw'] == d1['gain_bgr_q7']
    assert tick1['mat2'] == screencolor.matrix_to_hw(d1['matrix2_q8']) and tick1['through'] == 0
    evf1 = read_slot_hw(2)
    assert evf1['through'] == 1  # Sony's EVF mode value is not touched
    assert evf1['bgr'] == (128, 128, 128) and evf1['mat2'] == (256, 0, 0, 0, 256, 0, 0, 0, 256)

    # C) AP sends Profile 14 (cmd_prof_14) -> 0xbe2866(0) updates Gamma49 to darker midtones
    send_cp_ipc(1, cmd_prof_14)
    tick2 = run_vph_tick_slot0()
    darker = bytearray(screencolormenu.compute_active_config(boot_norm, 1, 1))
    darker[3] = (darker[3] & 0x0F) | screencolor.FLAG_MAGIC
    assert tick2['gam'] == screencolor.eval_gamma_curve(screencolor.decode_config(bytes(darker))['gamma_poly_q10'])

    # The AP repeats both selections with every viewfinder setup: answered, but no new refresh
    for repeated in (cmd_temp_a3, cmd_prof_14):
        send_cp_ipc(1, repeated)
        assert uc.mem_read(screencolormenu.LIVE_STATE_VA + 7, 1)[0] == 0
        assert struct.unpack('<I', uc.mem_read(screencolormenu.VPH_SLOT0_DIRTY_VA, 4))[0] == 0

    # D) Stock profile + Standard temperature is the neutral "off" state: stock gains, Matrix2 and Gamma49
    send_cp_ipc(1, cmd_prof_stock)
    send_cp_ipc(1, cmd_temp_std)
    tick_off = run_vph_tick_slot0()
    assert tick_off['setgain_hw'] == (128, 128, 128)
    assert tick_off['mat2'] == (256, 0, 0, 0, 256, 0, 0, 0, 256) and tick_off['through'] == 1
    assert tick_off['gam'] == screencolor.FACTORY_GAMMA49

    send_cp_ipc(1, cmd_prof_14)
    send_cp_ipc(1, cmd_temp_a3)
    tick_on = run_vph_tick_slot0()
    assert tick_on['gam'] == tick2['gam'] and tick_on['setgain_hw'] == tick2['setgain_hw']

    # E) While the EVF is displayed it owns the shared colour channel: a selection is saved
    # without a refresh, and the mode set that brings the LCD back applies it.
    for hidden in (0, 2):
        send_cp_ipc(1, cmd_prof_stock)
        send_cp_ipc(1, cmd_temp_std)
        run_vph_tick_slot0()
        uc.mem_write(screencolormenu.VPH_SLOT0_ACTIVE_VA, struct.pack('<I', hidden))
        send_cp_ipc(1, cmd_temp_a3)
        send_cp_ipc(1, cmd_prof_9)
        assert struct.unpack('<I', uc.mem_read(screencolormenu.VPH_SLOT0_DIRTY_VA, 4))[0] == 0
        uc.mem_write(screencolormenu.VPH_SLOT0_ACTIVE_VA, struct.pack('<I', 1))
        shown = read_slot_hw(0)
        assert shown['bgr'] == d1['gain_bgr_q7'] and shown['through'] == 0
        assert shown['mat2'] == screencolor.matrix_to_hw(d1['matrix2_q8'])

    # E1) The red test profile only lowers blue and green
    send_cp_ipc(1, cmd_temp_std)
    send_cp_ipc(1, cmd_prof_15)
    red = run_vph_tick_slot0()
    assert red['setgain_hw'] == (88, 88, 128) and red['through'] == 1 and red['gam'] == screencolor.FACTORY_GAMMA49

    # E2) A selection that arrives while the tick is still refreshing must not be lost
    # to the tick's own trailing `request = 0`.
    def _late_ipc(u, addr, size, _):
        injected.append(late)
        u.mem_write(screencolormenu.LIVE_STATE_VA + 5, bytes((late[0] ^ 4, late[1] ^ 8, late[2])))
        u.mem_write(screencolormenu.VPH_SLOT0_DIRTY_VA, struct.pack('<I', 1))

    def _request():
        return struct.unpack('<I', uc.mem_read(screencolormenu.VPH_SLOT0_DIRTY_VA, 4))[0]

    injected = []
    late = (6, 15, 1)
    send_cp_ipc(1, cmd_temp_a3)
    uc.ctl_remove_cache(0x559510, 0x559514)  # already translated without the hook
    handle = uc.hook_add(UC_HOOK_CODE, _late_ipc, begin=0x559510, end=0x559510)
    run_vph_tick_slot0()
    uc.hook_del(handle)
    assert _request() == 1
    late_tick = run_vph_tick_slot0()
    late_cfg = screencolormenu.compute_active_config(boot_norm, 6, 15)
    assert late_tick['setgain_hw'] == tuple(late_cfg[:3]) and late_tick['gam'] == screencolor.FACTORY_GAMMA49
    assert _request() == 0
    # A dirty flag the refresh cannot consume repeats the tick once, never forever
    late = (6, 15, 2)
    uc.ctl_remove_cache(0x559510, 0x559514)  # already translated without the hook
    handle = uc.hook_add(UC_HOOK_CODE, _late_ipc, begin=0x559510, end=0x559510)
    uc.mem_write(screencolormenu.VPH_SLOT0_DIRTY_VA, struct.pack('<I', 1))
    run_vph_tick_slot0()
    uc.hook_del(handle)
    assert injected == [(6, 15, 1), (6, 15, 2)]
    assert _request() == 0

    # E3) Preempt the refresh tick with a selection at every distinct instruction it runs.
    # Wherever it lands, the display must end on it and the request must drain.
    late = (1, 9, 1)
    late_cfg = screencolormenu.compute_active_config(boot_norm, 1, 9)

    def _tick_with(begin, end, callback):
        uc.mem_write(screencolormenu.LIVE_STATE_VA + 5, bytes((0, 0, 1)))
        uc.mem_write(screencolormenu.VPH_SLOT0_DIRTY_VA, struct.pack('<I', 1))
        uc.ctl_flush_tb()  # every block must be translated again with the hook
        handle = uc.hook_add(UC_HOOK_CODE, callback, begin=begin, end=end)
        result = run_vph_tick_slot0()
        uc.hook_del(handle)
        return result

    trace = {}
    _tick_with(1, 0, lambda u, addr, size, _: trace.setdefault(addr))
    tail = screencolormenu.assemble_live_cp(boot_cfg)[2]['tick_tail_va']
    request_read = 0xBE287E  # ldr r0, [r5, #0xc0]!: earlier arrivals are simply part of this tick
    assert request_read in trace and tail in trace and len(trace) > 200
    for addr in trace:
        injected.clear()

        def _once(u, at, size, _):
            if not injected:
                _late_ipc(u, at, size, None)

        result = _tick_with(addr, addr, _once)
        assert injected, hex(addr)
        for _ in range(2):
            if _request():
                result = run_vph_tick_slot0()
        assert _request() == 0, hex(addr)
        assert result['setgain_hw'] == tuple(late_cfg[:3]), hex(addr)

    # F) Sony's own viewfinder colour temperature (dev 2, 4..8) is forwarded unchanged
    before_state = bytes(uc.mem_read(screencolormenu.LIVE_STATE_VA, 36))
    send_cp_ipc(2, 5)
    assert bytes(uc.mem_read(screencolormenu.LIVE_STATE_VA, 36)) == before_state

    # G) Untagged LCD payloads and tagged values for another device are not claimed
    for dev, value in ((1, 0x00), (1, 0x05), (1, 0x21), (1, 0x7F), (2, 0xA1), (2, 0xB6)):
        send_cp_ipc(dev, value)
        assert bytes(uc.mem_read(screencolormenu.LIVE_STATE_VA, 36)) == before_state

    # H) Unassigned/out-of-range hw_ch (>= 2) skips VPH_SET_MAT2_THROUGH and VPH_SET_RGBGAIN_VA safely
    for bad_hw_ch in (2, 3):
        uc.mem_write(0x01A7E808, struct.pack('<I', bad_hw_ch))
        uc.mem_write(0xF42A7328, bytes(4))
        uc.mem_write(0xF42A7340, struct.pack('<I', 1 << 31))
        out_b, out_g, out_r = 0x03009000, 0x03009004, 0x03009008
        uc.reg_write(UC_ARM_REG_SP, 0x03008000)
        uc.reg_write(UC_ARM_REG_R0, out_b)
        uc.reg_write(UC_ARM_REG_R1, out_g)
        uc.reg_write(UC_ARM_REG_R2, out_r)
        uc.reg_write(UC_ARM_REG_R3, 0)
        uc.emu_start(0x5594CA | 1, 0x5594CE)
        assert uc.mem_read(0xF42A7343, 1)[0] >> 7 == 1
        send_cp_ipc(1, cmd_prof_9)
        uc.reg_write(UC_ARM_REG_SP, 0x03008000)
        uc.reg_write(UC_ARM_REG_R0, 0x0300813C)
        uc.reg_write(UC_ARM_REG_R1, 1)  # caller's hw_ch for VPH_SET_MAT2
        uc.reg_write(UC_ARM_REG_R4, 0)
        uc.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
        uc.emu_start((screencolor.CAVE_VA + 8) | 1, SENTINEL)
        assert struct.unpack('<I', uc.mem_read(0xF42A7328, 4))[0] == 0
        assert uc.mem_read(0xF42A7343, 1)[0] >> 7 == 1
    uc.mem_write(0x01A7E808, struct.pack('<I', 1))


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
        assert all(sc[key] == value for key, value in view.screen_preset.currentData().items())

        # The dependency gates the output and keeps the user's menu choice.
        view.local_looks.setChecked(False)
        assert not view.local_screen_color_menu.isEnabled()
        assert view.firmware_args()['screen_color']['in_camera_menu'] is False
        view.local_looks.setChecked(True)
        assert view.firmware_args()['screen_color']['in_camera_menu'] is True
        view.local_screen_color_menu.setChecked(False)
        view.local_looks.setChecked(False)
        view.local_looks.setChecked(True)
        assert view.firmware_args()['screen_color']['in_camera_menu'] is False

        # Editing a value switches the preset to custom; hue / contrast reach the config
        view.screen_hue.setValue(-3.5)
        view.screen_contrast.setValue(1.2)
        assert view.screen_preset.currentIndex() == view.screen_preset.count() - 1
        sc = view.firmware_args()['screen_color']
        assert sc['hue'] == -3.5 and sc['contrast'] == 1.2

        # Custom RGB % trim (attenuation only; 100% = unity)
        view.screen_tint_gm.setValue(0.0)
        view.screen_rgb_custom.setChecked(True)
        view.screen_rgb_r.setValue(110)  # clamped to the 100% ceiling
        view.screen_rgb_g.setValue(95)
        view.screen_rgb_b.setValue(90)
        assert view.screen_rgb_r.value() == 100
        norm = firmwarefeatures.options(view.firmware_args())['screen_color']
        assert norm['rgb_gain_q7'] == (round(90 * 128 / 100), round(95 * 128 / 100), 128)
    finally:
        view.process = None
        view.close()


@pytest.mark.skipif(not HAS_PYSIDE6, reason='PySide6 required for desktop GUI panel test')
def test_desktop_generates_patches_off_the_ui_thread_and_retries_verified_output(monkeypatch, tmp_path):
    from threading import get_ident
    from PySide6 import QtCore, QtWidgets as W
    from desktopapp import window
    from looktool import screenpatches

    app = W.QApplication.instance() or W.QApplication([])
    monkeypatch.setattr(window, 'load_settings', lambda: {})
    view = window.Window(demo=True)
    view.timer.stop()
    ui_thread = get_ident()
    calls, dialogs = [], []
    loop = QtCore.QEventLoop()

    def generate(donor, output, **options):
        calls.append((get_ident(), donor, output, options['overwrite']))
        if not options['overwrite']:
            raise FileExistsError('verified old set')
        return {'count': 30, 'patches': [{'filename': 'DSC00001.JPG'}]}

    def success(*args):
        dialogs.append((get_ident(), args[1]))
        loop.quit()

    monkeypatch.setattr(screenpatches, 'generate_patches', generate)
    monkeypatch.setattr(W.QMessageBox, 'question', lambda *args: W.QMessageBox.Yes)
    monkeypatch.setattr(W.QMessageBox, 'information', success)
    try:
        view.start_screen_patches('donor.jpg', tmp_path, 'srgb')
        assert not view.screen_patch_button.isEnabled()
        deadline = QtCore.QTimer()
        deadline.setSingleShot(True)
        deadline.timeout.connect(loop.quit)
        deadline.start(5000)
        loop.exec()
        deadline.stop()
        assert [call[1:] for call in calls] == [('donor.jpg', tmp_path, False), ('donor.jpg', tmp_path, True)]
        assert all(call[0] != ui_thread for call in calls)
        assert dialogs == [(ui_thread, '测试色块已生成')]
        assert view.screen_patch_worker is None
    finally:
        if view.screen_patch_worker is not None:
            view.screen_patch_worker.wait()
            app.processEvents()
        view.close()


HAS_NATIVE_BUILD = all(importlib.util.find_spec(name) is not None for name in ('keystone', 'ziglang', 'usb', 'libusb_package'))
DEFAULTS_201 = USR_PARTITION.parents[2] / '0110_backup/SYSIPSX-DSLR/PP/CX89701_ALLLANG.bin'


@pytest.mark.skipif(not (HAS_NATIVE_BUILD and DEFAULTS_201.is_file() and USR_PARTITION.is_file() and CP_PARTITION.is_file()),
                    reason='native build tools and local unpacked 2.01 firmware required')
def test_real_composition_keeps_the_live_engine_through_rebuilds(tmp_path, monkeypatch):
    """No stubs: official 2.01 -> 6 slots with the menu -> 18 slots, and refused overlays."""
    from desktopapp import firmwarelocal
    from looktool import fixedbank, nameworker, verticalpersist
    from looktool.devicesession import modules
    from looktool.fixedregion import SOURCE_CODE_START

    monkeypatch.syspath_prepend(str(ROOT / 'src/shutter_sound'))
    names = {'/share/app/' + name: 'resources/' + name for name in nameworker.filenames()}
    names.update({f'/share/app/image_{i:02d}_{o}_IPSX.uxc': f'images/image_{i:02d}_{o}_IPSX.uxc' for i in range(3) for o in ('32', '23')})
    names.update({'/share/app/' + name: 'strings/' + name for name in screencolormenu.UXC_LABELS_BY_FILE})
    names.update({'/lib/appFw.so': 'appFw.so', '/lib/libmpr.so': 'libmpr.so'})
    current = {names[path]: raw for path, raw in _read_usr_files(*names).items()}
    defaults = DEFAULTS_201.read_bytes()
    current.update({'cpapp-b.bin': _read_cp_201(), 'settings-ram.bin': defaults, 'settings-saved.bin': defaults})
    records = modules()[1].backup_records(defaults)

    def compose(source, name, slots, color):
        folder = tmp_path / name
        folder.mkdir()
        target, wanted, _, files, report = firmwarefeatures.compose(dict(source), records, dict(
            workspace=str(folder), custom_looks=True, fixed_looks=True, custom_slots=slots, looks=[], fl23=True,
            vertical=True, sound=True, whitebalance=True, histogram_level=True, screen_color=color))
        for path, raw in files.items():
            if path.startswith('/share/app/image_'):
                target['images/' + path.rsplit('/', 1)[1]] = raw
        return target, wanted, report['screen_color']

    color = {'temp_ab': 4, 'gamma': 'srgb_22', 'in_camera_menu': True}
    _, code, _ = screencolormenu.assemble_live_cp(color)
    at = SOURCE_CODE_START + screencolormenu.LIVE_CODE_OFFSET

    six, wanted, summary = compose(current, 'six', 6, color)
    assert summary['live_code_present'] and six['cpapp-b.bin'][at:at + len(code)] == code
    template = firmwarelocal.patch_defaults(defaults, wanted, records, scalar_fields=(
        voicelock.SETTING, voicelock.TRIGGER, verticalpersist.SETTING))
    settings = modules()[1].backup_records(template)[0]
    assert (settings[screencolormenu.TEMP_KEY].data, settings[screencolormenu.PROFILE_KEY].data) == (b'\x04', b'\x08')

    # Without a new selection, a rebuild keeps and reports the menu, also when it adds slots
    full, _, summary = compose(six, 'full', 18, None)
    cp = full['cpapp-b.bin']
    assert summary['live_code_present'] and cp[at:at + len(code)] == code
    copied = [row['bytes'] for row in fixedbank.startup_copies(cp) if row['destination'] == screencolormenu.CODE_START]
    assert copied and copied[0] >= screencolormenu.LIVE_CODE_OFFSET + len(code)
    assert screencolormenu.active_ap(full['appFw.so'])

    with pytest.raises(ValueError, match='已带机内屏幕色彩菜单'):
        compose(six, 'overlay', 6, {'temp_ab': 2})
    stock = {'temp_ab': 0.0, 'tint_gm': 0.0, 'gamma': 'stock', 'in_camera_menu': False}
    with pytest.raises(ValueError, match='已带机内屏幕色彩菜单'):
        compose(six, 'stock-over-menu', 6, stock)

    # A fixed adjustment stays when the option is off and is removed by stock values.
    fixed, _, _ = compose(current, 'fixed', 6, {'temp_ab': 4, 'saturation': 2})
    kept, _, summary = compose(fixed, 'fixed-kept', 6, None)
    assert summary['gain_en'] and kept['cpapp-b.bin'] == fixed['cpapp-b.bin']
    reverted, _, summary = compose(fixed, 'fixed-reverted', 6, stock)
    plain, _, _ = compose(current, 'plain', 6, None)
    assert summary is None and reverted['cpapp-b.bin'] == plain['cpapp-b.bin']

    damaged = bytearray(cp)
    damaged[at + 200] ^= 1
    with pytest.raises(ValueError, match='engine differs'):
        screencolormenu.inspect_any(bytes(damaged))


@pytest.mark.skipif(not (HAS_UNICORN and CP_PARTITION.is_file()), reason='unicorn and local unpacked 2.01 firmware required')
def test_sony_validator_rejects_lcd_menu_values():
    """Why the hook sits before the display command: Sony's validator drops tagged LCD values."""
    from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB
    from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP

    cp = _read_cp_201()
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(screencolor.BASE, (len(cp) + 0xFFF) & ~0xFFF)
    uc.mem_write(screencolor.BASE, cp)
    uc.mem_map(0x03000000, 0x10000)
    command, vtable, payload, stubs = 0x03001000, 0x03002000, 0x03003000, 0x03004000
    uc.mem_write(command, struct.pack('<I', vtable))
    for index in range(0x40):
        uc.mem_write(stubs + index * 4, b'\x70\x47')
        uc.mem_write(vtable + index * 4, struct.pack('<I', (stubs + index * 4) | 1))
    uc.hook_add(UC_HOOK_CODE, lambda u, addr, size, _: u.reg_write(UC_ARM_REG_R0, payload), begin=stubs + 8, end=stubs + 8)

    def accepted(validator, dev, value):
        uc.mem_write(payload, bytes((dev, value)))
        uc.reg_write(UC_ARM_REG_R1, command)
        uc.reg_write(UC_ARM_REG_SP, 0x03008000)
        uc.reg_write(UC_ARM_REG_LR, 0x0300F001)
        uc.emu_start(validator | 1, 0x0300F000)
        return uc.reg_read(UC_ARM_REG_R0) == 0, bytes(uc.mem_read(payload, 2))

    assert accepted(0x6C7B70, 2, 6) == (True, bytes((2, 6)))  # viewfinder colour temperature
    for value in (0xA0, 0xA4, 0xB0, 0xBF, 4):
        assert accepted(0x6C7B70, 1, value)[0] is False
    # The LCD panel-colour command would accept dev 1 but clamps the tag away
    assert accepted(0x6C7984, 1, 0xA1) == (True, bytes((1, 0x0F)))
