"""Real-time in-camera Sony menu for LCD color temperature and color calibration.

Repurposes the already-disabled Setup -> Accessibility -> Screen Reader menu
(0x7d0..0x7d3) while keeping the screen-reader speech gate (0x17b06ec) locked
OFF and speech audio deleted. Dial changes and BK4 boot restores route through
AP -> CP BB IPC cmd 0x0164 (dev = 1 LCD) to the thread-safe CP live VPH engine
resident in A7_FIXED (0x02702000 code / 0x02881000 state). EVF (slot = 2 /
dev = 2) and all factory BKID calibration properties remain untouched.
"""

from __future__ import annotations

import struct

from . import resources, screencolor, voicelock
from .fixedlayout import CODE_START, STATE_START

# Reserved offsets inside A7_FIXED (keep >= 0x2000 away from fixedbankcode.py)
LIVE_CODE_OFFSET = 0x2000
LIVE_CODE_VA = CODE_START + LIVE_CODE_OFFSET  # 0x02702000
LIVE_STATE_VA = STATE_START + 0x1000          # 0x02881000
LIVE_STATE_MAGIC = 0x53434C52                 # 'SCLR'

FLAG_LIVE_MAGIC = 0xB0

# CP hook sites and fixed targets
CP_BASE = screencolor.BASE
CP_IPC_HOOK_FILE = 0x5CBBB4                      # 0x6d3bb4 (runs before vtable[0x40c] & VDF[0x6c8c] store)
CP_IPC_ORIG_BL = bytes.fromhex('25f742f1')       # bl 0x1f8e3c
CP_IPC_TARGET = 0x1F8E3C
VPH_SLOT0_DIRTY_VA = 0x0229BD10                  # *(0x0229bc50 + 0*0xe8 + 0xc0), polled by 0xbe2866(0)
VPH_SLOT_CH_TABLE_VA = 0x01A7E808                # slot -> VPH hw_ch table (slot 0 at +0)
VPH_SET_RGBGAIN_VA = 0x00BE75B8                  # VPH_SetRgbGain(b, g, r, hw_ch)

CP_LIVE_CONTEXT = screencolor.CONTEXT + (
    (CP_IPC_HOOK_FILE - 8, bytes.fromhex('8969884701a92246')),
    (CP_IPC_HOOK_FILE + 4, bytes.fromhex('0198052601381f28')),
)

# AP (appFw.so AArch64) locations
AP_SPEECH_GATE = voicelock.WINDOWS[0][0]  # 0x17b06ec (must stay mov w0,#0; ret)
AP_SPEECH_GATE_OFF = voicelock.WINDOWS[0][2]
AP_CAVE_VA = 0x17B071C
AP_CAVE_SIZE = 368                        # ends at 0x17b088c (dead when speech gate OFF)
AP_NOTIFY_FN = 0x2506FF0
AP_BB_SEND_FN = 0x34E552C

AP_HELPER_SITES = (
    (0x1C11E00, bytes.fromhex('001040b97bd42314')),  # 0x7d1 setting (On/Off)
    (0x1C11EF4, bytes.fromhex('001040b93ed42314')),  # 0x7d2 speed (7-step Color Temp)
    (0x1C11FE8, bytes.fromhex('001040b901d42314')),  # 0x7d3 volume (16-step Color Profile)
)

AP_CLAMP_WINDOWS = voicelock.WINDOWS[1:]  # Keep 0x7d1 unclamped for menu control

AP_CONTEXT = (
    (AP_CAVE_VA - 8, bytes.fromhex('1f1c0072a00b0054')),
    (AP_CAVE_VA, bytes.fromhex('a13d02d0731d0290')),
    (0x1C11E00 - 8, bytes.fromhex('420040b9220000b9')),
    (0x1C11E00 + 8, bytes.fromhex('c0035fd6fd7bb9a9')),
    (0x1C11EF4 - 8, bytes.fromhex('420040b9220000b9')),
    (0x1C11EF4 + 8, bytes.fromhex('c0035fd6fd7bb9a9')),
    (0x1C11FE8 - 8, bytes.fromhex('420040b9220000b9')),
    (0x1C11FE8 + 8, bytes.fromhex('c0035fd6fd7bb9a9')),
)

# 7-step Color Temp (0x7d2 speed raw 0..6; Sony factory default raw=4 -> Standard)
TEMP_STEPS = (
    {'raw': 0, 'id_suffix': 0x2008785, 'label_zh': '暖 +4 (A4)', 'label_en': 'Warm +4 (A4)', 'temp_ab': 4.0},
    {'raw': 1, 'id_suffix': 0x2008784, 'label_zh': '暖 +3 (A3)', 'label_en': 'Warm +3 (A3)', 'temp_ab': 3.0},
    {'raw': 2, 'id_suffix': 0x2008783, 'label_zh': '暖 +2 (A2)', 'label_en': 'Warm +2 (A2)', 'temp_ab': 2.0},
    {'raw': 3, 'id_suffix': 0x2008782, 'label_zh': '暖 +1 (A1)', 'label_en': 'Warm +1 (A1)', 'temp_ab': 1.0},
    {'raw': 4, 'id_suffix': 0x2008786, 'label_zh': '标准 (0)', 'label_en': 'Standard (0)', 'temp_ab': 0.0},
    {'raw': 5, 'id_suffix': 0x2008787, 'label_zh': '冷 -1 (B1)', 'label_en': 'Cool -1 (B1)', 'temp_ab': -1.5},
    {'raw': 6, 'id_suffix': 0x2008788, 'label_zh': '冷 -2 (B2)', 'label_en': 'Cool -2 (B2)', 'temp_ab': -3.0},
)

# 16-step Color Profiles (0x7d3 volume displayed as display = 15 - (raw & 0xf); raw=8 -> 7)
COLOR_PROFILES = (
    {'display': 0,  'name_zh': '原厂直通',       'name_en': 'Stock Neutral',       'cfg': {}},
    {'display': 1,  'name_zh': '偏绿 G+1',       'name_en': 'Tint Green +1',       'cfg': {'tint_gm': -1.5}},
    {'display': 2,  'name_zh': '偏绿 G+2',       'name_en': 'Tint Green +2',       'cfg': {'tint_gm': -3.0}},
    {'display': 3,  'name_zh': '偏品 M+1',       'name_en': 'Tint Magenta +1',     'cfg': {'tint_gm': 1.5}},
    {'display': 4,  'name_zh': '偏品 M+2',       'name_en': 'Tint Magenta +2',     'cfg': {'tint_gm': 3.0}},
    {'display': 5,  'name_zh': '饱和度 -2',      'name_en': 'Saturation -2',       'cfg': {'saturation': -2.5}},
    {'display': 6,  'name_zh': '饱和度 -1',      'name_en': 'Saturation -1',       'cfg': {'saturation': -1.2}},
    {'display': 7,  'name_zh': '固件默认预设',   'name_en': 'Boot Default',        'cfg': 'BOOT_DEFAULT'},
    {'display': 8,  'name_zh': '饱和度 +1',      'name_en': 'Saturation +1',       'cfg': {'saturation': 1.5}},
    {'display': 9,  'name_zh': '饱和度 +2',      'name_en': 'Saturation +2',       'cfg': {'saturation': 3.0}},
    {'display': 10, 'name_zh': '红增益 R+',      'name_en': 'Red Gain +',          'cfg': {'rgb_gain_q7': (124, 126, 144)}},
    {'display': 11, 'name_zh': '绿增益 G+',      'name_en': 'Green Gain +',        'cfg': {'rgb_gain_q7': (124, 144, 126)}},
    {'display': 12, 'name_zh': '蓝增益 B+',      'name_en': 'Blue Gain +',         'cfg': {'rgb_gain_q7': (144, 126, 124)}},
    {'display': 13, 'name_zh': '柔和伽马 2.0',   'name_en': 'Soft Gamma 2.0',      'cfg': {'gamma': 'soft_20'}},
    {'display': 14, 'name_zh': 'sRGB 2.2 校准',  'name_en': 'sRGB 2.2 Calibrated', 'cfg': {'gamma': 'srgb_22'}},
    {'display': 15, 'name_zh': 'sRGB2.2 + 绿微调', 'name_en': 'sRGB 2.2 + Green',  'cfg': {'gamma': 'srgb_22', 'tint_gm': -1.5}},
)

UXC_LABELS_ZH = {
    0x02008776: '屏幕色彩调节',
    0x02008777: '实时调节后背LCD的色温、色调、饱和度与伽马（固件内置）。',
    0x02008778: '开启LCD屏幕色彩实时调节。',
    0x02008779: '暖色温 +1 (A1)',
    0x0200877A: '暖色温 +2 (A2)',
    0x0200877B: '暖色温 +3 (A3)',
    0x0200877C: '暖色温 +4 (A4)',
    0x0200877D: '标准色温 (0)',
    0x0200877E: '关闭自定义，恢复原厂LCD显示。',
    0x0200877F: '开启LCD屏幕色彩实时调节。',
    0x02008780: '冷色温 -1 (B1)',
    0x02008781: '冷色温 -2 (B2)',
    0x02008782: '暖 +1 (A1)',
    0x02008783: '暖 +2 (A2)',
    0x02008784: '暖 +3 (A3)',
    0x02008785: '暖 +4 (A4)',
    0x02008786: '标准 (0)',
    0x02008787: '冷 -1 (B1)',
    0x02008788: '冷 -2 (B2)',
    0x02008789: '色温 (A-B)',
    0x0200878A: '实时调整LCD屏幕色温：暖 (A4..A1) / 标准 / 冷 (B1..B2)。',
    0x0200878F: '色彩模式 (0-15)',
    0x02008790: '0原厂 / 1-4色调G-M / 5-9饱和度(7默认) / 10-12 RGB / 13-15伽马sRGB2.2',
}

UXC_LABELS_EN = {
    0x02008776: 'LCD Color Calibration',
    0x02008777: 'Adjust rear LCD color temperature, tint, saturation and gamma.',
    0x02008778: 'Enable real-time rear LCD color calibration.',
    0x02008779: 'Warm color temp +1 (A1)',
    0x0200877A: 'Warm color temp +2 (A2)',
    0x0200877B: 'Warm color temp +3 (A3)',
    0x0200877C: 'Warm color temp +4 (A4)',
    0x0200877D: 'Standard color temp (0)',
    0x0200877E: 'Disable override and restore stock LCD calibration.',
    0x0200877F: 'Enable real-time rear LCD color calibration.',
    0x02008780: 'Cool color temp -1 (B1)',
    0x02008781: 'Cool color temp -2 (B2)',
    0x02008782: 'Warm +1 (A1)',
    0x02008783: 'Warm +2 (A2)',
    0x02008784: 'Warm +3 (A3)',
    0x02008785: 'Warm +4 (A4)',
    0x02008786: 'Standard (0)',
    0x02008787: 'Cool -1 (B1)',
    0x02008788: 'Cool -2 (B2)',
    0x02008789: 'Color Temp (A-B)',
    0x0200878A: 'Adjust rear LCD color temp: Warm A4..A1 / Standard / Cool B1..B2.',
    0x0200878F: 'Color Profile (0-15)',
    0x02008790: '0 Stock / 1-4 Tint / 5-9 Sat(7 Boot) / 10-12 RGB / 13-15 Gamma',
}

UXC_LABELS_BY_FILE = {
    'string_simplifiedchinese_func_j.uxc': UXC_LABELS_ZH,
    'string_english_func_j.uxc': UXC_LABELS_EN,
}


# ---------------------------------------------------------------------------
# Boot config & lookup tables (used by both live CP code and Python tests)
# ---------------------------------------------------------------------------

def encode_boot_config(norm):
    """Pack a normalized screencolor dict (or None) into the 28-byte live CFG_VA block."""
    if norm is None:
        norm = {
            'rgb_gain_q7': (128, 128, 128),
            'gamma_poly_q10': (0, 0, 0),
            'matrix2_q8': (256, 0, 0, 0, 256, 0, 0, 0, 256),
            'gain_en': False,
            'gamma_en': False,
            'mat2_en': False,
        }
    raw = bytearray(screencolor.encode_config(norm))
    raw[3] = (raw[3] & 0x0F) | FLAG_LIVE_MAGIC
    return bytes(raw)


def _encode_profile_entry(cfg_spec, boot_norm):
    if cfg_spec == 'BOOT_DEFAULT':
        return encode_boot_config(boot_norm)
    norm = screencolor.normalize(cfg_spec)
    return encode_boot_config(norm)


def encode_lookup_tables(boot_norm=None):
    """Build 7-entry Temp Q7 table (28B) + 16-entry Profile table (448B)."""
    temp_buf = bytearray()
    for row in TEMP_STEPS:
        temp_norm = screencolor.normalize({'temp_ab': row['temp_ab']})
        b, g, r = (128, 128, 128) if temp_norm is None else temp_norm['rgb_gain_q7']
        temp_buf.extend(struct.pack('<4B', b, g, r, 0))
    prof_buf = bytearray()
    for row in COLOR_PROFILES:
        prof_buf.extend(_encode_profile_entry(row['cfg'], boot_norm))
    assert len(temp_buf) == 28 and len(prof_buf) == 16 * 28
    return bytes(temp_buf), bytes(prof_buf)


def compute_active_config(boot_norm, temp_idx, color_idx):
    """Pure-Python equivalent of the CP runtime combiner for verification/tests."""
    temp_idx = min(max(int(temp_idx), 0), 6)
    display_vol = 15 - (int(color_idx) & 0x0F)
    temp_tbl, prof_tbl = encode_lookup_tables(boot_norm)
    tb, tg, tr, _ = temp_tbl[temp_idx * 4:temp_idx * 4 + 4]
    entry = bytearray(prof_tbl[display_vol * 28:display_vol * 28 + 28])
    for i, t_mul in enumerate((tb, tg, tr)):
        val = (entry[i] * t_mul + 64) >> 7
        entry[i] = max(32, min(240, val))
    return bytes(entry)


# ---------------------------------------------------------------------------
# AArch64 AP helper encoder (0x17b071c, 140 bytes)
# ---------------------------------------------------------------------------

def _a64_b(pc, target):
    imm26 = (target - pc) >> 2
    if not (-(1 << 25) <= imm26 < (1 << 25)):
        raise ValueError(f'AArch64 B out of range: 0x{pc:x} -> 0x{target:x}')
    return struct.pack('<I', 0x14000000 | (imm26 & 0x03FFFFFF))


def _a64_bl(pc, target):
    imm26 = (target - pc) >> 2
    if not (-(1 << 25) <= imm26 < (1 << 25)):
        raise ValueError(f'AArch64 BL out of range: 0x{pc:x} -> 0x{target:x}')
    return struct.pack('<I', 0x94000000 | (imm26 & 0x03FFFFFF))


def _a64_b_cond(cond, pc, target):
    imm19 = (target - pc) >> 2
    if not (-(1 << 18) <= imm19 < (1 << 18)):
        raise ValueError(f'AArch64 B.cond out of range: 0x{pc:x} -> 0x{target:x}')
    return struct.pack('<I', 0x54000000 | ((imm19 & 0x7FFFF) << 5) | (cond & 0xF))


def assemble_ap_helper():
    """Emit AArch64 helper placed in dead speech body at AP_CAVE_VA (0x17b071c)."""
    code = bytearray()

    def here():
        return AP_CAVE_VA + len(code)

    def emit(word):
        code.extend(struct.pack('<I', word))

    # Stack frame: 48 bytes
    # [sp+0x00]: saved x29, x30
    # [sp+0x10]: saved w9 (attr)
    # [sp+0x14..0x1d]: 10-byte BB IPC msg <HHHHBB = (0x200d, 0x0164, 0x000a, 0x8001, dev=1, cmd)
    # [sp+0x20..0x2f]: zero-filled 16-byte reply buffer
    emit(0xB9401009)  # ldr w9, [x0, #0x10]     ; attr (0x7d1, 0x7d2, 0x7d3)
    emit(0xF940000A)  # ldr x10, [x0]           ; val ptr
    emit(0xB940014A)  # ldr w10, [x10]          ; w10 = val
    emit(0x12000D4A)  # and w10, w10, #0xf      ; low 4 bits
    emit(0x711F493F)  # cmp w9, #0x7d2          ; attr vs Speed(0x7d2)
    pos_beq_speed = len(code); emit(0)  # b.eq is_speed (0x7d2 -> 0x00..0x06)
    pos_bhi_vol = len(code); emit(0)    # b.hi is_vol   (0x7d3 -> 0x10..0x1f)
    emit(0x321B014A)  # orr w10, w10, #0x20     ; 0x7d1: cmd = 0x20 | (val & 0xf)
    pos_b_send1 = len(code); emit(0)    # b send
    vol_va = here()
    emit(0x321C014A)  # orr w10, w10, #0x10     ; 0x7d3: cmd = 0x10 | (val & 0xf)
    speed_va = here()
    send_va = here()
    emit(0xA9BD7BFD)  # stp x29, x30, [sp, #-0x30]!
    emit(0x910003FD)  # mov x29, sp
    emit(0xB90013E9)  # str w9, [sp, #0x10]     ; save attr
    emit(0x528401AB)  # mov w11, #0x200d
    emit(0x79002BEB)  # strh w11, [sp, #0x14]
    emit(0x52802C8B)  # mov w11, #0x0164
    emit(0x79002FEB)  # strh w11, [sp, #0x16]
    emit(0x5280014B)  # mov w11, #0x000a
    emit(0x790033EB)  # strh w11, [sp, #0x18]
    emit(0x5290002B)  # mov w11, #0x8001
    emit(0x790037EB)  # strh w11, [sp, #0x1a]
    emit(0x5280002B)  # mov w11, #1             ; dev = 1 (LCD)
    emit(0x390073EB)  # strb w11, [sp, #0x1c]
    emit(0x390077EA)  # strb w10, [sp, #0x1d]   ; cmd_byte
    emit(0xA9027FFF)  # stp xzr, xzr, [sp, #0x20]
    emit(0x5280E8E0)  # mov w0, #0x0747
    emit(0x72B25080)  # movk w0, #0x9284, lsl #16
    emit(0x910053E1)  # add x1, sp, #0x14
    emit(0x52800142)  # mov w2, #10
    emit(0x910083E3)  # add x3, sp, #0x20
    emit(0x52800184)  # mov w4, #12
    code.extend(_a64_bl(here(), AP_BB_SEND_FN))
    emit(0xB94013E0)  # ldr w0, [sp, #0x10]     ; w0 = attr
    emit(0xA8C37BFD)  # ldp x29, x30, [sp], #0x30
    code.extend(_a64_b(here(), AP_NOTIFY_FN))

    code[pos_beq_speed:pos_beq_speed + 4] = _a64_b_cond(0x0, AP_CAVE_VA + pos_beq_speed, speed_va)
    code[pos_bhi_vol:pos_bhi_vol + 4] = _a64_b_cond(0x8, AP_CAVE_VA + pos_bhi_vol, vol_va)
    code[pos_b_send1:pos_b_send1 + 4] = _a64_b(AP_CAVE_VA + pos_b_send1, send_va)

    if len(code) > AP_CAVE_SIZE:
        raise ValueError(f'AP helper exceeds cave size: {len(code)} > {AP_CAVE_SIZE}')
    return bytes(code)


def active_ap(ap):
    """Validate AP 2.01 context (speech gate MUST stay OFF) and return True if menu is patched."""
    if len(ap) <= 0x59928D0 + 0x48:
        raise ValueError('A7C II 2.01 appFw.so is truncated')
    if ap[AP_SPEECH_GATE:AP_SPEECH_GATE + len(AP_SPEECH_GATE_OFF)] != AP_SPEECH_GATE_OFF:
        raise ValueError('Speech gate (0x17b06ec) must remain locked OFF before enabling LCD color menu')
    for at, expected in AP_CONTEXT:
        if at == AP_CAVE_VA:
            continue
        if ap[at:at + len(expected)] != expected:
            raise ValueError('A7C II 2.01 AP screen-color menu context differs at ' + hex(at))

    helper = assemble_ap_helper()
    cave_orig = AP_CONTEXT[1][1]
    cave_cur = ap[AP_CAVE_VA:AP_CAVE_VA + len(helper)]
    if cave_cur == helper:
        cave_state = True
    elif ap[AP_CAVE_VA:AP_CAVE_VA + len(cave_orig)] == cave_orig:
        cave_state = False
    else:
        raise ValueError('AP dead-speech cave conflicts at ' + hex(AP_CAVE_VA))

    states = [cave_state]
    for at, orig8 in AP_HELPER_SITES:
        patched8 = _a64_b(at, AP_CAVE_VA) + bytes.fromhex('1f2003d5')
        cur = ap[at:at + 8]
        if cur == patched8:
            states.append(True)
        elif cur == orig8:
            states.append(False)
        else:
            raise ValueError('AP helper callsite conflicts at ' + hex(at))
    for at, orig_inst, disabled_inst in AP_CLAMP_WINDOWS:
        cur = ap[at:at + len(orig_inst)]
        if cur not in (orig_inst, disabled_inst):
            raise ValueError('AP Screen Reader clamp instruction differs at ' + hex(at))
    if len(set(states)) != 1:
        raise ValueError('Incomplete AP screen-color menu patch; preserve previous transaction')
    return states[0]


def patch_ap(ap, enabled=True):
    """Apply or revert AP real-time LCD color menu hooks (keeps speech gate OFF)."""
    active_ap(ap)
    result = bytearray(ap)
    helper = assemble_ap_helper()
    if not enabled:
        raise ValueError('Use AP baseline or inverse restore to revert AP menu')
    result[AP_CAVE_VA:AP_CAVE_VA + len(helper)] = helper
    for at, _ in AP_HELPER_SITES:
        result[at:at + 8] = _a64_b(at, AP_CAVE_VA) + bytes.fromhex('1f2003d5')
    # Re-enable Setting(0x7d1) setter while 0x17b06ec speech gate stays OFF
    for at, orig_inst, _ in AP_CLAMP_WINDOWS:
        result[at:at + len(orig_inst)] = orig_inst
    return bytes(result)


# ---------------------------------------------------------------------------
# Thumb-2 CP Live Engine (veneers in 0xC2F3E0..0xC2F490 + body in 0x02702000)
# ---------------------------------------------------------------------------

def _movw_t3(rd, imm16):
    imm4 = (imm16 >> 12) & 0xF
    i = (imm16 >> 11) & 1
    imm3 = (imm16 >> 8) & 7
    imm8 = imm16 & 0xFF
    return struct.pack('<HH', 0xF240 | (i << 10) | imm4, (imm3 << 12) | (rd << 8) | imm8)


def _movt_t1(rd, imm16):
    imm4 = (imm16 >> 12) & 0xF
    i = (imm16 >> 11) & 1
    imm3 = (imm16 >> 8) & 7
    imm8 = imm16 & 0xFF
    return struct.pack('<HH', 0xF2C0 | (i << 10) | imm4, (imm3 << 12) | (rd << 8) | imm8)


def _lit32(rd, val):
    return _movw_t3(rd, val & 0xFFFF) + _movt_t1(rd, (val >> 16) & 0xFFFF)


def _far_blx(target_thumb_va):
    return _lit32(12, target_thumb_va | 1) + b'\xe0\x47'  # blx ip


def _far_bx(target_thumb_va):
    return _lit32(12, target_thumb_va | 1) + b'\x60\x47'  # bx ip


def _t16_bl_local(pc_va, target_va):
    return screencolor._bl(pc_va, target_va)


def _t16_bne(pc_va, target_va):
    diff = target_va - (pc_va + 4)
    assert -256 <= diff <= 254 and not (diff & 1)
    return struct.pack('<H', 0xD100 | ((diff >> 1) & 0xFF))


def _t32_adr_w(rd, pc_va, target_va):
    # T3 ADR.W Rd, label (forward only: f20f (i:imm3:d:imm8))
    base = (pc_va + 4) & ~3
    diff = target_va - base
    if not (0 <= diff < 4096):
        raise ValueError(f'ADR.W out of range: 0x{pc_va:x} -> 0x{target_va:x}')
    i = (diff >> 11) & 1
    imm3 = (diff >> 8) & 7
    imm8 = diff & 0xFF
    return struct.pack('<HH', 0xF20F | (i << 10), (imm3 << 12) | (rd << 8) | imm8)


def _veneer(target_va):
    # ldr.w pc, [pc, #0]; .word target_va|1 (8 bytes, same idiom as fixedbankcode.py)
    return bytes.fromhex('dff800f0') + struct.pack('<I', target_va | 1)


def assemble_live_cp(config=None):
    """Build (cave_176B, live_code_bytes_for_0x02702000, metadata)."""
    norm = screencolor.normalize(config)
    boot_cfg = encode_boot_config(norm)
    temp_tbl, prof_tbl = encode_lookup_tables(norm)

    code = bytearray()

    def here():
        return LIVE_CODE_VA + len(code)

    def u16(v):
        code.extend(struct.pack('<H', v & 0xFFFF))

    def u32w(h1, h2):
        code.extend(struct.pack('<HH', h1 & 0xFFFF, h2 & 0xFFFF))

    def align4():
        while len(code) & 3:
            u16(0xBF00)

    # Place code first then aligned lookup tables so ADR.W uses forward offsets.
    # Helper A: ensure_init() — preserves r0..r3, LR, initializes LIVE_STATE_VA once
    ensure_init_va = here()
    u16(0xB507)                               # push {r0, r1, r2, lr}
    code.extend(_lit32(0, LIVE_STATE_VA))     # r0 = LIVE_STATE_VA
    code.extend(_lit32(1, LIVE_STATE_MAGIC))  # r1 = 'SCLR'
    u16(0x6802)                               # ldr r2, [r0]
    u16(0x428A)                               # cmp r2, r1
    pos_init_done = len(code); u16(0)         # beq done
    u16(0x6001)                               # str r1, [r0]        (magic)
    code.extend(_lit32(1, 0x00080401))        # enabled=1, temp=4, color=8(->7), dirty=0
    u16(0x6041)                               # str r1, [r0, #4]
    code.extend(_lit32(1, screencolor.CFG_VA))# r1 = boot CFG_VA (28B)
    u16(0x3008)                               # adds r0, #8
    u16(0x2200)                               # movs r2, #0
    init_loop = here()
    u16(0x5800 | (2 << 6) | (1 << 3) | 3)     # ldr r3, [r1, r2]
    u16(0x5000 | (2 << 6) | (0 << 3) | 3)     # str r3, [r0, r2]
    u16(0x3204)                               # adds r2, #4
    u16(0x2A1C)                               # cmp r2, #28
    code.extend(_t16_bne(here(), init_loop))
    init_done_va = here()
    struct.pack_into('<H', code, pos_init_done, 0xD000 | (((init_done_va - (LIVE_CODE_VA + pos_init_done + 4)) >> 1) & 0xFF))
    u16(0xBD07)                               # pop {r0, r1, r2, pc}

    # ------------------------------------------------------------------
    # Helper B: recompute_active() — combines temp_table[temp_idx] + profile_table[15 - color_idx]
    align4()
    recompute_va = here()
    u16(0xB570)                               # push {r4, r5, r6, lr}
    code.extend(_lit32(4, LIVE_STATE_VA))     # r4 = LIVE_STATE_VA
    u16(0x79A1)                               # ldrb r1, [r4, #6] (color_idx)
    u16(0xF001); u16(0x010F)                  # and r1, r1, #0xf
    u16(0xF1C1); u16(0x010F)                  # rsb r1, r1, #15 (display_vol = 15 - (color_idx & 0xf))
    u16(0x221C)                               # movs r2, #28
    u16(0x4351)                               # muls r1, r2
    pos_adr_prof = len(code); code.extend(b'\x00\x00\x00\x00')  # adr.w r0, prof_tbl
    u16(0x1841)                               # adds r1, r0, r1 (src profile)
    u16(0xF104); u16(0x0008)                  # add.w r0, r4, #8 (dst active_cfg)
    u16(0x2200)                               # movs r2, #0
    copy_prof_loop = here()
    u16(0x5800 | (2 << 6) | (1 << 3) | 3)     # ldr r3, [r1, r2]
    u16(0x5000 | (2 << 6) | (0 << 3) | 3)     # str r3, [r0, r2]
    u16(0x3204)                               # adds r2, #4
    u16(0x2A1C)                               # cmp r2, #28
    code.extend(_t16_bne(here(), copy_prof_loop))

    # Multiply BGR by temp_table[temp_idx] and clamp to [32, 240]
    u16(0x7961)                               # ldrb r1, [r4, #5] (temp_idx)
    u16(0x2906)                               # cmp r1, #6
    u16(0xBF88)                               # it hi
    u16(0x2106)                               # movhi r1, #6
    pos_adr_temp = len(code); code.extend(b'\x00\x00\x00\x00')  # adr.w r5, temp_tbl
    u16(0xEB05); u16(0x0581)                  # add.w r5, r5, r1, lsl #2
    u16(0x2600)                               # movs r6, #0
    mul_loop = here()
    u16(0x5C00 | (6 << 6) | (0 << 3) | 1)     # ldrb r1, [r0, r6]
    u16(0x5C00 | (6 << 6) | (5 << 3) | 2)     # ldrb r2, [r5, r6]
    u16(0x4351)                               # muls r1, r2
    u16(0x3140)                               # adds r1, #64
    u16(0x11C9)                               # asrs r1, r1, #7
    u16(0x2920)                               # cmp r1, #32
    u16(0xBFB8)                               # it lt
    u16(0x2120)                               # movlt r1, #32
    u16(0x29F0)                               # cmp r1, #240
    u16(0xBFC8)                               # it gt
    u16(0x21F0)                               # movgt r1, #240
    u16(0x5400 | (6 << 6) | (0 << 3) | 1)     # strb r1, [r0, r6]
    u16(0x3601)                               # adds r6, #1
    u16(0x2E03)                               # cmp r6, #3
    code.extend(_t16_bne(here(), mul_loop))
    u16(0xBD70)                               # pop {r4, r5, r6, pc}

    # ------------------------------------------------------------------
    # Entry 1: ipc_handler(dest_id=r0, out_dev=r1, r2=r4) @ CP_IPC_HOOK_FILE (0x6d3bb4)
    # r5 points to BB payload [dev, cmd]; original BL calls 0x1F8E3C(dest_id, out_dev, r4)
    align4()
    ipc_entry_va = here()
    u16(0xB552)                               # push {r1, r4, r6, lr} ([sp+0]=&dev; 16B aligned)
    code.extend(_far_blx(CP_IPC_TARGET))      # call 0x1F8E3C(dest_id, &dev, r4)
    u16(0x9800)                               # ldr r0, [sp, #0]  (&dev)
    u16(0x6800)                               # ldr r0, [r0]      (*(&dev))
    u16(0x2801)                               # cmp r0, #1        (LCD?)
    pos_ipc_skip = len(code); u16(0)          # bne ipc_done
    u16(0x7869)                               # ldrb r1, [r5, #1] (read cmd = payload[1])
    u16(0x2000)                               # movs r0, #0
    u16(0x7068)                               # strb r0, [r5, #1] (sanitize payload[1] = 0 for 0x1fa664 & VDF[0x6c8c])
    code.extend(_t16_bl_local(here(), ensure_init_va))
    code.extend(_lit32(4, LIVE_STATE_VA))
    u16(0x090A)                               # lsrs r2, r1, #4 (kind: 0=temp, 1=color, 2=enable)
    u32w(0xF001, 0x030F)                      # and.w r3, r1, #0xf
    u16(0x2A00)                               # cmp r2, #0
    pos_is_temp = len(code); u16(0)           # beq
    u16(0x2A01)                               # cmp r2, #1
    pos_is_color = len(code); u16(0)          # beq
    u16(0x2A02)                               # cmp r2, #2
    pos_not_en = len(code); u16(0)            # bne
    u16(0x2B00)                               # cmp r3, #0 (val==0 -> ON -> enabled=1)
    u16(0xBF0C)                               # ite eq
    u16(0x2301)                               # moveq r3, #1
    u16(0x2300)                               # movne r3, #0
    u16(0x7123)                               # strb r3, [r4, #4] (enabled)
    pos_b_recomp1 = len(code); u16(0)
    temp_va = here()
    struct.pack_into('<H', code, pos_is_temp, 0xD000 | (((temp_va - (LIVE_CODE_VA + pos_is_temp + 4)) >> 1) & 0xFF))
    u16(0x2B06)                               # cmp r3, #6
    u16(0xBF88)                               # it hi
    u16(0x2306)                               # movhi r3, #6
    u16(0x7163)                               # strb r3, [r4, #5] (temp_idx)
    pos_b_recomp2 = len(code); u16(0)
    color_va = here()
    struct.pack_into('<H', code, pos_is_color, 0xD000 | (((color_va - (LIVE_CODE_VA + pos_is_color + 4)) >> 1) & 0xFF))
    u16(0x71A3)                               # strb r3, [r4, #6] (color_idx)
    recomp_call_va = here()
    struct.pack_into('<H', code, pos_not_en, 0xD100 | (((recomp_call_va - (LIVE_CODE_VA + pos_not_en + 4)) >> 1) & 0xFF))
    struct.pack_into('<H', code, pos_b_recomp1, 0xE000 | (((recomp_call_va - (LIVE_CODE_VA + pos_b_recomp1 + 4)) >> 1) & 0x7FF))
    struct.pack_into('<H', code, pos_b_recomp2, 0xE000 | (((recomp_call_va - (LIVE_CODE_VA + pos_b_recomp2 + 4)) >> 1) & 0x7FF))
    code.extend(_t16_bl_local(here(), recompute_va))
    u16(0x2001)                               # movs r0, #1
    u16(0x71E0)                               # strb r0, [r4, #7] (dirty = 1)
    code.extend(_lit32(1, VPH_SLOT0_DIRTY_VA))# r1 = 0x0229BD10 (polled by 0xbe2866(0) on VPH tick)
    u16(0x6008)                               # str r0, [r1]      (*(uint32_t*)0x0229BD10 = 1)
    ipc_done_va = here()
    struct.pack_into('<H', code, pos_ipc_skip, 0xD100 | (((ipc_done_va - (LIVE_CODE_VA + pos_ipc_skip + 4)) >> 1) & 0xFF))
    u16(0xBD52)                               # pop {r1, r4, r6, pc}

    # ------------------------------------------------------------------
    # Entry 2: rgbgain_handler(out_b=r0, out_g=r1, out_r=r2, slot=r3)
    align4()
    gain_entry_va = here()
    u16(0x2B00)                               # cmp r3, #0
    pos_gain_lcd = len(code); u16(0)          # beq is_lcd
    code.extend(_far_bx(screencolor.VPH_GET_RGB_GAIN))
    gain_lcd_va = here()
    struct.pack_into('<H', code, pos_gain_lcd, 0xD000 | (((gain_lcd_va - (LIVE_CODE_VA + pos_gain_lcd + 4)) >> 1) & 0xFF))
    u16(0xB537)                               # push {r0, r1, r2, r4, r5, lr}
    code.extend(_t16_bl_local(here(), ensure_init_va))
    u16(0x2300)                               # movs r3, #0
    code.extend(_far_blx(screencolor.VPH_GET_RGB_GAIN))
    code.extend(_lit32(4, LIVE_STATE_VA))
    u16(0x7921)                               # ldrb r1, [r4, #4] (enabled)
    u16(0x2900)                               # cmp r1, #0
    pos_skip_gain = len(code); u16(0)         # beq
    u16(0xF104); u16(0x0308)                  # add.w r3, r4, #8
    u16(0x2500)                               # movs r5, #0
    gain_loop = here()
    u32w(0xF85D, 0x0025)                      # ldr.w r0, [sp, r5, lsl #2]
    u16(0x7801)                               # ldrb r1, [r0]
    u16(0x5C00 | (5 << 6) | (3 << 3) | 2)     # ldrb r2, [r3, r5]
    u16(0x4351)                               # muls r1, r2
    u16(0x3140)                               # adds r1, #64
    u32w(0xF3A1, 0x11C8)                      # usat r1, #8, r1, asr #7
    u16(0x7001)                               # strb r1, [r0]
    u16(0x3501)                               # adds r5, #1
    u16(0x2D03)                               # cmp r5, #3
    code.extend(_t16_bne(here(), gain_loop))
    skip_gain_va = here()
    struct.pack_into('<H', code, pos_skip_gain, 0xD000 | (((skip_gain_va - (LIVE_CODE_VA + pos_skip_gain + 4)) >> 1) & 0xFF))
    u16(0xBD37)                               # pop {r0, r1, r2, r4, r5, pc}

    # ------------------------------------------------------------------
    # Entry 3: mat2_gam49_handler(r0=mat2_ptr, r1=hw_ch, r4=slot)
    align4()
    mat2_entry_va = here()
    u16(0x2C00)                               # cmp r4, #0
    pos_mat_lcd = len(code); u16(0)           # beq
    code.extend(_far_bx(screencolor.VPH_SET_MAT2))
    mat_lcd_va = here()
    struct.pack_into('<H', code, pos_mat_lcd, 0xD000 | (((mat_lcd_va - (LIVE_CODE_VA + pos_mat_lcd + 4)) >> 1) & 0xFF))
    u16(0xB5F3)                               # push {r0, r1, r4, r5, r6, r7, lr}
    code.extend(_t16_bl_local(here(), ensure_init_va))
    code.extend(_lit32(6, LIVE_STATE_VA))
    # Run RGB gain refresh BEFORE enabled check so toggling menu OFF restores stock gains via 0xbe75b8.
    u16(0x79F3)                               # ldrb r3, [r6, #7] (dirty)
    u16(0x2B00)                               # cmp r3, #0
    pos_skip_dirty = len(code); u16(0)        # beq skip_dirty
    u16(0x2300)                               # movs r3, #0
    u16(0x71F3)                               # strb r3, [r6, #7] (dirty = 0)
    u16(0xB081)                               # sub sp, #4        ([sp+0..2] = b, g, r)
    u16(0x4668)                               # mov r0, sp
    u16(0x1C41)                               # adds r1, r0, #1
    u16(0x1C82)                               # adds r2, r0, #2
    u16(0x2300)                               # movs r3, #0       (slot = 0)
    code.extend(_t16_bl_local(here(), gain_entry_va))
    code.extend(_lit32(3, VPH_SLOT_CH_TABLE_VA))
    u16(0x681B)                               # ldr r3, [r3]      (hw_ch for slot 0)
    u16(0x2B03)                               # cmp r3, #3
    pos_skip_setgain = len(code); u16(0)      # beq skip_set_gain
    u32w(0xF89D, 0x0000)                      # ldrb.w r0, [sp, #0]
    u32w(0xF89D, 0x1001)                      # ldrb.w r1, [sp, #1]
    u32w(0xF89D, 0x2002)                      # ldrb.w r2, [sp, #2]
    code.extend(_far_blx(VPH_SET_RGBGAIN_VA))
    skip_setgain_va = here()
    struct.pack_into('<H', code, pos_skip_setgain, 0xD000 | (((skip_setgain_va - (LIVE_CODE_VA + pos_skip_setgain + 4)) >> 1) & 0xFF))
    u16(0xB001)                               # add sp, #4
    skip_dirty_va = here()
    struct.pack_into('<H', code, pos_skip_dirty, 0xD000 | (((skip_dirty_va - (LIVE_CODE_VA + pos_skip_dirty + 4)) >> 1) & 0xFF))
    u16(0x7933)                               # ldrb r3, [r6, #4] (enabled)
    u16(0x2B00)                               # cmp r3, #0
    pos_mat_fwd1 = len(code); u16(0)          # beq forward
    u16(0x3608)                               # adds r6, #8 (r6 = active_cfg)
    u16(0x9800)                               # ldr r0, [sp] (restore original mat2_ptr after optional dirty call)
    # Apply Gamma49 polynomial on r4 = r0 - 0x128 (147 halfwords)
    u32w(0xF2A0, 0x1428)                      # subw r4, r0, #0x128
    u16(0x2593)                               # movs r5, #147
    gam_loop = here()
    u16(0x8821)                               # ldrh r1, [r4]
    u32w(0xF240, 0x4200)                      # movw r2, #0x400
    u16(0x4291)                               # cmp r1, r2
    pos_gam_skip = len(code); u16(0)          # bge
    u16(0x1A52)                               # subs r2, r2, r1
    u32w(0xF9B6, 0x3008)                      # ldrsh.w r3, [r6, #8]
    u16(0x4353)                               # muls r3, r2
    u32w(0xF9B6, 0x7006)                      # ldrsh.w r7, [r6, #6]
    u32w(0xEB07, 0x23A3)                      # add.w r3, r7, r3, asr #10
    u16(0x4353)                               # muls r3, r2
    u32w(0xF9B6, 0x7004)                      # ldrsh.w r7, [r6, #4]
    u32w(0xEB07, 0x23A3)                      # add.w r3, r7, r3, asr #10
    u16(0x4351)                               # muls r1, r2
    u16(0x1289)                               # asrs r1, r1, #10
    u16(0x4359)                               # muls r1, r3
    u16(0x8823)                               # ldrh r3, [r4]
    u32w(0xEB03, 0x21A1)                      # add.w r1, r3, r1, asr #10
    u32w(0xF381, 0x010A)                      # usat r1, #10, r1
    u16(0x8021)                               # strh r1, [r4]
    gam_skip_va = here()
    struct.pack_into('<H', code, pos_gam_skip, 0xDA00 | (((gam_skip_va - (LIVE_CODE_VA + pos_gam_skip + 4)) >> 1) & 0xFF))
    u16(0x3402)                               # adds r4, #2
    u16(0x3D01)                               # subs r5, #1
    code.extend(_t16_bne(here(), gam_loop))
    # Matrix2 copy if FLAG_MAT2 (bit 1 of [r6, #3])
    u16(0x78F3)                               # ldrb r3, [r6, #3]
    u16(0x079B)                               # lsls r3, r3, #30
    pos_mat_fwd2 = len(code); u16(0)          # bpl forward
    u16(0x360A)                               # adds r6, #10
    u16(0x9800)                               # ldr r0, [sp]
    u16(0x2210)                               # movs r2, #16
    mat_loop = here()
    u16(0x5A00 | (2 << 6) | (6 << 3) | 1)     # ldrh r1, [r6, r2]
    u16(0x5200 | (2 << 6) | (0 << 3) | 1)     # strh r1, [r0, r2]
    u16(0x3A02)                               # subs r2, #2
    u16(0xD500 | (((mat_loop - (here() + 4)) >> 1) & 0xFF))
    mat_fwd_va = here()
    struct.pack_into('<H', code, pos_mat_fwd1, 0xD000 | (((mat_fwd_va - (LIVE_CODE_VA + pos_mat_fwd1 + 4)) >> 1) & 0xFF))
    struct.pack_into('<H', code, pos_mat_fwd2, 0xD500 | (((mat_fwd_va - (LIVE_CODE_VA + pos_mat_fwd2 + 4)) >> 1) & 0xFF))
    u32w(0xE8BD, 0x40F3)                      # pop.w {r0, r1, r4, r5, r6, r7, lr}
    code.extend(_far_bx(screencolor.VPH_SET_MAT2))

    # Align and append lookup tables (resolved by ADR.W inside recompute_active)
    align4()
    temp_tbl_va = here()
    code.extend(temp_tbl)
    align4()
    prof_tbl_va = here()
    code.extend(prof_tbl)

    # Patch forward ADR.W instructions inside recompute_active
    code[pos_adr_prof:pos_adr_prof + 4] = _t32_adr_w(0, LIVE_CODE_VA + pos_adr_prof, prof_tbl_va)
    code[pos_adr_temp:pos_adr_temp + 4] = _t32_adr_w(5, LIVE_CODE_VA + pos_adr_temp, temp_tbl_va)

    # 176-byte CP .text cave (3 x 8B veneers + NOPs + 28B boot_cfg)
    cave = bytearray()
    cave.extend(_veneer(gain_entry_va))       # 0xC2F3E0 (8B)
    cave.extend(_veneer(mat2_entry_va))       # 0xC2F3E8 (8B)
    cave.extend(_veneer(ipc_entry_va))        # 0xC2F3F0 (8B)
    while len(cave) < screencolor.CFG_FILE - screencolor.CAVE_FILE:
        cave.extend(b'\x00\xbf')
    cave.extend(boot_cfg)
    assert len(cave) == screencolor.CAVE_SIZE

    meta = {
        'live_code_va': LIVE_CODE_VA,
        'live_state_va': LIVE_STATE_VA,
        'rgbgain_handler_va': gain_entry_va,
        'mat2_gam49_handler_va': mat2_entry_va,
        'ipc_handler_va': ipc_entry_va,
        'ensure_init_va': ensure_init_va,
        'recompute_va': recompute_va,
        'temp_table_va': temp_tbl_va,
        'profile_table_va': prof_tbl_va,
        'code_bytes': len(code),
    }
    return bytes(cave), bytes(code), meta


def _live_cp_hooks():
    specs = []
    for file_off, orig_bl, kind in screencolor.HOOK_SPECS:
        va = CP_BASE + file_off
        veneer_va = screencolor.CAVE_VA if kind == 'gain' else screencolor.CAVE_VA + 8
        specs.append((file_off, orig_bl, screencolor._bl(va, veneer_va)))
    specs.append((CP_IPC_HOOK_FILE, CP_IPC_ORIG_BL, screencolor._bl(CP_BASE + CP_IPC_HOOK_FILE, screencolor.CAVE_VA + 16)))
    return tuple(specs)


def active_cp_live(cp):
    """Validate CP 2.01 context and return True if live screen color menu veneers are installed."""
    if len(cp) < screencolor.CAVE_FILE + screencolor.CAVE_SIZE:
        raise ValueError('A7C II 2.01 CP binary is truncated')
    for at, expected in CP_LIVE_CONTEXT:
        if cp[at:at + len(expected)] != expected:
            raise ValueError('A7C II 2.01 CP screen-color context differs at ' + hex(at))

    cave, _, _ = assemble_live_cp(None)
    prefix = cave[:screencolor.CFG_FILE - screencolor.CAVE_FILE]
    cur_cave = cp[screencolor.CAVE_FILE:screencolor.CAVE_FILE + screencolor.CAVE_SIZE]
    if cur_cave[:len(prefix)] == prefix:
        cfg_byte3 = cur_cave[screencolor.CFG_FILE - screencolor.CAVE_FILE + 3]
        if (cfg_byte3 & 0xF0) != FLAG_LIVE_MAGIC:
            raise ValueError('Invalid live screen-color config signature in cave')
        cave_state = True
    elif cur_cave == bytes(screencolor.CAVE_SIZE):
        cave_state = False
    else:
        raise ValueError('Screen-color cave conflicts at ' + hex(screencolor.CAVE_FILE))

    states = [cave_state]
    for at, orig, patched in _live_cp_hooks():
        cur = cp[at:at + len(orig)]
        if cur == patched:
            states.append(True)
        elif cur == orig:
            states.append(False)
        else:
            raise ValueError('CP screen-color live hook conflicts at ' + hex(at))
    if len(set(states)) != 1:
        raise ValueError('Incomplete CP live screen-color patch; preserve previous transaction')
    return states[0]


def inspect_cp_live(cp):
    """Return None if stock, or decoded live-menu boot config and addresses."""
    if not active_cp_live(cp):
        return None
    raw = cp[screencolor.CFG_FILE:screencolor.CFG_FILE + screencolor.CFG_SIZE]
    vals = struct.unpack('<3BB3h9H', raw)
    live_code_file = 0xA400 + LIVE_CODE_OFFSET
    live_code_present = False
    if len(cp) >= live_code_file + 64 and any(cp[live_code_file:live_code_file + 64]):
        live_code_present = True
    elif any(cp[0xA400:0xA400 + 64]):
        # Fixed bank is present at 0xA400 yet 0x2000 live engine is empty
        raise ValueError('A7_FIXED region present but live screen-color engine missing at ' + hex(live_code_file))
    return {
        'in_camera_menu': True,
        'gain_bgr_q7': vals[:3],
        'flags': vals[3],
        'gain_en': bool(vals[3] & screencolor.FLAG_GAIN),
        'gamma_en': bool(vals[3] & screencolor.FLAG_GAMMA),
        'mat2_en': bool(vals[3] & screencolor.FLAG_MAT2),
        'gamma_poly_q10': vals[4:7],
        'matrix2_q8': tuple(screencolor._u10_to_s10(v) for v in vals[7:16]),
        'live_code_va': LIVE_CODE_VA,
        'live_state_va': LIVE_STATE_VA,
        'live_code_present': live_code_present,
        'cave_va': screencolor.CAVE_VA,
        'hooks': [hex(CP_BASE + spec[0]) for spec in _live_cp_hooks()],
    }


def patch_cp_live(cp, config=None, enabled=True):
    """Install or revert live veneers, boot config, and 6th IPC hook in cpapp-b.bin."""
    active_cp_live(cp)
    result = bytearray(cp)
    if not enabled:
        for at, orig, _ in _live_cp_hooks():
            result[at:at + len(orig)] = orig
        result[screencolor.CAVE_FILE:screencolor.CAVE_FILE + screencolor.CAVE_SIZE] = bytes(screencolor.CAVE_SIZE)
        return bytes(result)
    cave, _, _ = assemble_live_cp(config)
    for at, _, patched in _live_cp_hooks():
        result[at:at + len(patched)] = patched
    result[screencolor.CAVE_FILE:screencolor.CAVE_FILE + screencolor.CAVE_SIZE] = cave
    return bytes(result)


# ---------------------------------------------------------------------------
# UXC-v7 Group-4 Menu String Relabeling (exact inverse preserved)
# ---------------------------------------------------------------------------

def relabel_uxc(raw, labels=None, *, filename=None):
    """Append replacement UXC-v7 strings for IDs 0x02008776..0x02008790."""
    if labels is None:
        if filename is None or filename not in UXC_LABELS_BY_FILE:
            raise ValueError('Unknown UXC string language file: ' + repr(filename))
        labels = UXC_LABELS_BY_FILE[filename]
    source = resources.decode(raw)
    if source['group'] != 4 or source['count'] < 3932:
        raise ValueError('Expected group-4 func_j UXC string resource')
    base = source['data_base']
    target = bytearray(raw)
    changes = []
    for rid, text in sorted(labels.items()):
        entry = source['entries'].get(rid)
        if entry is None:
            raise ValueError('Missing UXC string ID: ' + hex(rid))
        encoded = text.encode('utf-8')
        if not encoded or b'\x00' in encoded:
            raise ValueError('Invalid UXC replacement text for ' + hex(rid))
        pointer = (len(target) - base) // 4
        if pointer >= 0xFFFF:
            raise ValueError('UXC string pointer space exhausted')
        idx_off = entry['index_offset']
        struct.pack_into('<H', target, idx_off, pointer)
        target.extend(struct.pack('<I', 0x1E000000 | (rid & 0xFFFFFF)) + encoded + b'\x00')
        target.extend(bytes((-len(target)) % 4))
        changes.append({
            'id': rid,
            'index_offset': idx_off,
            'before_pointer': entry['pointer'],
            'after_pointer': pointer,
        })
    after = resources.decode(bytes(target))
    for rid, entry in source['entries'].items():
        expected = labels.get(rid, entry['text'])
        if after['entries'][rid]['text'] != expected:
            raise ValueError('UXC string verification mismatch at ' + hex(rid))
    return bytes(target), {
        'before_bytes': len(raw),
        'after_bytes': len(target),
        'changes': changes,
    }


def invert_uxc(raw, plan):
    """Restore an exact byte-for-byte copy of the original UXC resource."""
    if len(raw) != plan['after_bytes']:
        raise ValueError('UXC inverse size differs')
    result = bytearray(raw[:plan['before_bytes']])
    for change in plan['changes']:
        if struct.unpack_from('<H', raw, change['index_offset'])[0] != change['after_pointer']:
            raise ValueError('UXC inverse pointer differs at ' + hex(change['id']))
        struct.pack_into('<H', result, change['index_offset'], change['before_pointer'])
    resources.decode(bytes(result))
    return bytes(result)
