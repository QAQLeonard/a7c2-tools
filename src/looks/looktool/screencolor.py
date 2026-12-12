"""Optional C2 2.01 CP rear-LCD core color adjustment; never writes calibration BKIDs.

Adjusts LCD (`slot == 0`) output only across the verified VPH_PNL hardware stages:
- RGB Gain (Color Temp A-B / Tint G-M) at 0xf42a7328 via getter 0xbcec16 callers
- 3x3 Color Matrix #2 (Saturation / Custom Matrix) at 0xf42a7340..0xf42a7350
- 3x49-Node 11-bit RGB Gamma LUT (Gamma curve) at 0xf42a7400 / 0x7480 / 0x7c00

When disabled or restored to None/'stock', all five native call sites and the
176-byte .text tail cave (0xC2F3E0..0xC2F490) return bit-for-bit to stock bytes.
"""

from __future__ import annotations

import math
import struct

BASE = 0x108000
CAVE_VA = 0xC2F3E0
CAVE_FILE = CAVE_VA - BASE  # 0xB273E0
CAVE_SIZE = 176
CFG_SIZE = 28
CFG_VA = CAVE_VA + CAVE_SIZE - CFG_SIZE  # 0xC2F474 (4-byte aligned)
CFG_FILE = CFG_VA - BASE

VPH_GET_RGB_GAIN = 0xBCEC16
VPH_SET_MAT2 = 0xBE6E56

# Flag bits stored in cfg[3] with upper nibble 0xA0 signature
FLAG_MAGIC = 0xA0
FLAG_ACTIVE = 0x01
FLAG_MAT2 = 0x02
FLAG_GAMMA = 0x04
FLAG_GAIN = 0x08

# Factory LCD (slot=0) 49-node Gamma LUT from BKID 0x00660008 (knots 0..40 cover 0..1024)
FACTORY_GAMMA49 = (
    0, 23, 46, 69, 92, 105, 118, 131, 144, 154, 167, 179, 196, 208, 221, 236,
    256, 286, 320, 350, 380, 414, 448, 476, 504, 536, 568, 598, 628, 656, 684, 716,
    748, 776, 804, 834, 868, 901, 936, 980, 1024, 1056, 1088, 1120, 1152, 1184, 1216, 1248, 1280,
)

# Relative gamma presets against measured ~2.6 stock panel gamma
GAMMA_PRESETS = {
    'stock': 1.0,
    'srgb_22': 2.2 / 2.6,
    'soft_20': 2.0 / 2.6,
    'vivid_24': 2.4 / 2.6,
    'dark_28': 2.8 / 2.6,
}

# Verified 2.01 caller windows: (file_offset, original_bl4, kind)
# `gain` calls get_rgb_gain(out_b, out_g, out_r, slot) with slot in r3.
# `mat2` calls set_mat2(mat2_ptr, hw_ch) with slot in r4 and gam49 at mat2_ptr - 0x128.
HOOK_SPECS = (
    (0x4514CA, bytes.fromhex('75f2a4f3'), 'gain'),   # 0x5594ca
    (0xAD9900, bytes.fromhex('edf789f9'), 'gain'),   # 0xbe1900
    (0xAD99AE, bytes.fromhex('edf732f9'), 'gain'),   # 0xbe19ae
    (0xADA006, bytes.fromhex('ecf706fe'), 'gain'),   # 0xbe2006
    (0x451390, bytes.fromhex('8df261f5'), 'mat2'),   # 0x559390
)

# Immutable flanking bytes verifying exact A7C II 2.01 CP identity.
CONTEXT = (
    (0x4514CA - 8, bytes.fromhex('50f82480a7f11900')),
    (0x4514CA + 4, bytes.fromhex('17f81b2c17f81a1c')),
    (0xAD9900 - 8, bytes.fromhex('a7f11a0185f8cea0')),
    (0xAD9900 + 4, bytes.fromhex('17f81b2c17f81a1c')),
    (0xAD99AE - 8, bytes.fromhex('1201a7f113022346')),
    (0xAD99AE + 4, bytes.fromhex('17f8132c17f8121c')),
    (0xADA006 - 8, bytes.fromhex('2501a7f126022346')),
    (0xADA006 + 4, bytes.fromhex('17f8262c17f8251c')),
    (0x451390 - 8, bytes.fromhex('8ef23ff14fa84946')),
    (0x451390 + 4, bytes.fromhex('05a849468ef2b7f1')),
    (CAVE_FILE - 8, bytes.fromhex('04f01fe5d8225f00')),
)


def _u16(val):
    return struct.pack('<H', val & 0xFFFF)


def _u32w(hw1, hw2):
    return struct.pack('<HH', hw1 & 0xFFFF, hw2 & 0xFFFF)


def _bl(pc_va, target_va):
    imm = target_va - (pc_va + 4)
    if not (-(1 << 24) <= imm < (1 << 24)) or (imm & 1):
        raise ValueError(f'BL out of range: 0x{pc_va:x} -> 0x{target_va:x}')
    S = (imm >> 24) & 1
    I1 = (imm >> 23) & 1
    I2 = (imm >> 22) & 1
    J1 = (~I1 ^ S) & 1
    J2 = (~I2 ^ S) & 1
    return _u32w(0xF000 | (S << 10) | ((imm >> 12) & 0x3FF), 0xD000 | (J1 << 13) | (J2 << 11) | ((imm >> 1) & 0x7FF))


def _b_w(pc_va, target_va):
    imm = target_va - (pc_va + 4)
    if not (-(1 << 24) <= imm < (1 << 24)) or (imm & 1):
        raise ValueError(f'B.W out of range: 0x{pc_va:x} -> 0x{target_va:x}')
    S = (imm >> 24) & 1
    I1 = (imm >> 23) & 1
    I2 = (imm >> 22) & 1
    J1 = (~I1 ^ S) & 1
    J2 = (~I2 ^ S) & 1
    return _u32w(0xF000 | (S << 10) | ((imm >> 12) & 0x3FF), 0x9000 | (J1 << 13) | (J2 << 11) | ((imm >> 1) & 0x7FF))


def _bne_w(pc_va, target_va):
    imm = target_va - (pc_va + 4)
    if not (-(1 << 20) <= imm < (1 << 20)) or (imm & 1):
        raise ValueError(f'BNE.W out of range: 0x{pc_va:x} -> 0x{target_va:x}')
    S = (imm >> 20) & 1
    J2 = (imm >> 19) & 1
    J1 = (imm >> 18) & 1
    imm6 = (imm >> 12) & 0x3F
    imm11 = (imm >> 1) & 0x7FF
    return _u32w(0xF000 | (S << 10) | (1 << 6) | imm6, 0x8000 | (J1 << 13) | (J2 << 11) | imm11)


def _adr_t1(rd, pc_va, target_va):
    base = (pc_va + 4) & ~3
    diff = target_va - base
    if diff < 0 or (diff & 3) or diff >= 1024:
        raise ValueError(f'ADR out of range: 0x{pc_va:x} -> 0x{target_va:x}')
    return _u16(0xA000 | (rd << 8) | (diff >> 2))


def _solve_linear_3x3(mat, rhs):
    """Exact Gaussian elimination with partial pivoting for 3x3 normal equations."""
    a = [[float(mat[r][c]) for c in range(3)] + [float(rhs[r])] for r in range(3)]
    for col in range(3):
        piv = max(range(col, 3), key=lambda r: abs(a[r][col]))
        if abs(a[piv][col]) < 1e-12:
            raise ValueError('Singular gamma polynomial matrix')
        a[col], a[piv] = a[piv], a[col]
        div = a[col][col]
        for j in range(col, 4):
            a[col][j] /= div
        for r in range(3):
            if r == col:
                continue
            factor = a[r][col]
            for j in range(col, 4):
                a[r][j] -= factor * a[col][j]
    return [a[r][3] for r in range(3)]


def fit_gamma_poly(alpha):
    """Fit signed Q10 coefficients (c0, c1, c2) so v' ~= v^alpha over Sony Gamma49 knots."""
    alpha = float(alpha)
    if not (0.65 <= alpha <= 1.40):
        raise ValueError('Gamma relative exponent must be within [0.65, 1.40]')
    if abs(alpha - 1.0) < 1e-4:
        return (0, 0, 0)
    ata = [[0.0, 0.0, 0.0] for _ in range(3)]
    atb = [0.0, 0.0, 0.0]
    for v in FACTORY_GAMMA49[:41]:
        u = v / 1024.0
        t = 1.0 - u
        row = (u * t, u * t * t, u * t * t * t)
        y = (math.pow(u, alpha) if u > 0.0 else 0.0) - u
        for r in range(3):
            atb[r] += row[r] * y
            for c in range(3):
                ata[r][c] += row[r] * row[c]
    coeffs = tuple(int(round(x * 1024.0)) for x in _solve_linear_3x3(ata, atb))
    for c in coeffs:
        if not (-16384 <= c <= 16383):
            raise ValueError('Gamma polynomial coefficient overflows Q10 signed range')
    curve = eval_gamma_curve(coeffs)
    if any(b < a for a, b in zip(curve[:41], curve[1:41])):
        raise ValueError('Gamma curve becomes non-monotonic for exponent ' + str(alpha))
    return coeffs


def eval_gamma_curve(coeffs, base_curve=FACTORY_GAMMA49):
    """Evaluate exact fixed-point ARM Thumb-2 arithmetic in Python."""
    c0, c1, c2 = coeffs
    out = []
    for v in base_curve:
        if v >= 1024:
            out.append(v)
            continue
        t = 1024 - v
        p = c0 + ((t * (c1 + ((t * c2) >> 10))) >> 10)
        vn = v + ((((v * t) >> 10) * p) >> 10)
        out.append(max(0, min(1023, vn)))
    return tuple(out)


def saturation_matrix(saturation):
    """Compute Rec.709 Q8 saturation matrix with exact row sums == 256."""
    s = 1.0 + 0.06 * float(saturation)
    weights = (0.2126, 0.7152, 0.0722)
    mat = []
    for r in range(3):
        off = [(1.0 - s) * weights[c] for c in range(3)]
        row = [int(round(((s if c == r else 0.0) + off[c]) * 256.0)) for c in range(3)]
        row[r] += 256 - sum(row)
        mat.extend(row)
    for val in mat:
        if not (-512 <= val <= 511):
            raise ValueError('Matrix2 entry out of 10-bit signed range [-512, 511]')
    return tuple(mat)


def _s10_to_u10(v):
    if not (-512 <= v <= 511):
        raise ValueError('Matrix2 value must be in [-512, 511]: ' + str(v))
    return v & 0x3FF


def _u10_to_s10(v):
    v &= 0x3FF
    return v - 1024 if v >= 512 else v


def _parse_gamma(value):
    if value is None or value == '' or value == 'stock':
        return 'stock', (0, 0, 0)
    if isinstance(value, str):
        key = value.strip().lower()
        if key in GAMMA_PRESETS:
            return key, fit_gamma_poly(GAMMA_PRESETS[key])
        alpha = float(key)
        return ('stock', (0, 0, 0)) if abs(alpha - 1.0) < 1e-4 else (f'custom_{alpha:.3f}', fit_gamma_poly(alpha))
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        alpha = float(value)
        return ('stock', (0, 0, 0)) if abs(alpha - 1.0) < 1e-4 else (f'custom_{alpha:.3f}', fit_gamma_poly(alpha))
    raise ValueError('Unsupported gamma setting: ' + repr(value))


def normalize(config):
    """Validate and normalize screen color options; return None when disabled/neutral."""
    if config is None or config is False:
        return None
    if not isinstance(config, dict):
        raise ValueError('screen_color must be a mapping or None')
    if config.get('enabled') is False:
        return None

    temp_ab = float(config.get('temp_ab', 0.0))
    tint_gm = float(config.get('tint_gm', 0.0))
    saturation = float(config.get('saturation', 0.0))
    for name, val in (('temp_ab', temp_ab), ('tint_gm', tint_gm), ('saturation', saturation)):
        if not (-5.0 <= val <= 5.0):
            raise ValueError(f'{name} must be within [-5.0, +5.0]')

    if 'rgb_gain_q7' in config and config['rgb_gain_q7'] is not None:
        gains = tuple(int(x) for x in config['rgb_gain_q7'])
        if len(gains) != 3 or any(not (32 <= g <= 240) for g in gains):
            raise ValueError('rgb_gain_q7 must be 3 ints [B, G, R] in [32, 240]')
        b_q7, g_q7, r_q7 = gains
    else:
        b_q7 = max(64, min(224, int(round(128.0 * (1.0 - 0.03 * temp_ab + 0.01 * tint_gm)))))
        g_q7 = max(64, min(224, int(round(128.0 * (1.0 - 0.025 * tint_gm)))))
        r_q7 = max(64, min(224, int(round(128.0 * (1.0 + 0.03 * temp_ab + 0.01 * tint_gm)))))

    if 'gamma_poly_q10' in config and config['gamma_poly_q10'] is not None:
        poly = tuple(int(x) for x in config['gamma_poly_q10'])
        if len(poly) != 3 or any(not (-16384 <= c <= 16383) for c in poly):
            raise ValueError('gamma_poly_q10 must be 3 signed ints in [-16384, 16383]')
        gamma_name = 'custom_poly'
    else:
        gamma_name, poly = _parse_gamma(config.get('gamma', 'stock'))

    if 'matrix2_q8' in config and config['matrix2_q8'] is not None:
        mat2 = tuple(int(x) for x in config['matrix2_q8'])
        if len(mat2) != 9 or any(not (-512 <= v <= 511) for v in mat2):
            raise ValueError('matrix2_q8 must be 9 signed ints in [-512, 511]')
        mat2_custom = True
    else:
        mat2 = saturation_matrix(saturation)
        mat2_custom = False

    gain_en = (b_q7, g_q7, r_q7) != (128, 128, 128)
    gamma_en = poly != (0, 0, 0)
    mat2_en = mat2_custom or abs(saturation) > 1e-6 or mat2 != (256, 0, 0, 0, 256, 0, 0, 0, 256)
    in_camera_menu = bool(config.get('in_camera_menu'))

    if not (gain_en or gamma_en or mat2_en or in_camera_menu):
        return None

    return {
        'temp_ab': temp_ab,
        'tint_gm': tint_gm,
        'saturation': saturation,
        'gamma': gamma_name,
        'rgb_gain_q7': (b_q7, g_q7, r_q7),
        'gamma_poly_q10': poly,
        'matrix2_q8': mat2,
        'gain_en': gain_en,
        'gamma_en': gamma_en,
        'mat2_en': mat2_en,
        'in_camera_menu': in_camera_menu,
    }


def encode_config(norm):
    """Pack canonical config into the 28-byte block placed at CFG_VA."""
    b_q7, g_q7, r_q7 = norm['rgb_gain_q7']
    c0, c1, c2 = norm['gamma_poly_q10']
    flags = (
        FLAG_MAGIC
        | FLAG_ACTIVE
        | (FLAG_MAT2 if norm['mat2_en'] else 0)
        | (FLAG_GAMMA if norm['gamma_en'] else 0)
        | (FLAG_GAIN if norm['gain_en'] else 0)
    )
    mat2_u10 = [_s10_to_u10(v) for v in norm['matrix2_q8']]
    return struct.pack('<3BB3h9H', b_q7, g_q7, r_q7, flags, c0, c1, c2, *mat2_u10)


def decode_config(raw):
    """Decode and validate the 28-byte config block."""
    if len(raw) != CFG_SIZE:
        raise ValueError('Unexpected screen color config size')
    vals = struct.unpack('<3BB3h9H', raw)
    b_q7, g_q7, r_q7, flags = vals[:4]
    if (flags & 0xF0) != FLAG_MAGIC or not (flags & FLAG_ACTIVE):
        raise ValueError('Invalid screen color config signature')
    poly = vals[4:7]
    mat2 = tuple(_u10_to_s10(v) for v in vals[7:16])
    return {
        'gain_bgr_q7': (b_q7, g_q7, r_q7),
        'flags': flags,
        'gain_en': bool(flags & FLAG_GAIN),
        'gamma_en': bool(flags & FLAG_GAMMA),
        'mat2_en': bool(flags & FLAG_MAT2),
        'gamma_poly_q10': poly,
        'matrix2_q8': mat2,
    }


def assemble_cave(cfg_bytes):
    """Emit the 176-byte Thumb-2 hook payload + config block for CAVE_VA..CAVE_VA+176."""
    if len(cfg_bytes) != CFG_SIZE:
        raise ValueError('Config block must be 28 bytes')

    code = bytearray()

    def here():
        return CAVE_VA + len(code)

    # Helper 1: rgbgain_hook(out_b, out_g, out_r, slot) @ 0xC2F3E0 (42 bytes)
    code.extend(_u16(0x2B00))                        # cmp r3, #0
    code.extend(_bne_w(here(), VPH_GET_RGB_GAIN))     # bne.w 0xbcec16 (EVF/other passthrough)
    code.extend(_u16(0xB537))                        # push {r0, r1, r2, r4, r5, lr}
    code.extend(_bl(here(), VPH_GET_RGB_GAIN))        # bl 0xbcec16
    code.extend(_adr_t1(4, here(), CFG_VA))           # adr r4, CFG_VA
    code.extend(_u16(0x2500))                        # movs r5, #0
    gain_loop = here()
    code.extend(_u32w(0xF85D, 0x0025))               # ldr.w r0, [sp, r5, lsl #2]
    code.extend(_u16(0x7801))                        # ldrb r1, [r0]
    code.extend(_u16(0x5D62))                        # ldrb r2, [r4, r5]
    code.extend(_u16(0x4351))                        # muls r1, r2, r1
    code.extend(_u16(0x3140))                        # adds r1, #64
    code.extend(_u32w(0xF3A1, 0x11C8))               # usat r1, #8, r1, asr #7
    code.extend(_u16(0x7001))                        # strb r1, [r0]
    code.extend(_u16(0x3501))                        # adds r5, #1
    code.extend(_u16(0x2D03))                        # cmp r5, #3
    code.extend(_u16(0xD100 | (((gain_loop - (here() + 4)) >> 1) & 0xFF)))
    code.extend(_u16(0xBD37))                        # pop {r0, r1, r2, r4, r5, pc}

    mat2_entry = here()

    # Helper 2: mat2_gam49_hook(r0=mat2_ptr, r1=hw_ch, r4=slot)
    code.extend(_u16(0x2C00))                        # cmp r4, #0
    code.extend(_bne_w(here(), VPH_SET_MAT2))         # bne.w 0xbe6e56 (EVF/other passthrough)
    code.extend(_u16(0xB5F3))                        # push {r0, r1, r4, r5, r6, r7, lr}
    code.extend(_adr_t1(6, here(), CFG_VA))           # adr r6, CFG_VA
    code.extend(_u32w(0xF2A0, 0x1428))               # subw r4, r0, #0x128 (&gam49[0])
    code.extend(_u16(0x2593))                        # movs r5, #147 (3 * 49 halfwords)
    gam_loop = here()
    code.extend(_u16(0x8821))                        # ldrh r1, [r4]
    code.extend(_u32w(0xF240, 0x4200))               # movw r2, #0x400
    code.extend(_u16(0x4291))                        # cmp r1, r2
    gam_skip_pos = len(code)
    code.extend(b'\x00\x00')                         # bge gam_skip (preserve v >= 1024)
    code.extend(_u16(0x1A52))                        # subs r2, r2, r1 (t = 1024 - v)
    code.extend(_u32w(0xF9B6, 0x3008))               # ldrsh.w r3, [r6, #8] (c2)
    code.extend(_u16(0x4353))                        # muls r3, r2
    code.extend(_u32w(0xF9B6, 0x7006))               # ldrsh.w r7, [r6, #6] (c1)
    code.extend(_u32w(0xEB07, 0x23A3))               # add.w r3, r7, r3, asr #10
    code.extend(_u16(0x4353))                        # muls r3, r2
    code.extend(_u32w(0xF9B6, 0x7004))               # ldrsh.w r7, [r6, #4] (c0)
    code.extend(_u32w(0xEB07, 0x23A3))               # add.w r3, r7, r3, asr #10 (p)
    code.extend(_u16(0x4351))                        # muls r1, r2 (v * t)
    code.extend(_u16(0x1289))                        # asrs r1, r1, #10
    code.extend(_u16(0x4359))                        # muls r1, r3
    code.extend(_u16(0x8823))                        # ldrh r3, [r4]
    code.extend(_u32w(0xEB03, 0x21A1))               # add.w r1, r3, r1, asr #10
    code.extend(_u32w(0xF381, 0x010A))               # usat r1, #10, r1
    code.extend(_u16(0x8021))                        # strh r1, [r4]
    gam_skip = here()
    struct.pack_into('<H', code, gam_skip_pos, 0xDA00 | (((gam_skip - (CAVE_VA + gam_skip_pos + 4)) >> 1) & 0xFF))
    code.extend(_u16(0x3402))                        # adds r4, #2
    code.extend(_u16(0x3D01))                        # subs r5, #1
    code.extend(_u16(0xD100 | (((gam_loop - (here() + 4)) >> 1) & 0xFF)))

    # Optional Matrix2 override when bit1 (FLAG_MAT2) of [r6, #3] is set
    code.extend(_u16(0x78F3))                        # ldrb r3, [r6, #3]
    code.extend(_u16(0x079B))                        # lsls r3, r3, #30 (bit 1 -> N flag)
    mat_done_pos = len(code)
    code.extend(b'\x00\x00')                         # bpl mat_done
    code.extend(_u16(0x360A))                        # adds r6, #10
    code.extend(_u16(0x9800))                        # ldr r0, [sp]
    code.extend(_u16(0x2210))                        # movs r2, #16
    mat_loop = here()
    code.extend(_u16(0x5A00 | (2 << 6) | (6 << 3) | 1))  # ldrh r1, [r6, r2]
    code.extend(_u16(0x5200 | (2 << 6) | (0 << 3) | 1))  # strh r1, [r0, r2]
    code.extend(_u16(0x3A02))                            # subs r2, #2
    code.extend(_u16(0xD500 | (((mat_loop - (here() + 4)) >> 1) & 0xFF)))  # bpl mat_loop
    mat_done = here()
    struct.pack_into('<H', code, mat_done_pos, 0xD500 | (((mat_done - (CAVE_VA + mat_done_pos + 4)) >> 1) & 0xFF))
    code.extend(_u32w(0xE8BD, 0x40F3))               # pop.w {r0, r1, r4, r5, r6, r7, lr}
    code.extend(_b_w(here(), VPH_SET_MAT2))          # b.w 0xbe6e56

    code_end = len(code)
    if CAVE_VA + code_end > CFG_VA:
        raise ValueError(f'Screen color hook code exceeds cave budget: {code_end} > {CFG_VA - CAVE_VA}')
    while CAVE_VA + len(code) < CFG_VA:
        code.extend(b'\x00\xbf')  # nop
    code.extend(cfg_bytes)
    assert len(code) == CAVE_SIZE
    return bytes(code), {
        'rgbgain_hook_va': CAVE_VA,
        'mat2_gam49_hook_va': mat2_entry,
        'cfg_va': CFG_VA,
        'code_bytes': code_end,
    }


def _hook_targets():
    probe, meta = assemble_cave(bytes(CFG_SIZE))
    code_prefix = probe[:CFG_VA - CAVE_VA]
    windows = []
    for file_off, orig_bl, kind in HOOK_SPECS:
        va = BASE + file_off
        target = meta['rgbgain_hook_va'] if kind == 'gain' else meta['mat2_gam49_hook_va']
        windows.append((file_off, orig_bl, _bl(va, target), kind))
    return code_prefix, tuple(windows)


def active(cp):
    """Validate CP 2.01 context and return True if screen color is installed, False if stock."""
    if len(cp) < CAVE_FILE + CAVE_SIZE:
        raise ValueError('A7C II 2.01 CP binary is truncated')
    for at, expected in CONTEXT:
        if cp[at:at + len(expected)] != expected:
            raise ValueError('A7C II 2.01 VPH color code differs at ' + hex(at))
    code_prefix, windows = _hook_targets()
    states = []
    for at, original, changed, _ in windows:
        current = cp[at:at + len(original)]
        if current not in (original, changed):
            raise ValueError('Screen color hook conflicts at ' + hex(at))
        states.append(current == changed)
    cave_current = cp[CAVE_FILE:CAVE_FILE + CAVE_SIZE]
    cave_is_stock = (cave_current == bytes(CAVE_SIZE))
    cave_is_active = (cave_current[:len(code_prefix)] == code_prefix)
    if cave_is_active:
        decode_config(cave_current[CFG_FILE - CAVE_FILE:])
    elif not cave_is_stock:
        raise ValueError('Screen color cave conflicts at ' + hex(CAVE_FILE))
    states.append(cave_is_active)
    if len(set(states)) != 1:
        raise ValueError('Incomplete screen color patch; preserve the previous transaction')
    return states[0]


def inspect(cp):
    """Return None when stock, or decoded hook and config details when installed."""
    if not active(cp):
        return None
    cfg = decode_config(cp[CFG_FILE:CFG_FILE + CFG_SIZE])
    cfg['cave_va'] = CAVE_VA
    cfg['cfg_va'] = CFG_VA
    cfg['hooks'] = [hex(BASE + spec[0]) for spec in HOOK_SPECS]
    return cfg


def plan(cp, config):
    """Apply or exactly revert LCD screen color adjustments without modifying BKIDs."""
    active(cp)
    norm = normalize(config)
    _, windows = _hook_targets()
    result = bytearray(cp)
    if norm is None:
        for at, original, _, _ in windows:
            result[at:at + len(original)] = original
        result[CAVE_FILE:CAVE_FILE + CAVE_SIZE] = bytes(CAVE_SIZE)
        return bytes(result)
    cave, _ = assemble_cave(encode_config(norm))
    for at, _, changed, _ in windows:
        result[at:at + len(changed)] = changed
    result[CAVE_FILE:CAVE_FILE + CAVE_SIZE] = cave
    return bytes(result)
