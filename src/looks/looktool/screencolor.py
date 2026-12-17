"""Optional C2 2.01 CP rear-LCD core color adjustment; never writes calibration BKIDs.

Adjusts LCD (`slot == 0`) output only across the verified VPH_PNL hardware stages:
- RGB Gain (Color Temp A-B / Tint G-M) at 0xf42a7328 via getter 0xbcec16 callers;
  the same hook controls the Matrix2 through bit (0xf42a7340 bit 31)
- 3x3 Color Matrix #2 (Saturation / Custom Matrix) at 0xf42a7340..0xf42a7350
- 3x49-Node 11-bit RGB Gamma LUT (Gamma curve) at 0xf42a7400 / 0x7480 / 0x7c00

When disabled or restored to None/'stock', all five native call sites and the
176-byte .text tail cave (0xC2F3E0..0xC2F490) return bit-for-bit to stock bytes.
"""

from __future__ import annotations

import math
import numbers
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
VPH_SET_MAT2_THROUGH = 0xBE74EE   # (through, hw_ch) -> 0xf42a7340 bit 31
VPH_SLOT_CH_TABLE_VA = 0x01A7E808  # uint32_t hw_ch[slot]

# Flag bits stored in cfg[3] with upper nibble 0xA0 signature
FLAG_MAGIC = 0xA0
# Bit 0 is passed unmasked to VPH_SET_MAT2_THROUGH, which uses only that bit.
# Sony's LCD modes run with Matrix2 in "through" (bypass): their stored
# coefficients are diag(0x1000, 0x1000, 0x100), i.e. (0, 0, 256) in the 10-bit
# registers, which no RGB panel could display with the stage active.
FLAG_MAT2_THROUGH = 0x01
FLAG_MAT2 = 0x02
FLAG_GAMMA = 0x04
FLAG_GAIN = 0x08

# Hardware row and column order of Matrix2 is G, B, R. Sony's own RGB->YCbCr
# coefficients for the EVF (BKID 0x0066002c: 150, 29, 77 / ...) prove it.
MAT2_HW_ORDER = (1, 2, 0)

IDENTITY_Q8 = (256, 0, 0, 0, 256, 0, 0, 0, 256)

# Factory LCD (slot=0) 49-node Gamma LUT from BKID 0x00660008. Inputs: 0..256 in steps
# of 16, then steps of 32 up to 1280; node 40 is 1024, so the stock curve is close to linear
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


CONTRAST_PER_STEP = 0.06   # S-curve strength k per contrast step (monotonic for |k| < 1)


def _tone_target(u, alpha, contrast_k):
    g = math.pow(u, alpha) if u > 0.0 else 0.0
    return g + contrast_k * g * (1.0 - g) * (2.0 * g - 1.0)


def fit_tone_poly(alpha=1.0, contrast=0.0):
    """Fit signed Q10 (c0, c1, c2) for a relative gamma exponent and a mid-tone S-curve.

    The camera evaluates v' = v + v*t*(c0 + c1*t + c2*t^2) with t = 1 - v, so
    black and the 1024 white knot stay fixed. Contrast k*g*(1-g)*(2g-1) is
    exactly representable on a linear segment; gamma is least-squares fitted.
    """
    alpha = float(alpha)
    contrast = float(contrast)
    if not (0.65 <= alpha <= 1.40):
        raise ValueError('Gamma relative exponent must be within [0.65, 1.40]')
    if not (-5.0 <= contrast <= 5.0):
        raise ValueError('contrast must be within [-5.0, +5.0]')
    k = CONTRAST_PER_STEP * contrast
    if abs(alpha - 1.0) < 1e-4 and abs(k) < 1e-9:
        return (0, 0, 0)
    return _fit_poly(lambda v: _tone_target(v / 1024.0, alpha, k))


def _fit_poly(target):
    """Least-squares Q10 coefficients for target(v) (0..1) over the factory knots v."""
    ata = [[0.0, 0.0, 0.0] for _ in range(3)]
    atb = [0.0, 0.0, 0.0]
    for v in FACTORY_GAMMA49[:41]:
        u = v / 1024.0
        t = 1.0 - u
        row = (u * t, u * t * t, u * t * t * t)
        y = target(v) - u
        for r in range(3):
            atb[r] += row[r] * y
            for c in range(3):
                ata[r][c] += row[r] * row[c]
    coeffs = tuple(int(round(x * 1024.0)) for x in _solve_linear_3x3(ata, atb))
    for c in coeffs:
        if not (-16384 <= c <= 16383):
            raise ValueError('Gamma polynomial coefficient overflows Q10 signed range')
    # Checked on every 10-bit input, not only on the factory knots.
    return _checked_poly(coeffs)


def fit_gamma_poly(alpha):
    """Fit signed Q10 coefficients (c0, c1, c2) so v' ~= v^alpha over Sony Gamma49 knots."""
    return fit_tone_poly(alpha, 0.0)


def _eval_tone(coeffs, v):
    c0, c1, c2 = coeffs
    t = 1024 - v
    p = c0 + ((t * (c1 + ((t * c2) >> 10))) >> 10)
    return v + ((((v * t) >> 10) * p) >> 10)


def eval_gamma_curve(coeffs, base_curve=FACTORY_GAMMA49):
    """Evaluate exact fixed-point ARM Thumb-2 arithmetic in Python."""
    return tuple(v if v >= 1024 else max(0, min(1023, _eval_tone(coeffs, v))) for v in base_curve)


def add_contrast(poly, contrast):
    """Apply a mid-tone contrast step on top of an existing tone polynomial.

    A cubic cannot follow every extreme combination; the step is then reduced
    until the curve is valid instead of being rejected.
    """
    for scale in (1.0, 0.8, 0.6, 0.4, 0.2):
        k = CONTRAST_PER_STEP * contrast * scale
        try:
            return _fit_poly(lambda v: _tone_target(_eval_tone(poly, v) / 1024.0, 1.0, k))
        except ValueError:
            continue
    return tuple(poly)


def change_gamma(poly, ratio):
    """Multiply the gamma of a tone polynomial by ratio and keep its contrast.

    Reduced like add_contrast() where the cubic cannot follow.
    """
    for scale in (1.0, 0.8, 0.6, 0.4, 0.2):
        power = ratio ** scale
        try:
            return _fit_poly(lambda v: (max(0, _eval_tone(poly, v)) / 1024.0) ** power)
        except ValueError:
            continue
    return tuple(poly)


def tone_exponent(poly):
    """Relative gamma exponent of a tone polynomial, read where it crosses half scale.

    The contrast S-curve is zero there, so this recovers the gamma alone.
    """
    if tuple(poly) == (0, 0, 0):
        return 1.0
    v = next((x for x in range(1, 1024) if _eval_tone(poly, x) >= 512), 1023)
    low, high = _eval_tone(poly, v - 1), _eval_tone(poly, v)
    v -= (high - 512) / (high - low) if high > low else 0.0
    return max(0.5, min(1.6, math.log(0.5) / math.log(v / 1024.0)))


LUMA709 = (0.2126, 0.7152, 0.0722)
# Linear sRGB (D65) <- XYZ. The rear panel is treated as an sRGB-primaried
# display; only the white-point ratio between two chromaticities is used.
XYZ_TO_SRGB = (
    (3.2404542, -1.5371385, -0.4985314),
    (-0.9692660, 1.8760108, 0.0415560),
    (0.0556434, -0.2040259, 1.0572252),
)
D65_MIRED = 1e6 / 6504.0
MIRED_PER_STEP = 5.0      # one A-B step = 5 mired along the daylight locus
DUV_PER_STEP = 0.002      # one G-M step = 0.002 Duv off the locus (M = negative Duv)
WB_LIMIT = 10.0           # A-B and G-M range in steps
# The VPH gains multiply gamma-encoded codes, not linear light. A linear white
# point ratio w therefore needs the code gain w ** (1 / panel gamma). The gain
# comes before Gamma49, so a tone curve changes the gamma it has to undo.
PANEL_GAMMA = 2.6


def _daylight_uv(mired):
    """CIE 1960 uv of the CIE daylight locus (valid 4000 K .. 25000 K)."""
    t = 1e6 / mired
    if not (4000.0 <= t <= 25000.0):
        raise ValueError('White point outside the daylight locus range')
    if t <= 7000.0:
        x = -4.6070e9 / t ** 3 + 2.9678e6 / t ** 2 + 0.09911e3 / t + 0.244063
    else:
        x = -2.0064e9 / t ** 3 + 1.9018e6 / t ** 2 + 0.24748e3 / t + 0.237040
    y = -3.000 * x * x + 2.870 * x - 0.275
    d = -2.0 * x + 12.0 * y + 3.0
    return 4.0 * x / d, 6.0 * y / d


def _uv_to_linear_rgb(u, v):
    x = 3.0 * u / (2.0 * u - 8.0 * v + 4.0)
    y = 2.0 * v / (2.0 * u - 8.0 * v + 4.0)
    xyz = (x / y, 1.0, (1.0 - x - y) / y)
    return tuple(sum(XYZ_TO_SRGB[r][c] * xyz[c] for c in range(3)) for r in range(3))


def white_point_gains(temp_ab, tint_gm, tone=1.0):
    """Return (r, g, b) code-value gains that move D65 to the requested white.

    A (positive temp_ab) lowers the correlated colour temperature by
    MIRED_PER_STEP per step; M (positive tint_gm) moves below the locus.
    Gains are normalized so the strongest channel stays at unity: the panel
    keeps its highlight headroom and never clips a channel to shift white.
    tone is the relative gamma exponent of the tone curve behind the gains.
    """
    temp_ab = float(temp_ab)
    tint_gm = float(tint_gm)
    if abs(temp_ab) < 1e-9 and abs(tint_gm) < 1e-9:
        return 1.0, 1.0, 1.0
    mired = D65_MIRED + MIRED_PER_STEP * temp_ab
    u, v = _daylight_uv(mired)
    # Unit normal to the locus in uv, pointing towards green (positive Duv).
    du, dv = (a - b for a, b in zip(_daylight_uv(mired + 0.5), _daylight_uv(mired - 0.5)))
    norm = math.hypot(du, dv)
    nu, nv = -dv / norm, du / norm
    if nv < 0.0:
        nu, nv = -nu, -nv
    duv = -DUV_PER_STEP * tint_gm
    target = _uv_to_linear_rgb(u + nu * duv, v + nv * duv)
    ref = _uv_to_linear_rgb(*_daylight_uv(D65_MIRED))
    ratio = [t / r for t, r in zip(target, ref)]
    top = max(ratio)
    return tuple((c / top) ** (1.0 / (PANEL_GAMMA * tone)) for c in ratio)


def _q8_matrix(rows):
    mat = []
    for r, row in enumerate(rows):
        q = [int(round(v * 256.0)) for v in row]
        q[r] += 256 - sum(q)  # white stays exactly white
        mat.extend(q)
    for val in mat:
        if not (-512 <= val <= 511):
            raise ValueError('Matrix2 entry out of 10-bit signed range [-512, 511]')
    return tuple(mat)


def _matmul(a, b):
    return tuple(tuple(sum(a[r][k] * b[k][c] for k in range(3)) for c in range(3)) for r in range(3))


def compose_matrix(outer, inner):
    """Q8 product outer * inner with exact row sums, limited to the register range."""
    rows = _matmul([outer[i:i + 3] for i in (0, 3, 6)], [inner[i:i + 3] for i in (0, 3, 6)])
    result = []
    for r, row in enumerate(rows):
        q = [int(round(v / 256.0)) for v in row]
        q[r] += int(round(sum(row) / 256.0)) - sum(q)
        result.extend(max(-512, min(511, v)) for v in q)
    return tuple(result)


def _saturation_rows(saturation):
    s = 1.0 + 0.06 * float(saturation)
    return tuple(tuple((s if c == r else 0.0) + (1.0 - s) * LUMA709[c] for c in range(3)) for r in range(3))


def _hue_rows(degrees):
    """Rotate chroma around the Rec.709 luma axis; luma and white are preserved."""
    a = math.radians(float(degrees))
    cs, sn = math.cos(a), math.sin(a)
    wr, wg, wb = LUMA709
    return (
        (wr + cs * (1 - wr) - sn * wr, wg - cs * wg - sn * wg, wb - cs * wb + sn * (1 - wb)),
        (wr - cs * wr + sn * 0.143, wg + cs * (1 - wg) + sn * 0.140, wb - cs * wb - sn * 0.283),
        (wr - cs * wr - sn * (1 - wr), wg - cs * wg + sn * wg, wb + cs * (1 - wb) + sn * wb),
    )


def color_matrix(saturation=0.0, hue=0.0):
    """Q8 Matrix2 for saturation followed by a hue rotation (row sums == 256)."""
    return _q8_matrix(_matmul(_hue_rows(hue), _saturation_rows(saturation)))


def saturation_matrix(saturation):
    """Compute Rec.709 Q8 saturation matrix with exact row sums == 256."""
    return color_matrix(saturation, 0.0)


def _s10_to_u10(v):
    if not (-512 <= v <= 511):
        raise ValueError('Matrix2 value must be in [-512, 511]: ' + str(v))
    return v & 0x3FF


def _u10_to_s10(v):
    v &= 0x3FF
    return v - 1024 if v >= 512 else v


def matrix_to_hw(mat):
    """Reorder a row-major RGB matrix into the G, B, R register order."""
    return tuple(mat[3 * r + c] for r in MAT2_HW_ORDER for c in MAT2_HW_ORDER)


def matrix_from_hw(mat):
    """Inverse of matrix_to_hw."""
    out = [0] * 9
    for i, r in enumerate(MAT2_HW_ORDER):
        for j, c in enumerate(MAT2_HW_ORDER):
            out[3 * r + c] = mat[3 * i + j]
    return tuple(out)


def _real(value, name):
    if isinstance(value, bool) or not isinstance(value, numbers.Real):
        raise ValueError(f'{name} must be a number: {value!r}')
    try:
        return float(value)
    except OverflowError:
        raise ValueError(f'{name} is out of range') from None


def _ints(value, count, low, high, message):
    """Return a tuple of whole numbers; reject text, booleans and fractions."""
    if not isinstance(value, (list, tuple)) or len(value) != count:
        raise ValueError(message)
    if any(isinstance(x, bool) or not isinstance(x, numbers.Real) or not (low <= x <= high) or x != int(x) for x in value):
        raise ValueError(message)
    return tuple(int(x) for x in value)


def _flag(config, name):
    value = config.get(name)
    if value is not None and not isinstance(value, bool):
        raise ValueError(f'{name} must be true or false: {value!r}')
    return value


def _checked_poly(value):
    """Validate Q10 tone coefficients, including range and monotonicity.

    The static hook stores its result without saturation, so every input below
    the 1024 white knot must stay inside 0..1023.
    """
    poly = _ints(value, 3, -16384, 16383, 'gamma_poly_q10 must be 3 signed ints in [-16384, 16383]')
    if poly != (0, 0, 0):
        dense = [_eval_tone(poly, v) for v in range(1024)]
        if min(dense) < 0 or max(dense) > 1023 or any(b < a for a, b in zip(dense, dense[1:])):
            raise ValueError('Tone curve leaves 0..1023 or becomes non-monotonic')
    return poly


CONFIG_KEYS = frozenset((
    'enabled', 'normalized', 'in_camera_menu', 'temp_ab', 'tint_gm', 'saturation', 'hue',
    'contrast', 'gamma', 'rgb_gain_q7', 'gamma_poly_q10', 'matrix2_q8', 'gain_en', 'gamma_en', 'mat2_en',
))


def _parse_gamma(value):
    """Return (name, relative exponent) for a preset key or a numeric exponent."""
    if value is None or value == '' or value == 'stock':
        return 'stock', 1.0
    if isinstance(value, str):
        key = value.strip().lower()
        if not key:
            return 'stock', 1.0
        if key in GAMMA_PRESETS:
            return key, GAMMA_PRESETS[key]
        try:
            value = float(key)
        except ValueError:
            raise ValueError('Unsupported gamma setting: ' + repr(value)) from None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        alpha = _real(value, 'gamma')
        if abs(alpha - 1.0) < 1e-4:
            return 'stock', 1.0
        if not (0.65 <= alpha <= 1.40):
            raise ValueError('Gamma relative exponent must be within [0.65, 1.40]')
        return f'custom_{alpha:.3f}', alpha
    raise ValueError('Unsupported gamma setting: ' + repr(value))


def _bounded(config, name, low, high):
    value = config.get(name)
    value = 0.0 if value is None else _real(value, name)
    if not math.isfinite(value) or not (low <= value <= high):
        raise ValueError(f'{name} must be within [{low:+.1f}, {high:+.1f}]')
    return value


def normalize(config):
    """Validate and normalize screen color options; return None when disabled/neutral.

    White balance (temp_ab / tint_gm) and the optional per-channel trim
    (rgb_gain_q7, [B, G, R] with 128 = unity) multiply. Saturation and hue
    form Matrix2; gamma and contrast form the Gamma49 tone polynomial.
    Explicit matrix2_q8 is row-major in R, G, B order.
    """
    if config is None or config is False:
        return None
    if not isinstance(config, dict):
        raise ValueError('screen_color must be a mapping or None')
    unknown = sorted(str(key) for key in config if key not in CONFIG_KEYS)
    if unknown:
        raise ValueError('Unknown screen color option: ' + ', '.join(unknown))
    menu = _flag(config, 'in_camera_menu')
    if _flag(config, 'enabled') is False:
        return None
    if _flag(config, 'normalized'):
        return _renormalize(config)

    temp_ab = _bounded(config, 'temp_ab', -WB_LIMIT, WB_LIMIT)
    tint_gm = _bounded(config, 'tint_gm', -WB_LIMIT, WB_LIMIT)
    saturation = _bounded(config, 'saturation', -5.0, 5.0)
    hue = _bounded(config, 'hue', -15.0, 15.0)
    contrast = _bounded(config, 'contrast', -5.0, 5.0)

    trim = (128, 128, 128)
    if config.get('rgb_gain_q7') is not None:
        trim = _ints(config['rgb_gain_q7'], 3, 32, 240, 'rgb_gain_q7 must be 3 ints [B, G, R] in [32, 240]')
    if config.get('gamma_poly_q10') is not None:
        if contrast or config.get('gamma') not in (None, '', 'stock'):
            raise ValueError('gamma_poly_q10 replaces gamma and contrast; do not combine them')
        poly = _checked_poly(config['gamma_poly_q10'])
        gamma_name = 'custom_poly'
    else:
        gamma_name, alpha = _parse_gamma(config.get('gamma', 'stock'))
        poly = fit_tone_poly(alpha, contrast)

    wr, wg, wb = white_point_gains(temp_ab, tint_gm, tone_exponent(poly))
    b_q7, g_q7, r_q7 = (max(32, min(240, int(round(t * w)))) for t, w in zip(trim, (wb, wg, wr)))

    if config.get('matrix2_q8') is not None:
        if saturation or hue:
            raise ValueError('matrix2_q8 replaces saturation and hue; do not combine them')
        mat2 = _ints(config['matrix2_q8'], 9, -512, 511, 'matrix2_q8 must be 9 signed ints in [-512, 511]')
    else:
        mat2 = color_matrix(saturation, hue)

    gain_en = (b_q7, g_q7, r_q7) != (128, 128, 128)
    gamma_en = poly != (0, 0, 0)
    mat2_en = mat2 != IDENTITY_Q8
    in_camera_menu = bool(menu)

    if not (gain_en or gamma_en or mat2_en or in_camera_menu):
        return None

    return {
        'normalized': True,
        'temp_ab': temp_ab,
        'tint_gm': tint_gm,
        'saturation': saturation,
        'hue': hue,
        'contrast': contrast,
        'gamma': gamma_name,
        'rgb_gain_q7': (b_q7, g_q7, r_q7),
        'gamma_poly_q10': poly,
        'matrix2_q8': mat2,
        'gain_en': gain_en,
        'gamma_en': gamma_en,
        'mat2_en': mat2_en,
        'in_camera_menu': in_camera_menu,
    }


def _renormalize(norm):
    """Validate an already normalized mapping and return it unchanged.

    Its rgb_gain_q7 already includes the white point; normalizing it as a
    user trim again would apply temp_ab / tint_gm twice.
    """
    for key in ('rgb_gain_q7', 'gamma_poly_q10', 'matrix2_q8'):
        if key not in norm:
            raise ValueError('Normalized screen color config is missing required field: ' + key)
    gains = _ints(norm['rgb_gain_q7'], 3, 32, 240, 'rgb_gain_q7 must be 3 ints [B, G, R] in [32, 240]')
    poly = _checked_poly(norm['gamma_poly_q10'])
    mat2 = _ints(norm['matrix2_q8'], 9, -512, 511, 'matrix2_q8 must be 9 signed ints in [-512, 511]')
    result = dict(norm, rgb_gain_q7=gains, gamma_poly_q10=poly, matrix2_q8=mat2,
                  gain_en=gains != (128, 128, 128), gamma_en=poly != (0, 0, 0),
                  mat2_en=mat2 != IDENTITY_Q8, in_camera_menu=bool(norm.get('in_camera_menu')))
    if not (result['gain_en'] or result['gamma_en'] or result['mat2_en'] or result['in_camera_menu']):
        return None
    return result


def encode_config(norm):
    """Pack canonical config into the 28-byte block placed at CFG_VA."""
    b_q7, g_q7, r_q7 = norm['rgb_gain_q7']
    c0, c1, c2 = norm['gamma_poly_q10']
    flags = (
        FLAG_MAGIC
        | (FLAG_MAT2 if norm['mat2_en'] else FLAG_MAT2_THROUGH)
        | (FLAG_GAMMA if norm['gamma_en'] else 0)
        | (FLAG_GAIN if norm['gain_en'] else 0)
    )
    mat2_u10 = [_s10_to_u10(v) for v in matrix_to_hw(norm['matrix2_q8'])]
    return struct.pack('<3BB3h9H', b_q7, g_q7, r_q7, flags, c0, c1, c2, *mat2_u10)


def decode_config(raw):
    """Decode and validate the 28-byte config block."""
    if len(raw) != CFG_SIZE:
        raise ValueError('Unexpected screen color config size')
    vals = struct.unpack('<3BB3h9H', raw)
    b_q7, g_q7, r_q7, flags = vals[:4]
    if (flags & 0xF0) != FLAG_MAGIC or bool(flags & FLAG_MAT2) == bool(flags & FLAG_MAT2_THROUGH):
        raise ValueError('Invalid screen color config signature')
    poly = vals[4:7]
    mat2 = matrix_from_hw([_u10_to_s10(v) for v in vals[7:16]])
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

    # Helper 1: rgbgain_hook(out_b, out_g, out_r, slot) @ 0xC2F3E0
    code.extend(_u16(0x2B00))                        # cmp r3, #0
    code.extend(_bne_w(here(), VPH_GET_RGB_GAIN))     # bne.w 0xbcec16 (EVF/other passthrough)
    code.extend(_u16(0xB537))                        # push {r0, r1, r2, r4, r5, lr}
    code.extend(_bl(here(), VPH_GET_RGB_GAIN))        # bl 0xbcec16
    code.extend(_adr_t1(4, here(), CFG_VA))           # adr r4, CFG_VA
    code.extend(_u16(0x2502))                        # movs r5, #2
    gain_loop = here()
    code.extend(_u32w(0xF85D, 0x0025))               # ldr.w r0, [sp, r5, lsl #2]
    code.extend(_u16(0x7801))                        # ldrb r1, [r0]
    code.extend(_u16(0x5D62))                        # ldrb r2, [r4, r5]
    code.extend(_u16(0x4351))                        # muls r1, r2, r1
    code.extend(_u16(0x3140))                        # adds r1, #64
    code.extend(_u32w(0xF3A1, 0x11C8))               # usat r1, #8, r1, asr #7
    code.extend(_u16(0x7001))                        # strb r1, [r0]
    code.extend(_u16(0x3D01))                        # subs r5, #1
    code.extend(_u16(0xD500 | (((gain_loop - (here() + 4)) >> 1) & 0xFF)))  # bpl gain_loop
    # Every display-mode set restores Sony's Matrix2 through bit and then reaches
    # this hook (0xbe1f36 -> 0xbe2006), so the bit is (re)asserted here.
    lit_pos = len(code)
    code.extend(b'\x00\x00')                         # ldr r1, =VPH_SLOT_CH_TABLE_VA
    code.extend(_u16(0x6809))                        # ldr r1, [r1] (hw_ch of slot 0)
    code.extend(_u16(0x2902))                        # cmp r1, #2 (table 0x011d6878 only has ch 0..1)
    skip_through_pos = len(code)
    code.extend(b'\x00\x00')                         # bhs skip_through
    code.extend(_u16(0x78E0))                        # ldrb r0, [r4, #3] (bit 0 = through)
    code.extend(_bl(here(), VPH_SET_MAT2_THROUGH))   # bl 0xbe74ee
    skip_through = here()
    struct.pack_into('<H', code, skip_through_pos, 0xD200 | (((skip_through - (CAVE_VA + skip_through_pos + 4)) >> 1) & 0xFF))
    code.extend(_u16(0xBD37))                        # pop {r0, r1, r2, r4, r5, pc}

    mat2_entry = here()

    # Helper 2: mat2_gam49_hook(r0=mat2_ptr, r1=hw_ch, r4=slot)
    code.extend(_u16(0x2C00))                        # cmp r4, #0
    code.extend(_bne_w(here(), VPH_SET_MAT2))         # bne.w 0xbe6e56 (EVF/other passthrough)
    code.extend(_u16(0xB5F3))                        # push {r0, r1, r4, r5, r6, r7, lr}
    code.extend(_adr_t1(6, here(), CFG_VA))           # adr r6, CFG_VA
    code.extend(_u32w(0xF2A0, 0x1428))               # subw r4, r0, #0x128 (&gam49[0])
    code.extend(_u16(0x2593))                        # movs r5, #147 (3 * 49 halfwords)
    code.extend(_u32w(0xF240, 0x4000))               # movw r0, #0x400
    gam_loop = here()
    code.extend(_u16(0x8821))                        # ldrh r1, [r4]
    code.extend(_u16(0x1A42))                        # subs r2, r0, r1 (t = 1024 - v)
    gam_skip_pos = len(code)
    code.extend(b'\x00\x00')                         # ble gam_skip (preserve v >= 1024)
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
    code.extend(_u16(0x8021))                        # strh r1, [r4] (0..1023, see _checked_poly)
    gam_skip = here()
    struct.pack_into('<H', code, gam_skip_pos, 0xDD00 | (((gam_skip - (CAVE_VA + gam_skip_pos + 4)) >> 1) & 0xFF))
    code.extend(_u16(0x3402))                        # adds r4, #2
    code.extend(_u16(0x3D01))                        # subs r5, #1
    code.extend(_u16(0xD100 | (((gam_loop - (here() + 4)) >> 1) & 0xFF)))

    # Matrix2 always comes from the config (identity when unused): Sony's LCD
    # coefficients are only valid while the stage is in through mode.
    # After gam_loop, r4 == mat2_ptr - 2; copy 9 halfwords at offsets 18, 16, ..., 2.
    code.extend(_u16(0x3608))                        # adds r6, #8 (&cfg.matrix2 - 2)
    code.extend(_u16(0x2212))                        # movs r2, #18
    mat_loop = here()
    code.extend(_u16(0x5A00 | (2 << 6) | (6 << 3) | 1))  # ldrh r1, [r6, r2]
    code.extend(_u16(0x5200 | (2 << 6) | (4 << 3) | 1))  # strh r1, [r4, r2]
    code.extend(_u16(0x3A02))                            # subs r2, #2
    code.extend(_u16(0xD100 | (((mat_loop - (here() + 4)) >> 1) & 0xFF)))  # bne mat_loop
    code.extend(_u32w(0xE8BD, 0x40F3))               # pop.w {r0, r1, r4, r5, r6, r7, lr}
    code.extend(_b_w(here(), VPH_SET_MAT2))          # b.w 0xbe6e56

    code_end = len(code)
    literal_va = CFG_VA - 4
    if CAVE_VA + code_end > literal_va:
        raise ValueError(f'Screen color hook code exceeds cave budget: {code_end} > {literal_va - CAVE_VA}')
    while CAVE_VA + len(code) < literal_va:
        code.extend(b'\x00\xbf')  # nop
    code.extend(struct.pack('<I', VPH_SLOT_CH_TABLE_VA))
    code[lit_pos:lit_pos + 2] = _u16(0x4900 | ((literal_va - ((CAVE_VA + lit_pos + 4) & ~3)) >> 2))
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
