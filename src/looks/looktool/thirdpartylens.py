"""Optional A7C II 2.01 third-party E-mount lens AF-C async capability unlock.

Sony ILCE-7CM2 2.01 classifies third-party E-mount lenses (0xC000..0xFFFE,
excluding *FFF) via ``0xa98fe8`` / ``0xa9902a`` (Z-flag). When Z == 1:
1. ``0x404de0`` checks each lens-declared command in ``cmd 0x01`` against the
   read-only 32-byte ``z_mask`` at VA ``0x404e68`` (raw ``0x2fce68``), which
   blocks the 11 AF-C async drive/telemetry commands (``0x41..0x4a, 0x5f``).
2. ``0xa99352`` zeroes the ``cmd 0x3d`` AF-C capability bytes ``P[0x160]``
   (0x7FFF -> 0xFFFF focus target clamp), ``P[0x162]`` (extended ``cmd 0x43``
   word), and ``P[0x176..0x177]`` (``cmd 0x5f`` max async drive frequency).

This optional patch edits only 10 bytes in ``cpapp-b.bin``:
- ``z_mask[8..11]`` (4 bytes pure data): unlocks ``0x41..0x4a, 0x5f`` while
  preserving ``cbz r2`` so lenses that do not advertise a command in
  ``cmd 0x01`` still fall back cleanly.
- ``0xa99352`` (6 bytes Thumb-2): keeps ``P[0x160]``, ``P[0x162]``, and
  ``P[0x176..0x177]`` intact while continuing to zero ``P[0x161]`` and
  ``P[0x163..0x175]`` (including ``P[0x16b]``).

Global Z-flag, real LensModelID/EXIF, Sony native lenses (Z == 0), DividedInfo
parsers, IBIS/OIS sync, focus breathing, high-speed aperture, and 19-point
distortion remain untouched. Disabling restores the original 10 bytes exactly.
Offline disassembly and Thumb-2 emulation are verified; physical lens
acceptance remains pending per-lens testing.
"""

Z_MASK_OFFSET = 0x2fce70  # VA 0x404e70: z_mask[8..11] (cmds 0x41..0x60)

WINDOWS = (
    # P2a: z_mask[8..11] data-only mask for AF-C async commands 0x41..0x4a, 0x5f.
    (Z_MASK_OFFSET, bytes.fromhex('000c0000'), bytes.fromhex('ff0f0040')),
    # P2b: cmd 0x3d sanitizer 0xa99352: preserve P[0x160], P[0x162], P[0x176..0x177].
    (0x99136a, bytes.fromhex('9970'), bytes.fromhex('00bf')),  # strb r1,[r3,#2] -> nop
    (0x99136e, bytes.fromhex('1971'), bytes.fromhex('00bf')),  # strb r1,[r3,#4] -> nop
    (0x99138a, bytes.fromhex('1621'), bytes.fromhex('1321')),  # movs r1,#0x16 -> movs r1,#0x13
)

# Guard bytes around 0x404e26..0x404e88 (command filter + z_mask) and 0xa99352..0xa99392.
CONTEXT = (
    (0x2fce26, bytes.fromhex('94f200f12a68c6f3c4010a445278224010b192b10ba00be0')),
    (0x2fce68, bytes.fromhex('ffffffffffffffff')),
    (0x2fce74, bytes.fromhex('0000000000000000000000000000000000000000')),
    (0x991352, bytes.fromhex('80b56f46024690f822c00021034612f821ef03f8251fd970')),
    (0x99136c, bytes.fromhex('5970')),
    (0x991370, bytes.fromhex('d17091704eea0c2c40f6014101ea0c011170090a80f82210581d')),
    (0x99138c, bytes.fromhex('85f7b8e480bd')),
)


def active(cp):
    for at, expected in CONTEXT:
        if cp[at:at + len(expected)] != expected:
            raise ValueError('A7C II 2.01 third-party lens AF-C region differs at ' + hex(at))
    states = []
    for at, original, changed in WINDOWS:
        current = cp[at:at + len(original)]
        if current not in (original, changed):
            raise ValueError('Third-party lens AF-C region conflicts at ' + hex(at))
        states.append(current == changed)
    if len(set(states)) != 1:
        raise ValueError('Incomplete third-party lens AF-C change; preserve the previous transaction')
    return states[0]


def plan(cp, enabled=True):
    """Keep file size, Sony lens behavior, LensModelID, and non-AF-C gates intact."""
    active(cp)
    result = bytearray(cp)
    for at, original, changed in WINDOWS:
        result[at:at + len(original)] = changed if enabled else original
    return bytes(result)
