"""Optional A7C II 2.01 third-party E-mount lens AF-C async command unlock.

Sony ILCE-7CM2 2.01 classifies third-party E-mount lenses (0xC000..0xFFFE,
excluding *FFF) via ``0xa98fe8`` / ``0xa9902a`` (Z-flag). When Z == 1,
``0x404de0`` checks each lens-declared command in ``cmd 0x01`` against the
read-only 32-byte ``z_mask`` at VA ``0x404e68`` (raw ``0x2fce68``), which
blocks the 11 AF-C async drive/telemetry commands (``0x41..0x4a, 0x5f``).

This optional change edits 4 data bytes, ``z_mask[8..11]``, and no code. It
unlocks ``0x41..0x4a, 0x5f`` while preserving ``cbz r2`` at ``0x404e38``, so a
lens that does not advertise a command in ``cmd 0x01`` still falls back to the
original synchronous path.

The ``cmd 0x3d`` capability sanitizer at ``0xa99352`` is left exactly as Sony
ships it and is required to be unchanged. An earlier experimental revision
also edited three instructions there; those bytes stay in the factory recovery
layout (``RETIRED_FACTORY_WINDOWS``) so a body that ran that revision is still
restored, and this module refuses to plan over them.

Global Z-flag, real LensModelID/EXIF, Sony native lenses (Z == 0), DividedInfo
parsers, IBIS/OIS sync, focus breathing, high-speed aperture, and 19-point
distortion remain untouched. Disabling restores the original 4 bytes exactly.
Offline disassembly and Thumb-2 emulation are verified; physical lens
acceptance remains pending per-lens testing.
"""

Z_MASK_OFFSET = 0x2fce70  # VA 0x404e70: z_mask[8..11] (cmds 0x41..0x60)

WINDOWS = (
    # z_mask[8..11] data-only mask for AF-C async commands 0x41..0x4a, 0x5f.
    (Z_MASK_OFFSET, bytes.fromhex('000c0000'), bytes.fromhex('ff0f0040')),
)

# Stock cmd 0x3d sanitizer 0xa99352..0xa99392 (raw 0x991352), required unchanged.
SANITIZER_OFFSET = 0x991352
SANITIZER = bytes.fromhex(
    '80b56f46024690f822c00021034612f821ef03f8251fd970'
    '9970' '5970' '1971'
    'd17091704eea0c2c40f6014101ea0c011170090a80f82210581d'
    '1621' '85f7b8e480bd')

# Instruction windows written only by the withdrawn 10-byte revision. Kept for
# factory recovery coverage; never written by this module.
RETIRED_FACTORY_WINDOWS = ((0x99136a, 2), (0x99136e, 2), (0x99138a, 2))

# Guard bytes around 0x404e26..0x404e88 (command filter + z_mask) and the sanitizer.
CONTEXT = (
    (0x2fce26, bytes.fromhex('94f200f12a68c6f3c4010a445278224010b192b10ba00be0')),
    (0x2fce68, bytes.fromhex('ffffffffffffffff')),
    (0x2fce74, bytes.fromhex('0000000000000000000000000000000000000000')),
    (SANITIZER_OFFSET, SANITIZER),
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
    """Keep file size, code, Sony lens behavior, LensModelID, and non-AF-C gates intact."""
    active(cp)
    result = bytearray(cp)
    for at, original, changed in WINDOWS:
        result[at:at + len(original)] = changed if enabled else original
    return bytes(result)
