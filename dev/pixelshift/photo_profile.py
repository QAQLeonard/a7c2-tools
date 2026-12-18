"""Opt-in A7C II Pixel Shift composition for privately held AP/CP components.

Work on the existing 2.01-derived layout only. No device access or settings
writes. The 4.28-style factors are experimental controller units, not a body
calibration. See docs/en/pixel-shift.md for the limits of the replay.
"""
from dataclasses import dataclass
from functools import lru_cache
from io import BytesIO
import struct


@dataclass(frozen=True)
class Edit:
    offset: int
    original: bytes
    replacement: bytes


class Conflict(ValueError):
    """A component is unrecognized or another feature owns the site."""


def _state(image, edits, name):
    states = set()
    end = 0
    for edit in sorted(edits, key=lambda item: item.offset):
        at = edit.offset
        if at < end or not edit.original or len(edit.original) != len(edit.replacement):
            raise Conflict(f'{name} invalid edit range at {at:#x}')
        end = at + len(edit.original)
        current = image[at:end]
        if current not in (edit.original, edit.replacement):
            raise Conflict(f'{name} unexpected content at {at:#x}')
        states.add(current == edit.replacement)
    if len(states) != 1:
        raise Conflict(f'{name} incomplete Pixel Shift configuration')
    return states.pop()


def _apply(image, edits, enabled):
    result = bytearray(image)
    for edit in edits:
        data = edit.replacement if enabled else edit.original
        result[edit.offset:edit.offset + len(data)] = data
    return bytes(result)


# Table rows, IDs and model column are for ILCE-7CM2. Translate AP addresses
# using PT_LOAD even when an added segment has shifted the on-disk offsets.
PROPERTIES = {0x5DB: 2, 0x8A8: 8, 0x8A9: 8}
PROPERTY_TABLE = 0x56C4118
VALIDATOR = 0x2472344
UNSUPPORTED = 0x28BBB68


def ap_edits(ap):
    from elftools.elf.elffile import ELFFile
    from elftools.common.exceptions import ELFError

    try:
        elf = ELFFile(BytesIO(ap))
        if elf['e_machine'] != 'EM_AARCH64' or not elf.little_endian or elf.elfclass != 64:
            raise Conflict('Expected a C2 AArch64 application')
        segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        dynamic = elf.get_section_by_name('.dynamic')
        if dynamic is None:
            raise Conflict('Missing AP dynamic table')
        tags = {t.entry.d_tag: t.entry.d_val for t in dynamic.iter_tags()}
    except ELFError as exc:
        raise Conflict('Invalid application ELF') from exc

    def offset(va, size):
        hits = [s['p_offset'] + va - s['p_vaddr'] for s in segments
                if s['p_vaddr'] <= va and va + size <= s['p_vaddr'] + s['p_filesz']]
        if len(hits) != 1 or hits[0] + size > len(ap):
            raise Conflict(f'Unmapped or ambiguous AP address {va:#x}')
        return hits[0]

    def expect(va, fmt, *fields):
        if struct.unpack_from(fmt, ap, offset(va, struct.calcsize(fmt))) != fields:
            raise Conflict(f'Unexpected Pixel Shift record at {va:#x}')

    expect(0x51C29D8, '<QQ', 0x130, 0x5A3C338)
    expect(0x5A3C338, '<I', 0x0200A84F)
    expect(0x5A3C38C, '<IQ4xI', 3, 0x59F0810, 0x5DB)
    menu = [0x5A3C376]
    for i in range(3):
        row = 0x59F0810 + i * 0xB8
        expect(row, '<II', 0x3E0 + i, 0x3E0 + i)
        expect(row + 0x60, '<II', i, 0x5DB)
        menu.append(row + 0x32)
    for field, first, prop in [(0x5A79F60, 0x1AE, 0x8A8), (0x5A835A0, 0x1B7, 0x8A9)]:
        for i in range(9):
            at = field + 0x70 * i
            expect(at - 0x20, '<I', first + i)
            expect(at + 0x44, '<II', i, prop)
            menu.append(at)
    edits = [Edit(offset(at, 2), b'\0\0', b'\1\0') for at in menu]

    # The loader overwrites each callback from RELA. Locate it by destination,
    # never by the record's position in a particular build's relocation array.
    expect(VALIDATOR, '<III', 0x6B01001F, 0x1A9F87E0, 0xD65F03C0)
    props = {PROPERTY_TABLE + 24 * key: upper for key, upper in PROPERTIES.items()}
    size = tags.get('DT_RELASZ', 0)
    if not size or size % 24 or tags.get('DT_RELAENT') != 24 or 'DT_RELA' not in tags:
        raise Conflict('Unexpected AP RELA layout')
    start = offset(tags['DT_RELA'], size)
    seen = set()
    for i, (dest, kind, _) in enumerate(struct.iter_unpack('<QQq', memoryview(ap)[start:start+size])):
        if dest not in props:
            continue
        if dest in seen or kind != 1027:  # R_AARCH64_RELATIVE
            raise Conflict(f'Unexpected relocation for {dest:#x}')
        seen.add(dest)
        limit = props[dest]
        edits.append(Edit(offset(dest, 24), struct.pack('<QQQ', UNSUPPORTED, 0, 0),
                          struct.pack('<QQQ', VALIDATOR, limit, limit + 1)))
        edits.append(Edit(start + i * 24 + 16, struct.pack('<Q', UNSUPPORTED),
                          struct.pack('<Q', VALIDATOR)))
    if seen != props.keys():
        raise Conflict('Missing Pixel Shift property relocation')
    return edits


CP_BASE = 0x108000
VECTOR = 0xAA88BA
SELECT = 0xAA88E8
FLAG = 0xAA88F4
WAIT = 0xAA890C
END = 0xAA8942
CALL = 0x4AA670

# Reassemble the known input so the complete overwritten span can be checked
# and restored without a firmware dump or a per-build fingerprint.
_ORIGINAL = """
    ldrb.w r1, [r6, #0x70]
    cmp r0, #0
    smulbb r4, r1, r5
    beq fixed
    bl 0xaa7112
    ldrb.w r0, [r0, #0x8d]
    lsl.w r0, r4, r0
    movw r4, #0x5e40
    movt r4, #0x1a0
    str r0, [r4]
    ldrb.w r0, [r6, #0x71]
    smulbb r5, r0, r5
    bl 0xaa7112
    ldrb.w r0, [r0, #0x8d]
    sxtb.w r1, r8
    lsl.w r0, r5, r0
    str r0, [r4, #4]
    ldrb.w r0, [r6, #0x72]
    smulbb r4, r0, r1
    bl 0xaa7112
    ldrb.w r0, [r0, #0x8d]
    lsl.w r0, r4, r0
    b publish
fixed:
    movw r1, #0x5e40
    lsls r0, r4, #13
    movt r1, #0x1a0
    str r0, [r1]
    ldrb.w r0, [r6, #0x71]
    smulbb r0, r5, r0
    lsls r0, r0, #13
    str r0, [r1, #4]
    ldrb.w r0, [r6, #0x72]
    sxtb.w r1, r8
    smulbb r0, r1, r0
    lsls r0, r0, #13
publish:
    movw r1, #0x5e40
    movt r1, #0x1a0
    str r0, [r1, #8]
    movs r0, #2
    strb r0, [r1, #12]
    b 0xaa87ce
"""

# r0 holds one snapshot of the shift exponent, r5 and r8 the native ordinal
# pattern. Both branches write all components before publishing the mode.
_VECTOR = """
    cmp r0, #0
    it eq
    moveq r0, #13
    sxtb.w r1, r8
    movs r2, #105
    muls r5, r2, r5
    movs r2, #106
    muls r1, r2, r1
    lsls r5, r0
    lsls r1, r0
    movw r4, #0x5e40
    movt r4, #0x1a0
    str r5, [r4]
    str r1, [r4, #4]
    movs r0, #0
    str r0, [r4, #8]
    movs r0, #1
    strb r0, [r4, #12]
    b.w 0xaa87ce
"""

# A frame override can supply values beyond the usual 0/1 flag. Preserve the
# native selector and packet field for every value other than Pixel Shift.
_SELECT = """
    cmp r0, #1
    ite eq
    moveq r0, #0
    movne r0, #4
    b.w 0xaa8692
"""
_FLAG = """
    push {r3, lr}
    bl 0xaa975c
    cmp r0, #1
    it eq
    moveq r0, #0
    pop {r3, pc}
"""

# A separate entry in the superseded vector calculation. Preserve the native
# return value and stack alignment. No occupation of the LCD .text tail.
_WAIT = """
    push {r4, r5, r6, lr}
    mov r4, r0
    bl 0xb3a222
    mov r5, r0
    bl 0xac15de
    cmp r0, #1
    bne done
    ldr.w r0, [r4, #0x1e8]
    cbnz r0, done
    movw r0, #600
    blx 0x5f4144
done:
    mov r0, r5
    pop {r4, r5, r6, pc}
"""


@lru_cache(maxsize=1)
def cp_edits():
    from keystone import Ks, KS_ARCH_ARM, KS_MODE_THUMB
    engine = Ks(KS_ARCH_ARM, KS_MODE_THUMB)

    def asm(va, text):
        return bytes(engine.asm(text, addr=va)[0])

    original = asm(VECTOR, _ORIGINAL)
    if VECTOR + len(original) != END:
        raise Conflict('Unexpected vector block length')
    replacement = bytearray(asm(VECTOR, 'nop') * (len(original) // 2))
    for start, limit, source in ((VECTOR, SELECT, _VECTOR), (SELECT, FLAG, _SELECT),
                                 (FLAG, WAIT, _FLAG), (WAIT, END, _WAIT)):
        block = asm(start, source)
        if start + len(block) > limit:
            raise Conflict(f'Pixel Shift code exceeds its region at {start:#x}')
        replacement[start-VECTOR:start-VECTOR+len(block)] = block
    return (
        Edit(VECTOR - CP_BASE, original, bytes(replacement)),
        Edit(CALL - CP_BASE, asm(CALL, 'bl 0xb3a222'), asm(CALL, f'bl {WAIT}')),
        Edit(0x418F26 - CP_BASE, asm(0x418F26, 'bl 0xaa975c'), asm(0x418F26, f'bl {FLAG}')),
        Edit(0xAA8682 - CP_BASE, asm(0xAA8682, 'movs r0, #4'), asm(0xAA8682, f'b {SELECT}')),
    )


def _check_cp(cp):
    if len(cp) != 0x1140B80:
        raise Conflict('Unexpected C2 CP extent')
    start, size, va = struct.unpack_from('<III', cp, 0x20124)
    if start != 0 or va != 0x128000 or not 0xB3A22A <= va + size <= 0xC30000:
        raise Conflict('Unexpected CP executable mapping')
    # Check the caller, shared getter, producer inputs, epilogue and wait ABI.
    for address, context in (
        (0x418F2A, '04468ff21ef20477'),
        (0x4AA668, '8df8050001a92846'), (0x4AA674, '45f6044145f63a40'),
        (0xAA867C, '01f06ef808b1'), (0xAA8684, '05e000f0adfe'),
        (0xAA88A8, 'fef733fc49f22c6690f88d006db2c0f2a016'),
        (END, '21884af22c50baf1010f'), (0xAA87CE, '06b0bde80007f0bd'),
        (0xAA8738, '01f010f801284ad1'), (0xAA975C, '4af63820c0f2711090f86f007047'),
        (0xAA9898, '4af62030c0f27110c0687047'),
        (0xAA7112, '45f6f810c0f2a0107047'), (0xAA89B4, '45f64060c0f2a0107047'),
        (0xAC15DE, '4bf61010c0f2711090f84c017047'),
        (0xB3A222, 'b0b502af14460546'), (0x5F4144, 'f0412de908d04de2'),
    ):
        at = address - CP_BASE
        expected = bytes.fromhex(context)
        if cp[at:at+len(expected)] != expected:
            raise Conflict(f'CP context differs at {address:#x}')


def compose(ap, cp, *, enabled):
    """Apply or remove this profile as one pair, preserving other features."""
    if type(enabled) is not bool:
        raise TypeError('An explicit boolean is required')
    _check_cp(cp)
    cp_plan = cp_edits()
    cp_active = _state(cp, cp_plan, 'CP')
    ap_plan = ap_edits(ap)
    if _state(ap, ap_plan, 'AP') != cp_active:
        raise Conflict('AP and CP disagree about Pixel Shift')
    if enabled == cp_active:
        return bytes(ap), bytes(cp)
    return _apply(ap, ap_plan, enabled), _apply(cp, cp_plan, enabled)
