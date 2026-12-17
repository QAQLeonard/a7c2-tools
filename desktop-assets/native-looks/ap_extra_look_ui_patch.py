"""Apply reversible UI adapters within an existing native look-model image."""

from io import BytesIO
import struct

from elftools.elf.elffile import ELFFile

from ap_extra_look_menu import status_gate_instructions
from ap_extra_look_ui import labels
from build_ap_playback_identity import font_hook
from link_ap_extra_look_model import asm

UI_FOOTER = struct.Struct('<8s8I')
UI_MAGIC = b'A7UIFIX2'
STATUS_SITE = 0x23e3198


def remove_ui_fixes(raw):
    """Restore the exact predecessor of a recorded in-place UI upgrade."""
    raw = bytes(raw)
    elf = ELFFile(BytesIO(raw))
    hooks = elf.get_section_by_name('.a7look.hooks')
    if hooks is None or hooks['sh_size'] < UI_FOOTER.size:
        return raw, None
    footer_at = hooks['sh_offset'] + hooks['sh_size'] - UI_FOOTER.size
    footer = UI_FOOTER.unpack_from(raw, footer_at)
    if footer[0] != UI_MAGIC:
        return raw, None
    (_, version, old_hooks, old_size, font_site, font_word,
     status_word, start, total) = footer
    if version != 2:
        raise ValueError('Unsupported look UI patch version')
    segments = list(elf.iter_segments())
    index, rx = next(
        (i, segment) for i, segment in enumerate(segments)
        if segment['p_type'] == 'PT_LOAD' and segment['p_flags'] == 5
        and segment['p_vaddr'] <= hooks['sh_addr']
        < segment['p_vaddr'] + segment['p_filesz']
    )
    end = start + total
    if (old_hooks > hooks['sh_size']
            or start != ((rx['p_vaddr'] + old_size + 7) & ~7)
            or end != rx['p_vaddr'] + rx['p_filesz']
            or end != hooks['sh_addr'] + hooks['sh_size']):
        raise ValueError('Look UI patch extent differs')

    def offset(address):
        segment = next(
            segment for segment in segments
            if segment['p_type'] == 'PT_LOAD'
            and segment['p_vaddr'] <= address
            < segment['p_vaddr'] + segment['p_filesz']
        )
        return segment['p_offset'] + address - segment['p_vaddr']

    sites = ([font_site] if font_site else []) + [STATUS_SITE]
    for site in sites:
        word = struct.unpack_from('<I', raw, offset(site))[0]
        delta = word & 0x3ffffff
        if delta & 0x2000000:
            delta -= 0x4000000
        if (word & 0xfc000000 != 0x14000000
                or not start <= site + delta * 4 < end - UI_FOOTER.size):
            raise ValueError('Look UI patch branch differs')
    out = bytearray(raw)
    if font_site:
        struct.pack_into('<I', out, offset(font_site), font_word)
    struct.pack_into('<I', out, offset(STATUS_SITE), status_word)
    struct.pack_into('<2Q', out,
                     elf['e_phoff'] + index * elf['e_phentsize'] + 32,
                     old_size, old_size)
    section_index = next(i for i, section in enumerate(elf.iter_sections())
                         if section.name == '.a7look.hooks')
    struct.pack_into('<Q', out,
                     elf['e_shoff'] + section_index * elf['e_shentsize'] + 32,
                     old_hooks)
    position = rx['p_offset'] + old_size
    out[position:offset(end - 1) + 1] = bytes(rx['p_filesz'] - old_size)
    return bytes(out), dict(
        status='UI_PATCH_REMOVED', font_site=font_site,
        status_site=STATUS_SITE, extension_bytes=total, camera_io=False)


def _changed_bytes(before, after, block=1 << 16):
    """Count differing bytes; identical blocks of the 100 MB image are skipped whole."""
    total = 0
    for at in range(0, len(before), block):
        old, new = before[at:at + block], after[at:at + block]
        if old != new:
            total += sum(a != b for a, b in zip(old, new))
    return total


def apply_ui_fixes(raw, *, playback_identity=True):
    """Append bounded UI helpers inside the current extended AP file."""
    from looktool import extraap

    raw = bytes(raw)
    predecessor, previous = remove_ui_fixes(raw)
    if previous:
        expected, report = apply_ui_fixes(predecessor, playback_identity=playback_identity)
        if expected == raw:
            return raw, dict(report, status='UI_PATCH_CURRENT', changed_bytes=0)
        font = report.get('font')
        if font is None:
            raise ValueError('Existing look UI patch differs')
        elf = ELFFile(BytesIO(expected))
        segment = next(segment for segment in elf.iter_segments()
                       if segment['p_type'] == 'PT_LOAD'
                       and segment['p_vaddr'] <= font['section_address']
                       < segment['p_vaddr'] + segment['p_filesz'])
        start = segment['p_offset'] + font['section_address'] - segment['p_vaddr']
        end = start + font['wrapper'] - font['section_address']
        if raw[:start] != expected[:start] or raw[end:] != expected[end:]:
            raise ValueError('Existing look UI code or metadata differs')
        return expected, dict(
            report, status='UI_FONT_UPDATED',
            changed_bytes=sum(a != b for a, b in zip(raw[start:end], expected[start:end])),
            previous_font_table=raw[start:end].hex(), font_table_offset=start)
    model = extraap.inspect(raw)
    if model is None or not 7 <= model['count'] <= 18:
        raise ValueError('Extended native look model required')
    elf = ELFFile(BytesIO(raw))
    segments = list(elf.iter_segments())
    hooks = elf.get_section_by_name('.a7look.hooks')
    index, rx = next(
        (i, segment) for i, segment in enumerate(segments)
        if segment['p_type'] == 'PT_LOAD' and segment['p_flags'] == 5
        and segment['p_vaddr'] <= hooks['sh_addr']
        < segment['p_vaddr'] + segment['p_filesz']
    )
    if hooks['sh_addr'] + hooks['sh_size'] != rx['p_vaddr'] + rx['p_filesz']:
        raise ValueError('Native UI hooks do not end at their declared RX extent')
    start = (rx['p_vaddr'] + rx['p_filesz'] + 7) & ~7
    payload = bytearray()

    def append(data, alignment=8):
        payload.extend(bytes((-(start + len(payload))) % alignment))
        address = start + len(payload)
        payload.extend(data)
        return address

    def offset(address):
        segment = next(
            segment for segment in segments
            if segment['p_type'] == 'PT_LOAD'
            and segment['p_vaddr'] <= address
            < segment['p_vaddr'] + segment['p_filesz']
        )
        return segment['p_offset'] + address - segment['p_vaddr']

    font = font_hook(raw, append) if playback_identity else None
    wrapper = append(b'', 4)
    instructions = labels(wrapper, status_gate_instructions(model['count'] - 6))
    append(asm(instructions, wrapper), 4)
    position = rx['p_offset'] + start - rx['p_vaddr']
    status_before = asm(['b.ne 0x23e32fc'], STATUS_SITE)
    if raw[offset(STATUS_SITE):offset(STATUS_SITE) + 4] != status_before:
        raise ValueError('Native shooting-icon mode branch differs')
    font_site = font['site'] if font else 0
    font_word = int.from_bytes(bytes.fromhex(font['before']), 'little') if font else 0
    total = len(payload) + UI_FOOTER.size
    payload.extend(UI_FOOTER.pack(
        UI_MAGIC, 2, hooks['sh_size'], rx['p_filesz'], font_site,
        font_word, int.from_bytes(status_before, 'little'), start, total))
    limit = min(segment['p_offset'] for segment in segments
                if segment['p_type'] == 'PT_LOAD'
                and segment['p_offset'] > rx['p_offset'])
    if position + len(payload) > limit:
        raise ValueError('In-place look UI patch exceeds existing RX padding')
    if any(raw[position:position + len(payload)]):
        raise ValueError('In-place look UI patch padding is occupied')
    out = bytearray(raw)
    out[position:position + len(payload)] = payload
    if font:
        out[offset(font_site):offset(font_site) + 4] = asm(
            [f'b {font["wrapper"]}'], font_site)
    out[offset(STATUS_SITE):offset(STATUS_SITE) + 4] = asm(
        [f'b {wrapper}'], STATUS_SITE)
    size = start + len(payload) - rx['p_vaddr']
    struct.pack_into('<2Q', out,
                     elf['e_phoff'] + index * elf['e_phentsize'] + 32,
                     size, size)
    section_index = next(i for i, section in enumerate(elf.iter_sections())
                         if section.name == '.a7look.hooks')
    struct.pack_into('<Q', out,
                     elf['e_shoff'] + section_index * elf['e_shentsize'] + 32,
                     start + len(payload) - hooks['sh_addr'])
    if len(out) != len(raw):
        raise ValueError('In-place look UI patch changed file length')
    restored, _ = remove_ui_fixes(out)
    if restored != raw:
        raise ValueError('In-place look UI inverse differs')
    return bytes(out), dict(
        status='UI_PATCH_APPLIED', font=font, status_site=STATUS_SITE,
        status_wrapper=wrapper, extension_bytes=len(payload),
        AP_file_bytes=len(out), changed_bytes=_changed_bytes(raw, out),
        inverse_byte_exact=True, camera_io=False)
