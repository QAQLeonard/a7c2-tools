"""Read native pre-capture exclusion islands and execute their info selector.

Only original ELF data/relocations and explicit enum inputs are used. The
manager's scheduling, model updates and UI thread are not executed here.
"""
import argparse
import io
import json
import re
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_INVALID
from unicorn import arm64_const as R

STACK, INPUT, STOP = 0x43000000, 0x44000000, 0x45000000


class Image:
    def __init__(self, path):
        self.path = path
        self.raw = path.read_bytes()
        self.elf = ELFFile(io.BytesIO(self.raw))
        self.segments = [s for s in self.elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        self.relocations = {r['r_offset']: r['r_addend'] for r in
                            self.elf.get_section_by_name('.rela.dyn').iter_relocations()
                            if r['r_info_type'] == 1027}
        self.by_page = {}
        for at, value in self.relocations.items():
            self.by_page.setdefault(at & ~4095, []).append((at, value))
        self.cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.pages = set()
        self.cpu.mem_map(STACK, 0x10000)
        self.cpu.mem_map(INPUT, 4096)
        self.cpu.mem_map(STOP, 4096)
        self.cpu.hook_add(UC_HOOK_MEM_INVALID, self.fault)

    def read(self, address, size):
        seg = next(s for s in self.segments if s['p_vaddr'] <= address
                   and address + size <= s['p_vaddr'] + s['p_filesz'])
        offset = seg['p_offset'] + address - seg['p_vaddr']
        return self.raw[offset:offset + size]

    def ptr(self, at):
        return self.relocations.get(at, struct.unpack('<Q', self.read(at, 8))[0])

    def string(self, at):
        return self.read(at, 512).split(b'\0')[0].decode('ascii')

    def references(self, value):
        return [at for at, target in self.relocations.items() if target == value]

    def source_string(self, text):
        offset = self.raw.index(text.encode() + b'\0')
        seg = next(s for s in self.segments if s['p_offset'] <= offset
                   < s['p_offset'] + s['p_filesz'])
        return seg['p_vaddr'] + offset - seg['p_offset']

    def fault(self, cpu, access, at, size, value, unused):
        page = at & ~4095
        if page in self.pages:
            return False
        seg = next((s for s in self.segments if s['p_vaddr'] <= at
                    and at + size <= s['p_vaddr'] + s['p_filesz']), None)
        if seg is None:
            raise RuntimeError(f'Unqualified native boundary PC={cpu.reg_read(R.UC_ARM64_REG_PC):x} address={at:x}')
        cpu.mem_map(page, 4096)
        first = max(page, seg['p_vaddr'])
        last = min(page + 4096, seg['p_vaddr'] + seg['p_filesz'])
        cpu.mem_write(first, self.read(first, last - first))
        for address, target in self.by_page.get(page, ()):
            cpu.mem_write(address, struct.pack('<Q', target))
        self.pages.add(page)
        return True

    def selector(self, entry, island, value):
        self.cpu.mem_write(INPUT, struct.pack('<I', value))
        for i in range(29):
            self.cpu.reg_write(getattr(R, 'UC_ARM64_REG_X' + str(i)), 0)
        self.cpu.reg_write(R.UC_ARM64_REG_SP, STACK + 0x8000)
        self.cpu.reg_write(R.UC_ARM64_REG_LR, STOP)
        self.cpu.reg_write(R.UC_ARM64_REG_X0, island)
        self.cpu.reg_write(R.UC_ARM64_REG_X1, INPUT)
        try:
            self.cpu.emu_start(entry, STOP, count=1000)
        except Exception as error:
            raise RuntimeError(f'{self.path} selector={entry:x} island={island:x} value={value:x} '
                               f'PC={self.cpu.reg_read(R.UC_ARM64_REG_PC):x}: {error}') from error
        assert self.cpu.reg_read(R.UC_ARM64_REG_PC) == STOP
        assert self.cpu.reg_read(R.UC_ARM64_REG_SP) == STACK + 0x8000
        return self.cpu.reg_read(R.UC_ARM64_REG_X0)


def selector_entry(image):
    """Bind the selector to its own diagnostic, not just an opcode match."""
    signature = image.source_string('const exclusion::exclusion_info_t* exclusion::get_exclusion_info(const exclusion::exclusion_island_t*, const exclusion::param_and_value_id_t&)')
    refs = []
    for seg in image.segments:
        if not seg['p_flags'] & 1:
            continue
        raw = seg.data()
        for index, (word,) in enumerate(struct.iter_unpack('<I', raw[:len(raw) // 4 * 4])):
            if word & 0x9f000000 != 0x90000000:
                continue
            at = seg['p_vaddr'] + index * 4
            delta = ((word >> 5) & 0x7ffff) * 4 + ((word >> 29) & 3)
            if delta & 0x100000:
                delta -= 0x200000
            if (at & ~4095) + (delta << 12) != signature & ~4095:
                continue
            reg = word & 31
            expected = 0x91000000 | ((signature & 4095) << 10) | (reg << 5) | reg
            if struct.pack('<I', expected) in raw[index * 4 + 4:index * 4 + 100]:
                refs.append(at)
    d = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    candidates = []
    for ref in refs:
        for i in d.disasm(image.read(ref - 0x300, 0x300), ref - 0x300):
            if (i.mnemonic, i.op_str) == ('ldrsw', 'x2, [x0, #0xc]'):
                block = list(d.disasm(image.read(i.address, 16), i.address))
                if block[1].mnemonic == 'cmp' and block[2].mnemonic == 'b.hi':
                    candidates.append(i.address)
    assert len(set(candidates)) == 1, candidates
    return candidates[0]


def graph(image, names_base, entry):
    d = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    code = list(d.disasm(image.read(entry, 100), entry))
    limit = int(code[1].op_str.split('#')[1], 0)
    pages = {}
    ranges = None
    for instruction in code:
        match = re.fullmatch(r'(x\d+), #(0x[0-9a-f]+)', instruction.op_str)
        if instruction.mnemonic == 'adrp' and match:
            pages[match[1]] = int(match[2], 16)
        match = re.fullmatch(r'(x\d+), \[(x\d+), #(0x[0-9a-f]+)\]', instruction.op_str)
        if instruction.mnemonic == 'ldr' and match and match[1] == match[2] == 'x1' and match[2] in pages:
            ranges = image.ptr(pages[match[2]] + int(match[3], 16))
            break
    assert ranges is not None
    names = {}
    at = names_base
    while at in image.relocations:
        try:
            name = image.string(image.ptr(at))
        except (StopIteration, UnicodeDecodeError):
            break
        # Some original enum labels intentionally omit the VAL_ prefix.
        # Numeric selector bounds come from native range metadata below.
        if not name or not all(32 <= ord(c) < 127 for c in name):
            break
        names[(at - names_base) // 8] = name
        at += 8
    target = next(i for i, name in names.items() if name == 'PRM_setting_time_shift')
    islands = []
    cases = 0
    for at, array in image.relocations.items():
        try:
            dst, src = struct.unpack('<II', image.read(at + 8, 8))
        except StopIteration:
            continue
        if dst != target or src not in names or not names[src].startswith(('PRM_', 'FUNC_')):
            continue
        source = names[src]
        if src <= limit:
            low, high, functional = struct.unpack('<III', image.read(ranges + src * 12, 12))
            assert not functional, (source, 'requires predicate-input qualification')
            keys = list(range(low, high + 1))
            assert keys and all(key in names for key in keys), (source, low, high, len(names))
        else:
            keys = [0]  # Native function-island selector ignores this value.
        try:
            image.read(array, len(keys) * 8)
            pointers = [image.ptr(array + i * 8) for i in range(len(keys))]
            for pointer in pointers:
                if pointer:
                    image.read(pointer, 16)
        except StopIteration:
            continue
        selected = []
        for index, key in enumerate(keys):
            info = image.selector(entry, at, key)
            assert info == pointers[index]
            # Null is the real selector's "no rule" result, not ELF header data.
            count = struct.unpack('<I', image.read(info + 8, 4))[0] if info else 0
            assert count < 256
            rows = image.ptr(info) if count else 0
            actions = []
            for index in range(count):
                kind, flags, reserved, first, second = struct.unpack('<BBHII', image.read(rows + index * 12, 12))
                actions.append(dict(kind=kind, flags=flags, reserved=reserved,
                                    first=names.get(first, hex(first)), second=names.get(second, hex(second))))
            selected.append(dict(value=names[key] if src <= limit else '<function>', actions=actions))
            cases += 1
        islands.append(dict(source=source, source_index=src, island=hex(at), selections=selected))
    assert islands
    # Independently bind the complete reverse-dependency list and its declared
    # count, so a parser that silently drops native islands cannot pass.
    addresses = {int(row['island'], 16) for row in islands}
    references = sorted(at for at, target in image.relocations.items() if target in addresses)
    starts = [at for at in references if at - 8 not in references]
    reverse = []
    for start in starts:
        listed = []
        at = start
        while at in image.relocations and image.ptr(at) in addresses:
            listed.append(image.ptr(at))
            at += 8
        if len(listed) == len(addresses) and set(listed) == addresses:
            for descriptor in image.references(start):
                if struct.unpack('<I', image.read(descriptor + 8, 4))[0] == len(listed):
                    reverse.append((descriptor, start))
    assert reverse, (image.path, len(islands), 'incomplete native reverse-dependency coverage')
    return dict(target_index=target, names_base=hex(names_base), selector_entry=hex(entry),
                reverse_dependencies=[dict(descriptor=hex(x), array=hex(y), count=len(islands)) for x, y in reverse],
                original_selector_cases=cases, incoming_islands=sorted(islands, key=lambda x: x['source']))


def names_base(image):
    refs = image.references(image.source_string('PRM_setting_time_shift'))
    assert len(refs) == 1
    base = refs[0]
    while base - 8 in image.relocations:
        try:
            previous = image.string(image.ptr(base - 8))
        except (StopIteration, UnicodeDecodeError):
            break
        if not previous.startswith(('PRM_', 'VAL_', 'FUNC_')):
            break
        base -= 8
    return base


def audit(cp, donor, output):
    output.mkdir(exist_ok=False)
    c, a = Image(cp), Image(donor)
    cbase = names_base(c)
    assert cbase == 0x5802578 - 2631 * 8
    cg = graph(c, cbase, selector_entry(c))
    ag = graph(a, names_base(a), selector_entry(a))
    (output / 'C2.private.json').write_text(json.dumps(cg, indent=2))
    (output / 'A1II.private.json').write_text(json.dumps(ag, indent=2))
    # Camera enum orders differ. Compare meaning by the original value names;
    # preserve action order within each value, where ordering is significant.
    ci = {x['source']: {v['value']: v['actions'] for v in x['selections']} for x in cg['incoming_islands']}
    ai = {x['source']: {v['value']: v['actions'] for v in x['selections']} for x in ag['incoming_islands']}
    report = dict(camera_IO=False, installed=False, original_selector_cases=dict(C2=cg['original_selector_cases'], A1II=ag['original_selector_cases']),
                  C2_sources=sorted(ci), A1II_sources=sorted(ai),
                  common_sources_with_different_actions=[key for key in ci.keys() & ai.keys() if ci[key] != ai[key]],
                  only_C2_sources=sorted(ci.keys() - ai.keys()), only_A1II_sources=sorted(ai.keys() - ci.keys()),
                  A1_only_sources_absent_from_C2_named_model=[name for name in ai.keys() - ci.keys() if name.encode()+b'\0' not in c.raw],
                  model_update_scheduling_and_function_activation_executed=False,
                  complete_precapture=False)
    (output / 'report.private.json').write_text(json.dumps(report, indent=2))
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('cp', 'donor', 'output'):
        p.add_argument('--' + name, type=Path, required=True)
    args = p.parse_args()
    print(json.dumps(audit(args.cp, args.donor, args.output), indent=2))
