"""Execute C2's native menu restriction writers and their actual consumers.

The exclusion engine's input conditions and its lock/notification services are
outside this audit. RAM contents are explicit fixtures, never live camera data.
Only the source ELF's declared mappings and relocations provide table addresses.
"""
import argparse
import io
import itertools
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn import arm64_const as R


TABLE = 0x562c050
ENTRY_WRITER, OPTION_WRITER = 0x28bb140, 0x28bb17c
PRODUCER_SLICE = 0x2506850
STACK, STOP = 0x40000000, 0x41000000
PROPERTIES = ((0x5c8, 2), (0x5c9, 20), (0x5ca, 3))


def audit(path, output):
    raw = path.read_bytes()
    elf = ELFFile(io.BytesIO(raw))
    segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
    relocations = {r['r_offset']: r['r_addend']
                   for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                   if r['r_info_type'] == 1027}  # R_AARCH64_RELATIVE
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    pages = set()

    def map_region(address, size, source=False):
        for page in range(address & ~4095, (address + size + 4095) & ~4095, 4096):
            if page not in pages:
                cpu.mem_map(page, 4096)
                pages.add(page)
        if source:
            segment = next(s for s in segments
                           if s['p_vaddr'] <= address
                           and address + size <= s['p_vaddr'] + s['p_filesz'])
            offset = segment['p_offset'] + address - segment['p_vaddr']
            cpu.mem_write(address, raw[offset:offset + size])

    def relocated_pointer(address):
        value = relocations[address]
        map_region(address, 8)
        cpu.mem_write(address, struct.pack('<Q', value))
        return value

    def source_offset(address):
        segment = next(s for s in segments if s['p_vaddr'] <= address
                       < s['p_vaddr'] + s['p_filesz'])
        return segment['p_offset'] + address - segment['p_vaddr']

    type_name = raw.index(b'N5model23exclusion_model_accesorE\0')
    name_segment = next(s for s in segments if s['p_offset'] <= type_name
                        < s['p_offset'] + s['p_filesz'])
    name_address = name_segment['p_vaddr'] + type_name - name_segment['p_offset']
    type_info = [at - 8 for at, target in relocations.items() if target == name_address]
    assert len(type_info) == 1
    vtable = [at + 8 for at, target in relocations.items() if target == type_info[0]]
    assert len(vtable) == 1
    entry_method = relocations[vtable[0] + 4 * 8]
    option_method = relocations[vtable[0] + 5 * 8]
    assert (entry_method, option_method) == (0x2506b9c, 0x2506b88)
    # Both real virtual thunks tail-call the same exclusion core. The first
    # tree lookup is a boundary, not an invented successful container lookup.
    common, tree_lookup = 0x2506aa8, 0x24cc09c
    for method, delta in ((entry_method, 12), (option_method, 16)):
        word = struct.unpack_from('<I', raw, source_offset(method + delta))[0]
        assert word & 0xfc000000 == 0x14000000
        displacement = word & 0x3ffffff
        if displacement & (1 << 25):
            displacement -= 1 << 26
        assert method + delta + 4 * displacement == common

    map_region(ENTRY_WRITER, 0x15c, True)
    map_region(PRODUCER_SLICE, 0x84, True)
    map_region(0x2867ce8, 20, True)
    map_region(0x1bcfc18, 0xa8, True)
    map_region(common, 0x104, True)
    map_region(tree_lookup, 4, True)
    map_region(0x5bb24b8, 8, True)
    if 0x5bb24b8 in relocations:
        relocated_pointer(0x5bb24b8)
    map_region(STACK, 0x10000)
    map_region(STOP, 4096)

    descriptors = {}
    for property_id, count in PROPERTIES:
        descriptor = relocated_pointer(TABLE + 8 * property_id)
        map_region(descriptor, 16 + 8 * count, True)
        assert struct.unpack('<I', cpu.mem_read(descriptor + 8, 4))[0] == count
        addresses = [relocated_pointer(descriptor)]
        addresses.extend(relocated_pointer(descriptor + 16 + 8 * i)
                         for i in range(count))
        assert len(set(addresses)) == count + 1
        assert addresses == list(range(addresses[0], addresses[0] + count + 1))
        map_region(addresses[0] - 20, count + 32)
        descriptors[property_id] = (descriptor, addresses)

    state = {'stop': STOP, 'reached': False, 'trace': []}

    def observe(uc, address, size, _):
        state['trace'].append(address)
        if address == state['stop']:
            state['reached'] = True
            uc.emu_stop()

    cpu.hook_add(UC_HOOK_CODE, observe)

    def run(entry, inputs=(), stop=STOP):
        for i in range(29):
            cpu.reg_write(getattr(R, 'UC_ARM64_REG_X' + str(i)), 0)
        cpu.reg_write(R.UC_ARM64_REG_SP, STACK + 0x10000)
        cpu.reg_write(R.UC_ARM64_REG_LR, STOP)
        for reg, value in inputs:
            cpu.reg_write(getattr(R, 'UC_ARM64_REG_' + reg), value)
        state.update(stop=stop, reached=False, trace=[])
        cpu.emu_start(entry, 0xffffffffffffffff, count=400)
        assert state['reached'], (hex(entry), [hex(a) for a in state['trace']])

    isolated_writes = 0
    for property_id, _ in PROPERTIES:
        _, addresses = descriptors[property_id]
        begin, size = addresses[0] - 20, len(addresses) + 32
        for option, value in itertools.product(range(-1, len(addresses) - 1),
                                               (0, 1, 0x100, 0x101, 0x1ff)):
            before = bytes([0xa5]) * size
            cpu.mem_write(begin, before)
            if option < 0:
                run(ENTRY_WRITER, (('W0', property_id), ('W1', value)))
            else:
                run(OPTION_WRITER, (('W0', property_id), ('W1', option), ('W2', value)))
            expected = bytearray(before)
            expected[addresses[option + 1] - begin] = value & 255
            assert bytes(cpu.mem_read(begin, size)) == expected
            isolated_writes += 1

    _, switch_addresses = descriptors[0x5c8]
    consumers = ((0x1bcfc30, 0x1bcfc3c, 0),
                 (0x1bcfca0, 0x1bcfcac, 1),
                 (0x1bcfc68, 0x1bcfc74, 2))
    consumer_cases = 0
    for values in itertools.product((0, 1), repeat=3):
        cpu.mem_write(switch_addresses[0] - 20, bytes(64))
        run(ENTRY_WRITER, (('W0', 0x5c8), ('W1', values[0])))
        for option in range(2):
            run(OPTION_WRITER, (('W0', 0x5c8), ('W1', option), ('W2', values[option + 1])))
        for start, stop, index in consumers:
            # Lock acquisition is before this slice; stop before lock release.
            run(start, stop=stop)
            assert cpu.reg_read(R.UC_ARM64_REG_W20) == values[index]
            consumer_cases += 1

    producer_cases = 0
    for override, value, option in itertools.product((0, 1), (0, 1), (-1, 0, 1)):
        cpu.mem_write(switch_addresses[0], bytes([0xa5]) * 3)
        stop = 0x2506868 if option < 0 else 0x25068d0
        run(PRODUCER_SLICE, (('W25', override), ('W19', value),
                            ('W24', int(option >= 0)), ('W20', 0x5c8),
                            ('W23', max(option, 0))), stop)
        expected = bytearray([0xa5] * 3)
        expected[option + 1] = value if not override else 0
        assert bytes(cpu.mem_read(switch_addresses[0], 3)) == expected
        producer_cases += 1

    virtual_input_cases = 0
    for value, option in itertools.product((0, 1, 0x1ff), (-1, 0, 1)):
        if option < 0:
            method = entry_method
            inputs = (('W1', 0x5c8), ('W2', value))
        else:
            method = option_method
            inputs = (('W1', 0x5c8), ('W2', option), ('W3', value))
        run(method, inputs, tree_lookup)
        assert cpu.reg_read(R.UC_ARM64_REG_W19) == max(option, 0)
        assert cpu.reg_read(R.UC_ARM64_REG_W20) == (value & 255)
        assert cpu.reg_read(R.UC_ARM64_REG_W21) == int(option >= 0)
        saved_property = cpu.reg_read(R.UC_ARM64_REG_X1)
        assert struct.unpack('<I', cpu.mem_read(saved_property, 4))[0] == 0x5c8
        virtual_input_cases += 1

    output.mkdir(exist_ok=False)
    report = dict(camera_IO=False, loaded_to_camera=False,
                  original_source=str(path),
                  native_descriptor_properties=[
                      dict(property=hex(key), descriptor=hex(value[0]),
                           restriction_addresses=[hex(x) for x in value[1]])
                      for key, value in descriptors.items()],
                  original_entry_and_option_writer_cases=isolated_writes,
                  original_cache_to_menu_consumer_cases=consumer_cases,
                  original_exclusion_write_slice_cases=producer_cases,
                  original_exclusion_virtual_input_cases=virtual_input_cases,
                  original_exclusion_vtable=hex(vtable[0]),
                  original_exclusion_methods=[hex(entry_method), hex(option_method)],
                  native_override_input_explicit_not_live=True,
                  ELF_relocations_supply_actual_property_and_flag_pointers=True,
                  unselected_cache_bytes_preserved=True,
                  original_lock_and_notification_services_executed=False,
                  original_exclusion_container_lookup_executed=False,
                  upstream_exclusion_conditions_qualified=False,
                  donor_rule_equivalence_qualified=False,
                  physical_corruption_cause_confirmed=False)
    (output / 'report.private.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ap', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(audit(args.ap, args.output), indent=2))
