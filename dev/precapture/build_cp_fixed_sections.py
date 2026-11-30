"""Link the resident controller into explicit, non-sliding sections.

This is a host build step. It adds no device code, forwarding layer or loader.
Existing code and readonly inputs are linked at their installed addresses;
new inputs have individually reserved slots. No object symbols are rewritten.
"""
import concurrent.futures
import json
import re
import subprocess
from pathlib import Path

from support.build import compile_shared
from support.elf import codegen_flags

ROOT = Path(__file__).parent
CONTRACT = ROOT / 'fixed-sections' / 'layout.json'


def compile_fixed(zig, elf, sources, flags):
    contract = json.loads(CONTRACT.read_text())
    legacy_file = CONTRACT.parent / 'legacy-readonly.bin'
    legacy = legacy_file.read_bytes()
    objects = elf.parent / 'objects'
    objects.mkdir()
    # Section placement belongs to this linker script, not the compact one.
    flags = [flag for flag in flags if not flag.startswith('-Wl,-T,')]
    compile_flags = [flag for flag in flags if not flag.startswith('-Wl,')]

    def compile_one(source):
        target = objects / (source.stem + '.o')
        if source.suffix == '.S':
            generated = objects / source.name
            body=re.sub(r'(?m)^\.text\s*$',
                '.section .text.fixed.' + source.stem + ',"ax",%progbits',
                source.read_text())
            group=next((slot for slot in contract['legacy_code']
                        if slot['object']==target.name),None)
            if group:
                # Pin individual assembly functions inside each legacy group
                # too. Growth cannot silently slide the following function.
                def pin_label(match):
                    name=match.group(1)
                    old=contract['legacy_functions'].get(name)
                    if old and name!=contract['moved_function']:
                        return f'.org {old["address"]-group["address"]}\n{name}:'
                    return match.group(0)
                body=re.sub(r'(?m)^([A-Za-z_][A-Za-z_0-9]*):$',pin_label,body)
            generated.write_text(body)
            source = generated
        command = [str(zig), 'cc', '-target', 'arm-linux-gnueabi',
                   *codegen_flags('arm'), '-O2', '-g', *compile_flags, '-I' + str(ROOT),
                   '-fPIC', '-ffreestanding', '-fno-builtin',
                   '-fno-stack-protector', '-fno-unwind-tables',
                   '-fno-asynchronous-unwind-tables', '-c', str(source),
                   '-o', str(target)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=120)
        if result.returncode:
            raise RuntimeError(source.name + '\n' + result.stderr[-3000:])
        return target

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        compiled = list(pool.map(compile_one, sources))
    assembly = elf.parent / 'legacy-readonly.S'
    gaps=[]
    cursor=contract['legacy_readonly_address']
    end=cursor+len(legacy)
    for slot in sorted(contract['legacy_readonly_slots'],key=lambda s:s['address']):
        if slot['address']>cursor:gaps.append((cursor,slot['address']-cursor))
        cursor=slot['address']+slot['capacity']
    if cursor<end:gaps.append((cursor,end-cursor))
    gap_slots=[];gap_source=[]
    for i,(address,size) in enumerate(gaps):
        section='.rodata.legacy_gap_'+str(i)
        offset=address-contract['legacy_readonly_address']
        gap_source.append(f'.section {section},"a",%progbits\n'
                          f'.incbin "{legacy_file.as_posix()}",{offset},{size}\n')
        gap_slots.append(dict(kind='readonly',object=None,section=section,
                              address=address,capacity=size))
    assembly.write_text(''.join(gap_source))
    script = elf.parent / 'feature.ld'
    text = ['PHDRS { code PT_LOAD FLAGS(5); meta PT_LOAD FLAGS(4); '
            'dynamic PT_DYNAMIC; }', 'SECTIONS {']
    placements = sorted(contract['legacy_code'] + contract['extension_slots'] +
                        contract['legacy_readonly_slots'] + gap_slots,
        key=lambda slot: slot['address'])
    for index, slot in enumerate(placements):
        name = '.text' if index == 0 else (
            '.text.fixed.' if slot['kind'] == 'code' else '.rodata.fixed.') + str(index)
        text.append(f'{name} {slot["address"]:#x} : {{ '
                    f'KEEP(*({slot["section"]})) }} :code')
        text.append(f'ASSERT(SIZEOF({name}) <= {slot["capacity"]}, '
                    f'"Fixed slot exceeded: {slot["section"]}")')
    # Unreferenced old compiler output may be collected by --gc-sections;
    # reachable new sections must get an explicit slot instead of an orphan.
    text += ['.text.unassigned 0x24000 : { *(.text*) } :code',
             '.rodata.unassigned : { *(.rodata*) } :code',
             'ASSERT(SIZEOF(.text.unassigned) == 0, "Code has no fixed slot")',
             'ASSERT(SIZEOF(.rodata.unassigned) == 0, "Constant has no fixed slot")',
             '.dynsym : { *(.dynsym) } :meta',
             '.gnu.hash : { *(.gnu.hash) } :meta', '.hash : { *(.hash) } :meta',
             '.dynstr : { *(.dynstr) } :meta',
             '.ARM.exidx : { *(.ARM.exidx*) } :meta',
             '.dynamic : { *(.dynamic) } :meta :dynamic', ' }']
    script.write_text('\n'.join(text) + '\n')
    compile_shared(zig, 'arm', elf, compiled + [assembly], optimization='-O2',
                   extra_flags=[*flags, '-Wl,-T,' + str(script)])
    report = dict(contract='fixed-sections/layout.json',
                  baseline='installed fixed19',
                  runtime_code=0x02700400,
                  code_extension=[0x02710400, 0x02712400],
                  readonly_extension=[0x02712400, 0x02714400],
                  existing_functions_keep_address_except=['cp_resident_display_cleanup_view'],
                  moved_growing_tables=['pc_gateway_windows', 'pc_gateway_bytes'],
                  extra_runtime_forwarders=0, runtime_loader_added=False,
                  no_automatic_section_packing=True)
    (elf.parent / 'fixed-sections.json').write_text(json.dumps(report, indent=2) + '\n')
    return report
