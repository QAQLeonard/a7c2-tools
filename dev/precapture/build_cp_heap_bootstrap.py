"""Build the fixed heap-service entry; feature payloads belong in allocations.

Offline only. The fixed entry has no automatic state, unresolved runtime,
image-buffer operations, or dependence on the retired high 8KiB arena.
"""
import argparse,json,subprocess
from pathlib import Path
from elftools.elf.elffile import ELFFile
from support.elf import codegen_flags,check_integer_isa

def build(zig,out):
    out.mkdir(exist_ok=False);root=Path(__file__).resolve().parents[2]
    (out/'cp_heap_gateway_profile.h').write_text('#define HEAP_GATEWAY_STATE 0x1209fa0u\n')
    script=out/'layout.ld'
    script.write_text('SECTIONS { . = 0x10000; .dynsym : { *(.dynsym) } .gnu.hash : { *(.gnu.hash) } .hash : { *(.hash) } .dynstr : { *(.dynstr) } .ARM.exidx : { *(.ARM.exidx*) } .dynamic : { *(.dynamic) } . = 0x10c6b84; .text : { *(.text*) } .rodata : { *(.rodata*) } heap_gateway_end = .; }')
    target=out/'gateway.elf'
    cmd=[str(zig),'cc','-target','thumb-linux-gnueabi',*codegen_flags('thumb'),'-Oz','-g','-shared','-fPIC','-ffreestanding','-flto','-fvisibility=hidden','-ffunction-sections','-fdata-sections','-Wl,--gc-sections,-u,cp_heap_gateway','-fno-builtin','-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables','-nostdlib','-Wl,--no-undefined,-Bsymbolic,-T,'+str(script),'-I',str(out),'-I',str(root/'src/camera_runtime/native'),str(root/'dev/precapture/cp_heap_gateway.c'),str(root/'src/camera_runtime/native/cp_heap_region.c'),'-o',str(target)]
    result=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
    if result.returncode:raise RuntimeError(result.stderr)
    with target.open('rb') as stream:
        elf=ELFFile(stream);check_integer_isa(elf,'thumb')
        symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
        size=symbols['heap_gateway_end']-0x10c6b84
        if not 0<size<=1148:raise ValueError('Fixed platform entry exceeded; redesign service instead of packing feature payloads')
        if any(s['sh_size'] for s in elf.iter_sections() if s.name in ('.data','.bss','.got','.got.plt')):raise ValueError('Implicit bootstrap state')
    (out/'link.private.json').write_text(json.dumps(dict(camera_IO=False,code_bytes=size,state_bytes=96,
        fixed_entry_capacity=1148,feature_payload_in_entry=False,entry=symbols['cp_heap_gateway']),indent=2))
    return target

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(build(a.zig,a.output))
