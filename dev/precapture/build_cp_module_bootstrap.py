"""Build the bounded fixed ingress for an independently allocated core."""
import argparse,json
from pathlib import Path
from elftools.elf.elffile import ELFFile
from support.build import compile_shared
from support.elf import check_integer_isa

def build(zig,out,*,model_ports=False,optimization='-O2',native_dispatch=False,mr_gateways=False,dispatch_only=False,origin=0x10c6b84):
    if origin!=0x10c6b84 and not dispatch_only:raise ValueError('Only the isolated dispatcher may use another fixed origin')
    if mr_gateways and not native_dispatch:
        raise ValueError('MR gateways require the native dispatcher')
    if dispatch_only and (model_ports or not native_dispatch):
        raise ValueError('An isolated dispatch image uses only native call addresses')
    out.mkdir(exist_ok=False);root=Path(__file__).parent
    (out/'cp_module_bootstrap_profile.h').write_text('#define CP_MODULE_BOOT_STATE 0x1209fa0u\n')
    source=root/'cp_module_bootstrap.c'
    if model_ports:
        # Synthetic services use non-firmware addresses. Never replace a
        # return from an original ROM routine and call it native evidence.
        text=source.read_text().replace('0x614348u','0x32000000u').replace('0x611f8cu','0x32000010u')
        source=out/'modeled-bootstrap.c';source.write_text(text)
    script=out/'layout.ld'
    script.write_text('SECTIONS { . = 0x10000; .dynsym : { *(.dynsym) } .gnu.hash : { *(.gnu.hash) } .hash : { *(.hash) } .dynstr : { *(.dynstr) } .ARM.exidx : { *(.ARM.exidx*) } .dynamic : { *(.dynamic) } . = '+hex(origin)+'; .text : { *(.text*) } .rodata : { *(.rodata*) } module_boot_end = .; }')
    target=out/'bootstrap.elf'
    sources=([] if dispatch_only else [source])+([root/'cp_module_native_dispatch.S'] if native_dispatch else [])
    compile_shared(zig,'thumb',target,sources,optimization=optimization,extra_flags=['-mrestrict-it','-I'+str(out),
        '-DPRECAPTURE_MR_NATIVE_GATEWAYS='+str(int(mr_gateways)),'-Wl,-T,'+str(script)])
    with target.open('rb') as stream:
        elf=ELFFile(stream);check_integer_isa(elf,'thumb')
        symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
        start=origin;end=symbols['module_boot_end'];size=end-start
        if not 0<size<=1148:raise ValueError('Fixed ingress exceeded; do not pack feature payloads here')
        if any(s['sh_size'] for s in elf.iter_sections() if s.name in ('.data','.bss','.got','.got.plt')):raise ValueError('Hidden ingress state')
        code=bytearray(size)
        for s in elf.iter_sections():
            if s['sh_flags']&2 and s['sh_size'] and start<=s['sh_addr']<end:code[s['sh_addr']-start:s['sh_addr']-start+s['sh_size']]=s.data()
    (out/'bootstrap.code.bin').write_bytes(code)
    result=dict(camera_IO=False,model_ports=model_ports,optimization=optimization,entry=symbols.get('cp_module_bootstrap',0),code_bytes=size,
        native_dispatch_entry=symbols.get('cp_module_native_dispatch',0),native_dispatch=native_dispatch,
        native_MR_fallbacks=mr_gateways,
        dispatch_only=dispatch_only,firmware_installable=not dispatch_only,
        controller_publication_is_external=dispatch_only,
        fixed_entry_capacity=1148,state_bytes=0 if dispatch_only else 60,
        module_code_and_state_from_native_heap=not dispatch_only,
        origin=origin,
        no_legacy_8KiB_placement=True,integer_only=True)
    (out/'bootstrap.private.json').write_text(json.dumps(result,indent=2));return target,result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--model-ports',action='store_true')
    p.add_argument('--optimization',choices=('O2','Oz'),default='O2')
    p.add_argument('--native-dispatch',action='store_true')
    p.add_argument('--mr-gateways',action='store_true')
    p.add_argument('--dispatch-only',action='store_true',help='Isolated instruction fixture; excludes the firmware module loader')
    p.add_argument('--origin',type=lambda value:int(value,0),default=0x10c6b84)
    a=p.parse_args();_,r=build(a.zig,a.output,model_ports=a.model_ports,optimization='-'+a.optimization,
        native_dispatch=a.native_dispatch,mr_gateways=a.mr_gateways,dispatch_only=a.dispatch_only,
        origin=a.origin);print(r['code_bytes'],'byte fixed ingress; isolated dispatch' if a.dispatch_only else 'byte fixed ingress; independent core/state allocations')
