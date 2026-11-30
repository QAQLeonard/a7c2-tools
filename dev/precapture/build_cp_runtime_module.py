"""Build a position-independent CP data-resource module; offline only.

No fixed address, firmware patch, image-buffer allocator or native execution
permission is supplied by this artifact. State is caller-owned, outside code.
"""
import argparse,json
from pathlib import Path
from elftools.elf.elffile import ELFFile
from support.build import compile_shared
from support.elf import check_integer_isa

EXPORTS=('cp_heap_registry_init','cp_heap_registry_get','cp_heap_registry_reserve',
    'cp_heap_registry_retain','cp_heap_registry_put','cp_heap_registry_drain','cp_heap_registry_release')

def build(zig,out,*,platform=False,native_hooks=False):
    out.mkdir(exist_ok=False);native=Path(__file__).resolve().parents[2]/'src/camera_runtime/native'
    elf_path=out/'cp-data-resources.elf'
    sources=[native/'cp_heap_region.c',native/'cp_heap_registry.c']
    exports=list(EXPORTS)
    if platform:
        sources += [native/'cp_code_publication.c',native/'cp_feature_loader.c',native/'cp_runtime_core.c',Path(__file__).with_name('cp_native_code_binding.c')]
        exports += ['cp_runtime_initialize','cp_runtime_request',*['cp_code_'+n for n in ('begin','write','seal','enter','leave','drain','release')],
            *['cp_native_code_'+n for n in ('mapping','clean','protect','tlb','instructions')],'cp_feature_loader_request']
    if native_hooks:
        if not platform:raise ValueError('Native hooks require the shared runtime platform')
        sources.append(native/'cp_native_hook_directory.c')
    compile_shared(zig,'arm',elf_path,sources,optimization='-O2',extra_flags=['-I'+str(native),*(['-DCP_RUNTIME_NATIVE_HOOKS=1'] if native_hooks else [])])
    with elf_path.open('rb') as stream:
        elf=ELFFile(stream);instructions=check_integer_isa(elf,'arm')
        for section in elf.iter_sections():
            if section['sh_flags']&2 and section['sh_type'] in ('SHT_REL','SHT_RELA') and section.num_relocations():
                raise ValueError('Module needs relocation support not supplied by this format')
            metadata=section.name=='.dynamic' or (section.name=='.relro_padding' and section['sh_type']=='SHT_NOBITS')
            if section['sh_flags']&2 and section['sh_flags']&1 and section['sh_size'] and not metadata:
                raise ValueError('Module has hidden mutable state: '+section.name)
        symbols={s.name:s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols()}
        content=[s for s in elf.iter_sections() if s.name in ('.text','.rodata') and s['sh_size']]
        start=min(s['sh_addr'] for s in content);end=max(s['sh_addr']+s['sh_size'] for s in content)
        code=bytearray(end-start)
        for section in content:code[section['sh_addr']-start:section['sh_addr']-start+section['sh_size']]=section.data()
        offsets={name:symbols[name]-start for name in exports}
        if any(not 0<=offset<len(code) or offset&3 for offset in offsets.values()):raise ValueError('ARM export outside module')
    (out/'cp-data-resources.code.bin').write_bytes(code)
    result=dict(schema='CP_DATA_RESOURCES_MODULE/1',camera_IO=False,architecture='ARM32',ABI=1,
        code_bytes=len(code),code_page_bytes=(len(code)+4095)&~4095,ELF_code_origin=start,
        exports=offsets,dynamic_relocations=0,implicit_state_bytes=0,
        registry_bytes=12,slot_bytes=112,token_bytes=16,slots_are_caller_supplied=True,
        original_heap_ops_supplied_by_platform=True,physical_code_execution=False,platform_RPC=platform,
        code_publication_binding='Sony 2.01 native functions' if platform else None,
        native_hook_directory=native_hooks,native_hook_publication_root='0x1209fdc' if native_hooks else None)
    (out/'module.private.json').write_text(json.dumps(result,indent=2));return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--platform',action='store_true')
    p.add_argument('--native-hooks',action='store_true')
    a=p.parse_args();r=build(a.zig,a.output,platform=a.platform,native_hooks=a.native_hooks);print(r['code_bytes'],'bytes, independent ARM module; no implicit mutable state or camera I/O')
