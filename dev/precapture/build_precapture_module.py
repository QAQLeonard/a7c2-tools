"""Build/qualify a process-lifetime AP module offline;never install or load it.

The actual AP loader must still be verified. NODELETE prevents ordinary dlclose
from releasing callbacks/state,including after an uncertain transaction. It is
not a boot hook,menu registration,CP bridge or complete pre-capture candidate.
"""
import argparse,hashlib,json
from pathlib import Path
from elftools.elf.elffile import ELFFile
from support.build import compile_shared
from support.elf import check_integer_isa


def build(zig,output):
    output=Path(output);output.mkdir(exist_ok=False)
    root=Path(__file__).parent
    sources=[root/n for n in ('precapture_module.c','precapture_session.c',
                              'capture_workflow.c','frame_route.c','writer_receipt.c',
                              'native_menu_callback.c','menu_event_queue.c','native_record_callback.c',
                              'receipt_event_queue.c','native_finish_callback.c','native_pipeline_driver.c')]
    target=output/'a7c2-precapture.so'
    compile_shared(zig,'aarch64',target,sources,extra_flags=(
        '-fvisibility=hidden','-mno-outline-atomics','-Wl,-z,nodelete',
        '-Wl,-z,max-page-size=65536','-Wl,-soname,a7c2-precapture.so'))
    with target.open('rb') as f:
        e=ELFFile(f);assert e['e_type']=='ET_DYN' and e['e_machine']=='EM_AARCH64'
        integer=check_integer_isa(e,'aarch64')
        tags={t.entry['d_tag']:t.entry['d_val'] for t in e.get_section_by_name('.dynamic').iter_tags()}
        assert tags['DT_FLAGS_1']&8,'Native loader must retain the module after dlclose'
        assert not set(tags)&{'DT_NEEDED','DT_INIT','DT_INIT_ARRAY','DT_FINI','DT_FINI_ARRAY'}
        for s in e.iter_sections():
            if s['sh_type'] in ('SHT_REL','SHT_RELA') and s['sh_flags']&2:
                assert not s.num_relocations(),'This module must be fully PIC without runtime relocations'
        symbols=list(e.get_section_by_name('.dynsym').iter_symbols())
        assert [s.name for s in symbols if s.name]==['precapture_module_call']
        assert all(s['st_shndx']!='SHN_UNDEF' for s in symbols if s.name)
        loads=[dict(s.header) for s in e.iter_segments() if s['p_type']=='PT_LOAD']
        for s in loads:
            assert s['p_flags']&3!=3,'No writable executable segment'
            assert s['p_offset']%65536==s['p_vaddr']%65536
        assert all(not s['p_flags']&1 for s in e.iter_segments() if s['p_type']=='PT_GNU_STACK')
        bss=e.get_section_by_name('.bss')
        storage=next(s for s in e.get_section_by_name('.symtab').iter_symbols() if s.name=='storage')
        assert bss['sh_type']=='SHT_NOBITS' and storage['st_size']==7304
        assert bss['sh_addr']<=storage['st_value'] and storage['st_value']+storage['st_size']<=bss['sh_addr']+bss['sh_size']
        assert any(s['p_flags']==6 and s['p_vaddr']<=storage['st_value'] and
                   storage['st_value']+storage['st_size']<=s['p_vaddr']+s['p_memsz'] for s in loads)
        inputs=sources+[root/n for n in ('precapture_module.h','precapture_session.h',
            'writer_receipt.h','capture_workflow.h','cp_control_state.h','menu_event_queue.h',
            'receipt_event_queue.h','bounded_event_queue.inc','native_pipeline_driver.h','precapture_query_wire.h')]
        report=dict(schema='OFFLINE_PROCESS_LIFETIME_PRECAPTURE_MODULE/1',camera_IO=False,
            module_sha256=hashlib.sha256(target.read_bytes()).hexdigest(),file_bytes=target.stat().st_size,
            state_bytes=storage['st_size'],state_RVA=hex(storage['st_value']),
            own_ELF_BSS=True,required_loader_flags=['DF_1_NODELETE'],
            constructor_or_native_hooks=False,external_dependencies=[],segments=loads,
            integer_instructions=integer,physical_loader_verified=False,
            sources={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in inputs})
    (output/'module.private.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return target,report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--zig',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();target,report=build(a.zig,a.output)
    print(target,report['state_bytes'],'bytes of loader-owned state;no camera IO')


if __name__=='__main__':main()
