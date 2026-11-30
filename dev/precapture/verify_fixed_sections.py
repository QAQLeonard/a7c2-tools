"""One focused layout/caller check for a newly linked fixed-section bundle."""
import argparse,json,struct,traceback
from pathlib import Path
from elftools.elf.elffile import ELFFile
from verify_native_display_completion import Model,STACK,HOLDER
from verify_native_s2_release_wiring import verify as verify_s2


def verify(bundle,out):
    out.mkdir(exist_ok=False)
    report=dict(passed=False,camera_IO=False,installed=False,complete_precapture=False)
    try:
        root=Path(__file__).parent
        contract=json.loads((root/'fixed-sections/layout.json').read_text())
        with (bundle/'controller/precapture-control.elf').open('rb') as stream:
            elf=ELFFile(stream)
            symbols={s.name:s['st_value']for s in elf.get_section_by_name('.symtab').iter_symbols()}
            sections=[(s.name,s['sh_addr'],s['sh_size'])for s in elf.iter_sections()
                      if s['sh_size']and s.name.startswith(('.text','.rodata'))]
        changed=[name for name,s in contract['legacy_functions'].items()
                 if symbols[name]!=s['address']]
        assert changed==['cp_resident_display_cleanup_view'],changed
        origin=contract['ELF_origin'];runtime=contract['runtime_origin']
        code=(bundle/'controller/precapture-control.code.bin').read_bytes()
        original=(root/'fixed-sections/legacy-readonly.bin').read_bytes()
        start=contract['legacy_readonly_address']-origin
        assert code[start:start+len(original)]==original
        actual=[]
        for slot in contract['extension_slots']:
            found=[(n,a,z)for n,a,z in sections if a==slot['address']]
            assert len(found)==1 and found[0][2]<=slot['capacity'],slot
            actual.append(dict(section=slot['section'],address=hex(runtime+slot['address']-origin),
                               used=found[0][2],capacity=slot['capacity']))
        assert not any('thunk'in name.lower()for name in symbols)
        report.update(legacy_functions_at_same_address=len(contract['legacy_functions'])-1,
                      relocated_growing_function=changed[0],legacy_readonly_bytes=len(original),
                      legacy_readonly_unchanged=True,extra_linker_thunks=0,slots=actual,
                      actual_sections_bytes=sum(size for _,_,size in sections),
                      initialized_address_span_bytes=len(code))
        # Publication consumes the new fixed tables through the unchanged
        # request entry. Native attached state is an explicit interface input.
        raw=(bundle/'cp-fixed-precapture.bin').read_bytes()
        m=Model(raw,out,bundle)
        bridge=m.invoke('precapture_feature_bridge')
        m.put(bridge+(3+2*3+15)*4,1)
        packet,reply=STACK+0x100,STACK+0x200
        m.put(packet,*([0]*6+[5]+[0]*9))
        assert m.invoke('cp_precapture_request',0x2881000,packet,reply)==0
        report['existing_request_publishes_new_fixed_tables']=True
        # Follow the actual native view call/forwarder to the fixed handler.
        m.frame(4,2);m.acquire()
        m.call(0x499059,(HOLDER,),end=0x499064,return_sp=STACK+0x8000-0xa8)
        assert m.pending()==0 and m.events.count(('finish',))==1
        report['native_view_call_reaches_fixed_handler_and_returns']=True
        report['S2']=verify_s2(bundle,out/'S2-callers')
        report.update(passed=True,physical_black_screen_tested=False,
                      real_sensor_ISP_or_saved_photo_tested=False,
                      new_hashes=False)
    except Exception:
        report['error']=traceback.format_exc()
        raise
    finally:(out/'report.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--bundle',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    report=verify(a.bundle,a.output)
    print(json.dumps({k:v for k,v in report.items()if k not in ('slots','S2')},indent=2))
