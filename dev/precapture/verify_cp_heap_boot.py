"""Execute the heap-only boot bridge and original mapper on synthetic tables.

This checks page permissions and preserved native return state, not camera boot.
"""
import argparse,json
from pathlib import Path
from unicorn import arm_const as R
from support.cp_mapping import BASE,MAPPER,emulator,invoke,layout,translation

def verify(folder,output):
    image=(folder/'candidate-cp.private.bin').read_bytes()
    baseline=(folder/'baseline-restored.private.bin').read_bytes()
    manifest=json.loads((folder/'candidate.private.json').read_text())
    entry=manifest['mapper_wrapper'];segments=layout(image);cases=[]
    for name,segment in segments.items():
        native=emulator(image);wrapped=emulator(image)
        page=entry&~4095;wrapped.mem_map(page,4096)
        wrapped.mem_write(entry,(folder/'boot-wrapper.private.bin').read_bytes())
        for cpu in (native,wrapped):
            for i in range(4,13):cpu.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),0x12340000+i)
        invoke(native,MAPPER,segment);invoke(wrapped,entry,segment)
        for i in range(13):
            reg=getattr(R,'UC_ARM_REG_R'+str(i))
            assert native.reg_read(reg)==wrapped.reg_read(reg),(name,i)
        assert native.reg_read(R.UC_ARM_REG_CPSR)==wrapped.reg_read(R.UC_ARM_REG_CPSR)
        assert native.reg_read(R.UC_ARM_REG_SP)==wrapped.reg_read(R.UC_ARM_REG_SP)
        code=translation(wrapped,0x10c6b84);d=code['descriptor']
        assert code['kind']=='small-page' and not code['xn'] and (((d>>4)&3)|((d>>7)&4))==7
        assert code['physical']==0x10c6b84
        if name in ('data','bss'):
            state=translation(wrapped,0x1209fa0 if name=='data' else segment['virtual'])
            d=state['descriptor']
            assert state['xn'] and (((d>>4)&3)|((d>>7)&4))==1
        cases.append(dict(segment=name,native_registers_preserved=True,bootstrap_RX=True))
    # The retired high resident and each removed capture hook must equal the
    # restored baseline; page-table fixtures alone do not prove that removal.
    # The old high VA was copied from this file span, not from VA-load_bias.
    assert image[0x113e000:0x113e000+7748]==baseline[0x113e000:0x113e000+7748]
    result=dict(camera_IO=False,physical_boot=False,cases=cases,
        original_mapper_executed=True,synthetic_page_tables=True)
    output.write_text(json.dumps(result,indent=2))
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--candidate',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();r=verify(a.candidate,a.output);print(len(r['cases']),'native boot-mapper/register/permission cases passed; no camera boot')
