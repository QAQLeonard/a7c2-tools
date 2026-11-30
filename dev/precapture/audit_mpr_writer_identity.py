"""Original MPR RAW-input selection and submit-result identity,offline only.

Uses explicit native object fixtures. Stops before logger,mutex,processing and
writer APIs. A RawInfo pointer is not the retained CP pixel lease:that bridge
still needs qualification. No native return or durable-save result is supplied.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_READ
from unicorn import arm64_const as R

RAM,STACK,STOP=0x20000000,0x30000000,0x40000000
INPUT,RAW0,RAW1,PARAM,OUTPUT=RAM,RAM+0x1000,RAM+0x2000,RAM+0x4000,RAM+0x7000


def audit(path):
    raw=path.read_bytes();u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    with path.open('rb') as f:
        e=ELFFile(f);syms=list(e.get_section_by_name('.dynsym').iter_symbols())
        by_name={s.name:s for s in syms};expected={
            '_ZN3mpr11RecordStillERKNS_18recordStillInParamEPNS_19recordStillOutParamE':0xeb260,
            '_ZN3mpr11stillrecord12_check_errorEPNS_18recordStillParam_tERKNS_18recordStillInParamE':0xe3938,
            '_ZN3mpr27evtStillWriteCountdownParamC1Ev':0xdfc24}
        for name,at in expected.items():assert by_name[name]['st_value']==at
        for seg in e.iter_segments():
            if seg['p_type']!='PT_LOAD':continue
            lo=seg['p_vaddr']&~4095;hi=(seg['p_vaddr']+seg['p_memsz']+4095)&~4095
            u.mem_map(lo,hi-lo);u.mem_write(seg['p_vaddr'],seg.data())
        # Apply only actual internal symbol/relative relocations. Unresolved
        # external service slots remain boundaries,never successful fixtures.
        for sec in e.iter_sections():
            if sec['sh_type']!='SHT_RELA':continue
            for rel in sec.iter_relocations():
                kind=rel['r_info_type'];s=syms[rel['r_info_sym']]
                if kind==1027:value=rel['r_addend']
                elif kind in (257,1025) and s['st_shndx']!='SHN_UNDEF':value=s['st_value']+rel['r_addend']
                else:continue
                u.mem_write(rel['r_offset'],struct.pack('<Q',value))
        media=by_name['_ZN3mpr10g_msidconvE'];assert media['st_size']==512
        media_at=media['st_value']
        assert struct.unpack('<Q',u.mem_read(0x2fccc0,8))[0]==media_at
    for at,n in ((RAM,0x10000),(STACK,0x4000),(STOP,4096)):u.mem_map(at,n)
    stops=set();reads=[]
    def code(cpu,at,n,_):
        if at in stops:cpu.emu_stop()
    def read(cpu,access,at,n,value,_):
        if RAW0<=at<RAW1+0x1000:reads.append((at,n))
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_READ,read)
    def word(at,v):u.mem_write(at,struct.pack('<I',v))
    def ptr(at,v):u.mem_write(at,struct.pack('<Q',v))
    def run(at,end,registers):
        nonlocal stops
        stops={end}
        for reg,v in registers:u.reg_write(reg,v)
        u.emu_start(at,0xffffffffffffffff,count=10000)
        assert u.reg_read(R.UC_ARM64_REG_PC)==end
    cases=[]
    for index,target in ((0,RAW0),(1,RAW1),(0,RAW0+4)):
        u.mem_write(INPUT,bytes(0x150));u.mem_write(RAW0,bytes(0x2000))
        ptr(INPUT+0x18,RAW0);ptr(INPUT+0x20,RAW1)
        ptr(INPUT+0x18+8*index,target)
        for off,v in ((0x90,1),(0x98,2),(0x9c,3),(0x120,4),(0x128,5),(0x12c,6)):word(target+off,v)
        reads.clear()
        run(0xe3aa4,0xdf8d4,((R.UC_ARM64_REG_X20,INPUT),(R.UC_ARM64_REG_W1,index),
            (R.UC_ARM64_REG_X21,STACK+0x100),(R.UC_ARM64_REG_X29,STACK),
            (R.UC_ARM64_REG_X23,1),(R.UC_ARM64_REG_X22,0x2120)))
        assert {a for a,n in reads}=={target+x for x in (0x90,0x98,0x9c,0x120,0x128,0x12c)}
        cases.append(dict(case='native_type2_RAW_input_selection',index=index,
            input_pointer_offset=hex(0x18+8*index),exact_RAW_object_selected=True,
            logger_entered_not_executed=True,physical_pixels_or_CP_lease_proven=False))
    for active in ((0,),(1,),(3,),(0,2),(0,1,2),(0,1,2,3)):
        u.mem_write(PARAM,bytes(0x2000));u.mem_write(OUTPUT,b'\xa5'*40)
        word(PARAM+0x20c,0xffffffff);word(PARAM+0x794,0)
        for i in range(4):
            word(media_at+128*i+0x7c,10+i);word(PARAM+0x130+4*i,0xabc001+i)
            # Explicit selected RAW-side output flags in this fixture. The
            # processing API that normally produces them has not executed.
            u.mem_write(PARAM+0x23c+0x588+0x106*i,bytes([int(i in active)]))
        run(0xeb538,0xeb590,((R.UC_ARM64_REG_X20,PARAM),(R.UC_ARM64_REG_X21,OUTPUT),
            (R.UC_ARM64_REG_X24,0x2fc000),(R.UC_ARM64_REG_X25,0x2fd000)))
        count=struct.unpack('<I',u.mem_read(OUTPUT+4,4))[0];assert count==len(active)
        pairs=[struct.unpack('<2I',u.mem_read(OUTPUT+8+8*i,8)) for i in range(count)]
        assert pairs==[(10+i,0xabc001+i) for i in active]
        cases.append(dict(case='native_RecordStill_output_pairs',selected_media=list(active),
            output_pairs=pairs,second_word_source='same recordStillParam+0x130+4*media_index',
            native_processing_api_executed=False))
    # The event is88 bytes and begins with original EVTID100d. The caller adds
    # the per-write metadata later;constructor zeroes are never completion.
    u.mem_write(OUTPUT,b'\xa5'*88)
    u.reg_write(R.UC_ARM64_REG_LR,STOP)
    run(0xdfc24,STOP,((R.UC_ARM64_REG_X0,OUTPUT),))
    assert bytes(u.mem_read(OUTPUT,88))==struct.pack('<I',0x100d)+bytes(84)
    cases.append(dict(case='native_write_event_constructor',bytes=88,event_ID=0x100d,
        zero_fields_are_not_completion=True))
    return dict(schema='OFFLINE_ORIGINAL_MPR_RAW_WRITER_IDENTITY/1',camera_IO=False,
        source_sha256=hashlib.sha256(raw).hexdigest(),cases=cases,
        exact_RAW_input_object_selection_proven=True,native_submit_result_key_source_proven=True,
        retained_CP_full_RAW_to_AP_RawInfo_bridge_proven=False,
        actual_processing_write_or_durable_media_proven=False,
        source_spans={hex(a):dict(bytes=n,sha256=hashlib.sha256(raw[a:a+n]).hexdigest())
                      for a,n in ((0xe3aa4,0x64),(0xeb538,0x58),(0xdfc24,36))})


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mpr',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();d=audit(a.mpr)
    with a.output.open('x',encoding='utf-8') as f:json.dump(d,f,indent=2)
    print(len(d['cases']),'native MPR RAW-input/result/event cases;no IO or invented service returns')


if __name__=='__main__':main()
