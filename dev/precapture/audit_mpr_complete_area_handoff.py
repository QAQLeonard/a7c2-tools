"""Whole original RAW share/free over both output slots and all six areas.

Memory services are explicit counted interfaces. Original iteration, area
selection and cross-slot release deduplication execute. This does not prove
pixel ownership, real DMM release, or photo completion.
"""
import argparse,json,struct,traceback
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm64_const as R
from audit_frame_identity_bridge import load_elf

RAM,STACK,STOP,LIBC=0x60000000,0x70000000,0x71000000,0x18000000
REQUEST,PARAM,JPGS,RAWS,HIFS,COMMON,UNMAP,RAW0,RAW1=[RAM+x for x in(0,0x1000,0x3000,0x3100,0x3200,0x4000,0x5000,0x6000,0x7000)]
AREA_OFFSETS=(0,0x90,0x110,0x130,0xa0,0x120)

def audit(mpr,libc,out):
    out.mkdir(exist_ok=False);u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    symbols=load_elf(u,mpr);c=load_elf(u,libc,LIBC)
    with mpr.open('rb')as f:
        e=ELFFile(f);ss=list(e.get_section_by_name('.dynsym').iter_symbols())
        for sec in e.iter_sections():
            if sec['sh_type']!='SHT_RELA':continue
            for rel in sec.iter_relocations():
                kind=rel['r_info_type'];s=ss[rel['r_info_sym']]
                if kind==1027:value=rel['r_addend']
                elif kind in(257,1025,1026)and s['st_shndx']!='SHN_UNDEF':value=s['st_value']+rel['r_addend']
                elif s.name=='memset':value=LIBC+c['memset']['st_value']
                else:continue
                u.mem_write(rel['r_offset'],struct.pack('<Q',value))
    for at,size in((RAM,0x20000),(STACK,0x10000),(STOP,4096)):u.mem_map(at,size)
    put=lambda at,v:u.mem_write(at,struct.pack('<I',v))
    ptr=lambda at,v:u.mem_write(at,struct.pack('<Q',v))
    events=[];current='';reads=[];release=[]
    def code(cpu,at,size,_):
        if at==STOP:cpu.emu_stop();return
        if at==0x2b2258:
            key=cpu.reg_read(R.UC_ARM64_REG_W1)
            events.append(dict(stage=current,service='DMM_map_interface',key=key,
                bytes=cpu.reg_read(R.UC_ARM64_REG_W0)))
            reads.append(key);cpu.reg_write(R.UC_ARM64_REG_X0,RAM+0x10000+(key-0x8400)*0x100)
        elif at in(0x2b24f0,0x2b24e4):
            key=cpu.reg_read(R.UC_ARM64_REG_W0);release.append(key)
            events.append(dict(stage=current,service='DMM_release_interface',key=key,entry=hex(at)))
            cpu.reg_write(R.UC_ARM64_REG_X0,0)
        else:return
        cpu.reg_write(R.UC_ARM64_REG_PC,cpu.reg_read(R.UC_ARM64_REG_LR))
    u.hook_add(UC_HOOK_CODE,code)
    raw_keys=((0x8400,0x8401,0x8402,0,0x8401,0x8403),
              (0x8400,0x8401,0,0x8402,0x8401,0x8403))
    report=dict(passed=False,camera_IO=False,scope='WHOLE_ORIGINAL_MPR_TWO_RAW_OUTPUT_AREA_HANDOFF',events=events,
        area_offsets=[hex(v)for v in AREA_OFFSETS],explicit_area_inputs=raw_keys)
    try:
        for slot,keys in enumerate(raw_keys):
            at=(RAW0,RAW1)[slot];ptr(RAWS+slot*8,at)
            put(PARAM+0x1f4+slot*0x588,2);put(PARAM+0x20c+slot*0x588,slot)
            u.mem_write(PARAM+0x23c+slot*0x588,b'\1')
            for off,key in zip(AREA_OFFSETS,keys):
                put(at+off,key);put(at+off+8,768);put(at+off+12,1536)
        args=(REQUEST,PARAM,JPGS,RAWS,HIFS,COMMON,0,UNMAP)
        for entry,label in((0xe274c,'share'),(0xe3c14,'free')):
            current=label
            for i,value in enumerate(args):u.reg_write(getattr(R,'UC_ARM64_REG_X'+str(i)),value)
            u.reg_write(R.UC_ARM64_REG_SP,STACK+0x8000);u.reg_write(R.UC_ARM64_REG_LR,STOP)
            u.emu_start(entry,STOP,count=200000)
            assert u.reg_read(R.UC_ARM64_REG_PC)==STOP and u.reg_read(R.UC_ARM64_REG_W0)==0
        expected_maps=[raw_keys[slot][AREA_OFFSETS.index(off)]for slot in(0,1)for off in(0,0x90,0xa0,0x110,0x120,0x130)if raw_keys[slot][AREA_OFFSETS.index(off)]]
        assert reads==expected_maps,(reads,expected_maps)
        expected_release=list(dict.fromkeys(key for keys in raw_keys for key in keys if key))
        assert release==expected_release,(release,expected_release)
        report.update(passed=True,original_whole_share_and_free_executed=True,map_keys=reads,
            release_keys=release,each_unique_key_released_once_across_two_outputs=True,
            zero_areas_skipped_by_original_code=True,RAW120_is_only_one_of_six_areas=True,
            actual_DMM_pixel_processing_save_or_CP_final_release=False,
            DMM_services_are_counted_interfaces=True,original_libc_memset_bound=True,
            no_product_release_logic_changes=True)
    except Exception:report.update(error=traceback.format_exc(),PC=hex(u.reg_read(R.UC_ARM64_REG_PC)));raise
    finally:(out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name in('mpr','libc','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();print(json.dumps(audit(a.mpr,a.libc,a.output),indent=2))
