"""Original whole Liro RawInfo formatting and MPR required-field contract.

Source metadata words carry offset labels to recover layout, not pixel data.
No ISP producer, actual buffer ownership or file success is implied.
"""
import argparse,json,struct,traceback
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm64_const as R
from elftools.elf.elffile import ELFFile
from audit_frame_identity_bridge import load_elf,LIRO

RAM,STACK,STOP=0x60000000,0x70000000,0x71000000
INPUT,OUTPUT,PARAM,REQUEST=RAM,RAM+0x2000,RAM+0x4000,RAM+0x7000

def audit(liro,mpr,out):
    out.mkdir(exist_ok=False);u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    data=liro.read_bytes();assert data[8:12]==b'ORIL'
    u.mem_map(LIRO,(len(data)+4095)&~4095);u.mem_write(LIRO,data)
    load_elf(u,mpr)
    with mpr.open('rb')as f:
        e=ELFFile(f);ss=list(e.get_section_by_name('.dynsym').iter_symbols())
        for sec in e.iter_sections():
            if sec['sh_type']!='SHT_RELA':continue
            for rel in sec.iter_relocations():
                kind=rel['r_info_type'];s=ss[rel['r_info_sym']]
                if kind==1027:value=rel['r_addend']
                elif kind in(257,1025,1026)and s['st_shndx']!='SHN_UNDEF':value=s['st_value']+rel['r_addend']
                else:continue
                u.mem_write(rel['r_offset'],struct.pack('<Q',value))
    for at,size in((RAM,0x10000),(STACK,0x10000),(STOP,4096)):u.mem_map(at,size)
    logs=[]
    def code(cpu,at,size,_):
        if at==STOP:cpu.emu_stop()
        elif at==0xdf8d4:
            logs.append(dict(length=cpu.reg_read(R.UC_ARM64_REG_W1)))
            cpu.reg_write(R.UC_ARM64_REG_PC,cpu.reg_read(R.UC_ARM64_REG_LR))
    u.hook_add(UC_HOOK_CODE,code)
    put=lambda at,v:u.mem_write(at,struct.pack('<I',v))
    def call(at,*args):
        for i,v in enumerate(args):u.reg_write(getattr(R,'UC_ARM64_REG_X'+str(i)),v)
        u.reg_write(R.UC_ARM64_REG_SP,STACK+0x8000);u.reg_write(R.UC_ARM64_REG_LR,STOP)
        u.emu_start(at,STOP,count=150000)
        assert u.reg_read(R.UC_ARM64_REG_PC)==STOP
        return struct.unpack('<i',struct.pack('<I',u.reg_read(R.UC_ARM64_REG_W0)))[0]
    report=dict(passed=False,scope='ORIGINAL_LIRO_RAW_LAYOUT_TO_MPR_REQUIRED_FIELDS',camera_IO=False)
    try:
        # CP still-info metadata boundary, explicitly an offset-labelled
        # layout input. The Frame/ISP metadata producer is not simulated.
        for off in range(0,0x23c,4):put(INPUT+0x1e8+off,0x51000000+off)
        put(INPUT+0x1b0,2);put(INPUT+0x1bc,0);put(INPUT+0x1c8,0x42)
        call(LIRO+0x1f3844,OUTPUT,INPUT)
        raw=OUTPUT+0xb4;raw_bytes=bytes(u.mem_read(raw,0x150))
        (out/'raw-info-from-original-Liro.bin').write_bytes(raw_bytes)
        area_offsets=(0,0x90,0x110,0x130,0xa0,0x120);fields=[]
        for off in area_offsets:
            words=struct.unpack('<4I',u.mem_read(raw+off,16));source=words[0]-0x51000000
            assert 0<=source<0x23c and source%4==0
            fields.append(dict(RawInfo_area=hex(off),CP_metadata_source=hex(source),words=[hex(v)for v in words]))
        put(PARAM+0x1f4,2);put(PARAM+0x20c,0);put(PARAM+0x794,0xffffffff)
        u.mem_write(REQUEST+0x18,struct.pack('<Q',raw))
        result=call(0xe3938,PARAM,REQUEST);assert result==0
        required=(0x90,0x98,0x9c,0x120,0x128,0x12c)
        assert all(int.from_bytes(u.mem_read(raw+off,4),'little')for off in required)
        report.update(passed=True,area_mapping=fields,MPR_input_validator_result=result,
            required_fields=[hex(v)for v in required],whole_original_Liro_formatter_executed=True,
            original_MPR_required_field_validator_executed=True,
            marker_words_are_layout_inputs_not_valid_image_descriptors=True,
            native_ISP_full_metadata_production_proven=False,pixels_or_owned_buffers_or_file_write=False,
            only_diagnostic_log_is_actor=True)
    except Exception:report.update(error=traceback.format_exc(),PC=hex(u.reg_read(R.UC_ARM64_REG_PC)));raise
    finally:(out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser()
    for name in('liro','mpr','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();print(json.dumps(audit(a.liro,a.mpr,a.output),indent=2))
