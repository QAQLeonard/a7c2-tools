"""Original AP numeric setting conversion, MPR publication/copy and gate.

The earlier Capture used native defaults with stillRecParam+48 zero. Prove
that exact rejection and follow the original AP converter instead of setting
the MPR field or supplying success. Other shooting/storage inputs are not
claimed complete. No backend initialization or old Capture test is repeated.
"""
import argparse,json,struct,traceback
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm64_const as R
from audit_frame_identity_bridge import load_elf

TASK=Path('E:/CodexData/a7c2-precapture-20261110')
RAM,STACK,STOP,LIBC,AP=0x60000000,0x70000000,0x71000000,0x18000000,0x8000000

def audit(out):
    out.mkdir(exist_ok=False);u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    mpr=TASK/'isp-mpr-frame-01/original-libmpr.so'
    load_elf(u,mpr)
    libc=Path('E:/CodexData/a7c2-card-bootstrap-20261101/components/rootfs/lib/libc-2.25.so')
    sy=load_elf(u,libc,LIBC)
    load_elf(u,Path('P:/a7c2-fl23/firmware/a7c2-2.01/components/appFw.so'),AP)
    actors={};logs=[];stops={STOP};trace=[]
    with mpr.open('rb')as f:
        e=ELFFile(f);ss=list(e.get_section_by_name('.dynsym').iter_symbols())
        for sec in e.iter_sections():
            if sec['sh_type']!='SHT_RELA':continue
            for rel in sec.iter_relocations():
                s=ss[rel['r_info_sym']];kind=rel['r_info_type']
                if kind==1027:value=rel['r_addend']
                elif kind in(257,1025,1026)and s['st_shndx']!='SHN_UNDEF':value=s['st_value']+rel['r_addend']
                elif s.name in('memset','memcpy'):value=LIBC+sy[s.name]['st_value']
                else:continue
                u.mem_write(rel['r_offset'],struct.pack('<Q',value))
        plt=e.get_section_by_name('.plt')['sh_addr']
        actors={plt+32+16*i:ss[r['r_info_sym']].name for i,r in enumerate(e.get_section_by_name('.rela.plt').iter_relocations())if ss[r['r_info_sym']].name.startswith('pthread_rwlock_')}
    for at,size in((RAM,0x30000),(STACK,0x10000),(STOP,4096)):u.mem_map(at,size)
    def code(cpu,at,size,_):
        if at in stops:cpu.emu_stop();return
        if at==0xdf8d4:
            logs.append(dict(PC=hex(at),LR=hex(cpu.reg_read(R.UC_ARM64_REG_LR))))
        elif at in actors:trace.append(actors[at])
        else:return
        cpu.reg_write(R.UC_ARM64_REG_X0,0)
        cpu.reg_write(R.UC_ARM64_REG_PC,cpu.reg_read(R.UC_ARM64_REG_LR))
    u.hook_add(UC_HOOK_CODE,code)
    def word(at):return int.from_bytes(u.mem_read(at,4),'little')
    def put(at,v):u.mem_write(at,struct.pack('<I',v))
    def run(at,args=(),end=STOP,extra=()):
        nonlocal stops
        stops={end}
        for i,v in enumerate(args):u.reg_write(getattr(R,'UC_ARM64_REG_X'+str(i)),v)
        for reg,v in extra:u.reg_write(reg,v)
        u.reg_write(R.UC_ARM64_REG_SP,STACK+0x8000);u.reg_write(R.UC_ARM64_REG_LR,STOP)
        u.emu_start(at,0xffffffffffffffff,count=150000)
        assert u.reg_read(R.UC_ARM64_REG_PC)==end,hex(u.reg_read(R.UC_ARM64_REG_PC))
        return u.reg_read(R.UC_ARM64_REG_W0)
    native=(TASK/'native-photo-loop-01/MPR-run-13/native-default-stillRecParam.bin').read_bytes()
    frame=RAM+0x1000;param=frame+0x268;info=RAM+0x10000;output=RAM+0x14000;flag=RAM+0x18000;input_at=RAM+0x20000;copied=RAM+0x21000
    report=dict(passed=False,scope='ORIGINAL_AP_SETTING_TO_MPR_FORMAT_GATE',cases=[],
        default_source='MPR-run-13/native-default-stillRecParam.bin',logs=logs,OS_lock_calls=trace)
    try:
        u.mem_write(param,native);assert word(param+0x48)==0
        args=(param,0,info,output,flag)
        rejected=run(0xe3edc,args);assert rejected==3
        report['default_rejection']=dict(field48=0,result=rejected,branch='E3FAC..E3FEC',
            precedes_ISP_encoding_and_file_write=True)
        for setting in(0,1):
            u.mem_write(param,native);put(input_at+0x20,setting)
            # Native AP producer: setting index at input+20 chooses1/2,
            # native store writes stillRecParam+48. No MPR output injection.
            run(AP+0x355df80,end=AP+0x355e03c,extra=((R.UC_ARM64_REG_X19,input_at),(R.UC_ARM64_REG_X29,frame)))
            value=word(param+0x48);assert value==(1 if setting==0 else 2)
            # Native setter's publication slice; full setter locking/media
            # reconfiguration is outside this check, not replaced by success.
            run(0xf398c,end=0xf39a4,extra=((R.UC_ARM64_REG_X20,param),))
            assert run(0xf2d20,(copied,))==0
            assert bytes(u.mem_read(copied,0x2a8))==bytes(u.mem_read(param,0x2a8))
            run(0xe3edc,(copied,0,info,output,flag),end=0xe400c)
            report['cases'].append(dict(AP_input_field20=setting,MPR_field48_by_original_AP=value,
                original_MPR_setter_copy_and_whole_getter_executed=True,format_gate_reached='E400C'))
        report.update(passed=True,previous_Capture_fixture_missing_normal_parameter_publication=True,
            full_AP_setting_translation_or_whole_setter=False,complete_native_Capture_FIFO=False,
            ISP_or_pixels_or_encoding_or_file_write=False,firmware_modified=False,
            OS_locks_are_interfaces=True,full_MPR_backend_initialization_not_repeated=True)
    except Exception:
        report.update(error=traceback.format_exc(),PC=hex(u.reg_read(R.UC_ARM64_REG_PC)));raise
    finally:(out/'report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    print(json.dumps(audit(a.output),indent=2))
