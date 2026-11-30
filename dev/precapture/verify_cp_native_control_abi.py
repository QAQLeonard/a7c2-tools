"""Execute slot0 admission against its actual typed callback prefix."""
import argparse,json,struct
from pathlib import Path
from support.build import compile_shared
from support.elf import image_loader,MEM,STACK,STOP
from verify_cp_native_hook_pipeline import layout
from unicorn import arm_const as R

def verify(zig,out):
    out.mkdir(exist_ok=False);native=Path(__file__).resolve().parents[2]/'src/camera_runtime/native'
    elf=out/'control-admission.elf'
    compile_shared(zig,'arm',elf,[native/'cp_native_hook_directory.c'],optimization='-O2')
    u,symbols=image_loader(elf,'arm',('cp_native_hook_initialize','cp_native_hook_bind'))
    for page in range(MEM+4096,MEM+0x6000,4096):u.mem_map(page,4096)
    _,sf=layout(elf,'cp_feature_slot');_,lf=layout(elf,'cp_feature_loader')
    _,rf=layout(elf,'cp_heap_region');_,pf=layout(elf,'cp_code_publication')
    directory,loader,slot,state,code=MEM,MEM+0x400,MEM+0x800,MEM+0x2000,MEM+0x4000
    def put(at,v):u.mem_write(at,struct.pack('<I',v))
    def word(at):return struct.unpack('<I',u.mem_read(at,4))[0]
    def run(name,args):
        sp=STACK+0x3000
        for i,v in enumerate(args):
            if i<4:u.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),v)
            else:put(sp+(i-4)*4,v)
        u.reg_write(R.UC_ARM_REG_SP,sp);u.reg_write(R.UC_ARM_REG_LR,STOP)
        u.emu_start(symbols[name],STOP,count=1000)
        assert u.reg_read(R.UC_ARM_REG_PC)==STOP
        v=u.reg_read(R.UC_ARM_REG_R0);return v if v<0x80000000 else v-0x100000000
    def reset():
        u.mem_write(MEM,bytes(0x6000));run('cp_native_hook_initialize',(directory,))
        put(loader+lf['slots'],slot);put(loader+lf['capacity'],1)
        for field,v in (('owner',7),('nonce',8),('phase',4),('state_bytes',116)):put(slot+sf[field],v)
        put(slot+sf['state_region']+rf['base'],state)
        put(slot+sf['code_region']+rf['base'],code)
        put(slot+sf['publication']+pf['payload_bytes'],64)
        for i,v in enumerate((0x34504350,code,code+4,code+60,code+8)):put(state+96+i*4,v)
    cases=[]
    for name,edit,expected,offset in (
        ('valid',lambda:None,0,0),
        ('old_96_byte_state',lambda:put(slot+sf['state_bytes'],96),-95,0),
        ('old_prefix',lambda:put(state+96,0),-95,0),
        ('v1_prefix',lambda:put(state+96,0x31504350),-95,0),
        ('v2_prefix',lambda:put(state+96,0x32504350),-95,0),
        ('v3_prefix',lambda:put(state+96,0x33504350),-95,0),
        ('v1_size',lambda:put(slot+sf['state_bytes'],112),-95,0),
        ('bad_configuration_callback',lambda:put(state+112,code+64),-95,0),
        ('unaligned_frame_callback',lambda:put(state+100,code+1),-95,0),
        ('callback_before_code',lambda:put(state+104,code-4),-95,0),
        ('callback_past_code',lambda:put(state+108,code+64),-95,0),
        ('empty_payload',lambda:put(slot+sf['publication']+pf['payload_bytes'],0),-95,0),
        ('short_payload',lambda:put(slot+sf['publication']+pf['payload_bytes'],3),-95,0),
        ('shifted_state_prefix',lambda:None,-22,4),
        ('not_ready',lambda:put(slot+sf['phase'],3),-19,0)):
        reset();edit();status=run('cp_native_hook_bind',(directory,loader,7,8,0,offset))
        assert status==expected,(name,status,expected)
        assert word(directory+8)==(state if expected==0 else 0)
        cases.append(dict(case=name,status=status,published=expected==0))
    reset();assert run('cp_native_hook_bind',(directory,loader,7,8,0,0))==0
    assert run('cp_native_hook_bind',(directory,loader,7,8,0,0))==0
    report=dict(camera_IO=False,installed=False,admission_cases=len(cases),
        rejected_prefixes_never_published=True,idempotent_valid_binding=True,cases=cases)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.zig,a.output),indent=2))
