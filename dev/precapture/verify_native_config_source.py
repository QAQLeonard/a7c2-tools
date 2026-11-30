"""Current duration bridge plus retained historical source-lease verifier.
The historical body is callable only explicitly for its original artifacts;
the CLI now verifies the current non-mutating native configuration bridge.
"""
import argparse,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_MEM_WRITE,UC_PROT_READ,UC_PROT_EXEC
from unicorn import arm_const as R

BASE,QUEUE,SOURCE=0x108000,0x1a45c70,0x1a53496
STATE,LEASE,STACK,STOP,CODE=0x33000000,0x33002000,0x34000000,0x35000000,0x36000000
def verify_source_lease_legacy(module,cp,donor,out):
    out.mkdir(exist_ok=False);meta=json.loads((module/'feature.private.json').read_text())
    with (module/'precapture-control.elf').open('rb') as f:
        e=ELFFile(f);symbol=next(s for s in e.get_section_by_name('.symtab').iter_symbols() if s.name=='precapture_native_config_apply')
        apply=CODE+symbol['st_value']-meta['ELF_code_origin']
    b=cp.read_bytes();u=Uc(UC_ARCH_ARM,UC_MODE_ARM)
    for at,size in ((BASE,(len(b)+4095)&~4095),(0x1a44000,8192),(0x1a53000,4096),
        (STATE,0x4000),(STACK,0x4000),(STOP,4096),(CODE,16384)):u.mem_map(at,size)
    u.mem_write(BASE,b)
    code=bytearray((module/meta['code_file']).read_bytes());struct.pack_into('<I',code,meta['state_binding']['offset'],STATE)
    u.mem_write(CODE,bytes(code));u.mem_protect(CODE,16384,UC_PROT_READ|UC_PROT_EXEC)
    def put(at,*v):u.mem_write(at,struct.pack('<'+'I'*len(v),*v))
    def words(at,n):return struct.unpack('<'+'I'*n,u.mem_read(at,n*4))
    def call(at,*args):
        for reg,value in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args):u.reg_write(reg,value)
        u.reg_write(R.UC_ARM_REG_SP,STACK+0x3000);u.reg_write(R.UC_ARM_REG_LR,STOP)
        for i,value in enumerate(args[4:]):put(STACK+0x3000+i*4,value)
        u.emu_start(at,STOP,count=200000)
        assert u.reg_read(R.UC_ARM_REG_PC)==STOP
        return u.reg_read(R.UC_ARM_REG_R0)
    assert call(CODE+meta['exports']['cp_precapture_initialize'],STATE)==0
    def reset(source=0):
        u.mem_write(LEASE,bytes(16));call(0xb11ccf)
        u.mem_write(SOURCE,struct.pack('<H',source))
    writes=[]
    def watch(cpu,access,at,size,value,unused):
        if QUEUE+20<=at<QUEUE+28:writes.append(dict(PC=hex(cpu.reg_read(R.UC_ARM_REG_PC)),address=hex(at),value=value))
    u.hook_add(UC_HOOK_MEM_WRITE,watch)
    reset();put(QUEUE+20,0,100);writes.clear();call(0xb11b29)
    assert words(QUEUE+20,2)==(1,0)
    overwritten=list(writes)
    def lease(generation,duration):return call(apply,LEASE,QUEUE,SOURCE,generation,duration,0xb11d33)
    cases=[]
    for source in (0,0x3201,0x1900):
        reset(source);call(0xb11b29);original=words(QUEUE+20,2)
        flags=bytes(u.mem_read(SOURCE-2,2))
        assert lease(1,100)==1 and words(QUEUE+20,2)==(0,100)
        assert bytes(u.mem_read(SOURCE,2))==b'\x01\x0a'
        call(0xb11b29)
        assert words(QUEUE+20,2)==(0,100),'Later original callback must not restore count/zero'
        assert lease(2,0)==1 and words(QUEUE+20,2)==original
        assert bytes(u.mem_read(SOURCE,2))==struct.pack('<H',source)
        assert bytes(u.mem_read(SOURCE-2,2))==flags
        cases.append(dict(previous_source=hex(source),original_policy_limit=original,
            configure_and_late_native_callback=(0,100),OFF_restores_original_source_and_native_configuration=True))
    reset();before=bytes(u.mem_read(QUEUE,52))+bytes(u.mem_read(SOURCE,2))+bytes(u.mem_read(LEASE,16))
    assert lease(1,5)==0xffffffea
    assert before==bytes(u.mem_read(QUEUE,52))+bytes(u.mem_read(SOURCE,2))+bytes(u.mem_read(LEASE,16))
    put(QUEUE+28,1);assert lease(1,100)==0xfffffff0
    put(QUEUE+28,0);assert lease(1,100)==1
    u.mem_write(SOURCE,b'\x02\x33');q=bytes(u.mem_read(QUEUE,52))
    assert lease(2,0)==0xffffff8c and bytes(u.mem_read(SOURCE,2))==b'\x02\x33' and bytes(u.mem_read(QUEUE,52))==q
    # Independent original donor fixture: normal path uses duration argument;
    # only its explicit debug override substitutes F2/F3.
    a=donor.read_bytes();v=Uc(UC_ARCH_ARM,UC_MODE_ARM)
    for at,size in ((BASE,(len(a)+4095)&~4095),(STATE,4096),(0x1938000,4096),(STOP,4096)):v.mem_map(at,size)
    v.mem_write(BASE,a);v.reg_write(R.UC_ARM_REG_R0,STATE);v.reg_write(R.UC_ARM_REG_R1,100);v.reg_write(R.UC_ARM_REG_LR,STOP)
    v.emu_start(0xba5d53,STOP,count=1000)
    assert v.reg_read(R.UC_ARM_REG_PC)==STOP and struct.unpack('<2I',v.mem_read(STATE+0x24,8))==(0,100)
    result=dict(camera_IO=False,original_C2_overwrite_reproduced=True,overwrite_writes=overwritten,
        original_donor_normal_duration_argument=(0,100),cases=cases,
        busy_or_unrepresentable_duration_does_not_write=True,foreign_source_not_overwritten=True,
        original_configuration_function_executed=True,sensor_or_crash_causality_verified=False)
    (out/'report.private.json').write_text(json.dumps(result,indent=2));return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('module','cp','donor','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--gateways',type=Path,required=True)
    a=p.parse_args()
    from verify_cp_native_configuration_bridge import verify
    print(json.dumps(verify(a.cp,a.module,a.gateways,a.output),indent=2))
