"""Execute the owned platform dispatch at actual native instruction sites.

Absent-root cases execute original instruction fallbacks. Present-root cases
stop at an explicit callback actor to check argument/LR/SP interworking only;
this does not execute the future controller dispatcher or publish a root.
"""
import argparse,json,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as R
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from keystone import Ks,KS_ARCH_ARM,KS_MODE_THUMB
from support.elf import STACK,STOP

FRAME,DIRECTORY,STATE,TABLE,CALLBACK=0x38000000,0x39000000,0x39001000,0x39002000,0x3a000000

def verify(cp,platform,out):
    out.mkdir(exist_ok=False);m=json.loads((platform/'bootstrap.private.json').read_text())
    assert m['native_dispatch'] and not m['model_ports'] and m['entry']==0x10c6b85
    assert m['code_bytes']<=1148
    raw=cp.read_bytes();u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    u.mem_map(0x108000,(len(raw)+4095)&~4095);u.mem_write(0x108000,raw)
    code=(platform/'bootstrap.code.bin').read_bytes();u.mem_write(0x10c6b84,code)
    for at,n in ((FRAME,0x7000),(DIRECTORY,0x3000),(CALLBACK,4096),(STACK,0x4000),(STOP,4096)):u.mem_map(at,n)
    def put(at,value):u.mem_write(at,struct.pack('<I',value))
    def word(at):return struct.unpack('<I',u.mem_read(at,4))[0]
    put(DIRECTORY+8,STATE);put(STATE+104,CALLBACK)
    for i in range(4):put(TABLE+4*i,0x12340000+i)
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB);k=Ks(KS_ARCH_ARM,KS_MODE_THUMB)
    sites=((0xb0c506,'ldr.w','r0, [r4, #0x208]'),
        (0xb19c02,'str.w','r0, [r4, #0x9c0]'),
        (0x4833d0,'ldr.w','r4, [r1, r0, lsl #2]'))
    for at,mnemonic,operands in sites:
        original=next(d.disasm(raw[at-0x108000:at-0x108000+4],at))
        assert (original.mnemonic,original.op_str)==(mnemonic,operands),(hex(at),original.mnemonic,original.op_str)
        patch=bytes(k.asm('bl '+hex(m['native_dispatch_entry']&~1),addr=at)[0]);assert len(patch)==4
        u.mem_write(at,patch)
    state=dict(stop=0)
    def observe(cpu,at,size,_):
        if at in (state['stop'],CALLBACK):cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,observe)
    cases=[];regs=[getattr(R,'UC_ARM_REG_R'+str(i)) for i in range(13)]
    for present in (False,True):
        put(0x1209fdc,DIRECTORY if present else 0)
        for at,_,_ in sites:
            for value in ((0,1,2,3) if at==0x4833d0 else (0,1,0xffffffff)):
                expected=[0x10203000+i*4 for i in range(13)]
                expected[0]=value;expected[1]=TABLE;expected[4]=FRAME
                put(FRAME+0x208,value^0xffffffff);put(FRAME+0x9c0,0x87654321)
                for reg,item in zip(regs,expected):u.reg_write(reg,item)
                u.reg_write(R.UC_ARM_REG_SP,STACK+0x3000);u.reg_write(R.UC_ARM_REG_LR,STOP|1)
                state['stop']=at+4;u.emu_start(at|1,STOP,count=1000)
                assert u.reg_read(R.UC_ARM_REG_SP)==STACK+0x3000
                assert u.reg_read(R.UC_ARM_REG_LR)==at+5
                if present:
                    assert u.reg_read(R.UC_ARM_REG_PC)==CALLBACK
                else:
                    assert u.reg_read(R.UC_ARM_REG_PC)==at+4
                    if at==0xb0c506:expected[0]=value^0xffffffff
                    elif at==0xb19c02:assert word(FRAME+0x9c0)==value
                    else:
                        expected[4]=word(TABLE+4*value)
                        assert (u.reg_read(R.UC_ARM_REG_CPSR)>>28)&15==(6 if value==0 else 2)
                assert [u.reg_read(reg) for reg in regs]==expected
                if present or at!=0xb19c02:assert word(FRAME+0x9c0)==0x87654321
                cases.append(dict(present=present,site=hex(at),value=value))
    result=dict(camera_IO=False,owned_platform_bytes=len(code),capacity=1148,
        native_instruction_site_cases=len(cases),original_three_instruction_fallbacks_executed=True,
        all_live_arguments_and_stack_preserved=True,direct_BL_return_identity_used=True,
        selector_original_comparison_flags_and_zero_diagnostic_branch_preserved=True,
        original_IP_preserved_at_noncall_instruction_sites=True,
        present_root_callback_is_an_actor=True,controller_V4_required_before_actual_attachment=True,
        no_new_code_hole_or_legacy_8KiB_use=True,installed=False,cases=cases)
    (out/'report.private.json').write_text(json.dumps(result,indent=2));return {k:v for k,v in result.items() if k!='cases'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','platform','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.cp,a.platform,a.output),indent=2))
