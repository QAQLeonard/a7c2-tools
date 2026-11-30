"""Execute both original parameter callers and the existing C2 helper.

The compiled missing decision changes only the guard passed to that helper.
Downstream initializer/result/tail calls are explicit actors; no image
processing, firmware patch or physical camera operation is supplied.
"""
import argparse,itertools,json,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as R
from support.build import compile_shared
from support.elf import image_loader,MEM as PMEM,STACK as PSTACK,STOP as PSTOP

RECORD,HEADER,OUTPUT,STACK,STOP=0x30000000,0x31000000,0x32000000,0x40000000,0x50000000

def verify(zig,cp,donor,out):
    out.mkdir(exist_ok=False);root=Path(__file__).parent
    elf=out/'parameter-policy.elf';compile_shared(zig,'thumb',elf,[root/'cp_parameter_policy.c'])
    policy,symbols=image_loader(elf,'thumb',('precapture_parameter_skip_initialization',))
    models={}
    for name,path,helper,children in (
        ('C2',cp,0x8b5586,(0x8b4b4a,0x8b4934,0x8ac91c)),
        ('A1II',donor,0x9207e2,(0x91f932,0x91f6d4,0x91661e))):
        raw=path.read_bytes();u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
        u.mem_map(0x108000,(len(raw)+4095)&~4095);u.mem_write(0x108000,raw)
        for at,n in ((RECORD,0x7000),(HEADER,0x7000),(OUTPUT,0x5000),(STACK,0x4000),(STOP,4096)):u.mem_map(at,n)
        state=dict(stop=0,calls=[])
        def actor(cpu,address,size,data):
            state,children=data
            if address==state['stop']:cpu.emu_stop();return
            if address not in children:return
            kind=children.index(address);state['calls'].append(kind)
            cpu.reg_write(R.UC_ARM_REG_R0,(0,0x55667788,0x11223344)[kind])
            cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
        u.hook_add(UC_HOOK_CODE,actor,user_data=(state,children))
        models[name]=(u,helper,state)
    def compiled(enabled,flag,present):
        for reg,value in ((R.UC_ARM_REG_R0,enabled),(R.UC_ARM_REG_R1,flag),
                (R.UC_ARM_REG_R2,present),(R.UC_ARM_REG_SP,PSTACK+0x3000),(R.UC_ARM_REG_LR,PSTOP|1)):policy.reg_write(reg,value)
        policy.emu_start(symbols['precapture_parameter_skip_initialization'],PSTOP,count=100)
        assert policy.reg_read(R.UC_ARM_REG_PC)==PSTOP
        return policy.reg_read(R.UC_ARM_REG_R0)
    def execute(name,variant,enabled,flag,present,mode,preference,ported=False):
        u,helper,state=models[name];state['calls']=[]
        def put(at,value):u.mem_write(at,struct.pack('<I',value))
        for reg in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3,
                R.UC_ARM_REG_R4,R.UC_ARM_REG_R5,R.UC_ARM_REG_R6,R.UC_ARM_REG_R7,
                R.UC_ARM_REG_R8,R.UC_ARM_REG_R9,R.UC_ARM_REG_R10,R.UC_ARM_REG_R11,R.UC_ARM_REG_R12):u.reg_write(reg,0)
        u.mem_write(RECORD,bytes(0x7000));u.mem_write(OUTPUT,b'\xa5'*0x5000);u.mem_write(STACK,bytes(0x4000))
        u.mem_write(RECORD+0x10,bytes([flag]));u.mem_write(RECORD+(0x60 if name=='C2' else 0x68),bytes([present]))
        sp=STACK+0x2000;u.reg_write(R.UC_ARM_REG_SP,sp)
        if name=='C2' and variant==0:
            start,end=0x8b5512,0x8b5544
            registers=((R.UC_ARM_REG_R4,RECORD),(R.UC_ARM_REG_R5,preference),
                (R.UC_ARM_REG_R6,HEADER),(R.UC_ARM_REG_R9,HEADER+0x1e8),
                (R.UC_ARM_REG_R8,OUTPUT),(R.UC_ARM_REG_R10,mode))
        elif name=='C2':
            start,end=0x8b5f96,0x8b5fc6
            registers=((R.UC_ARM_REG_R4,HEADER),(R.UC_ARM_REG_R5,RECORD),
                (R.UC_ARM_REG_R8,HEADER+0x1e8),(R.UC_ARM_REG_R9,OUTPUT),
                (R.UC_ARM_REG_R10,preference),(R.UC_ARM_REG_R12,mode))
        elif variant==0:
            start,end=0x920740,0x920778;put(sp+0x18,OUTPUT)
            registers=((R.UC_ARM_REG_R0,enabled),(R.UC_ARM_REG_R5,RECORD),
                (R.UC_ARM_REG_R9,HEADER),(R.UC_ARM_REG_R6,HEADER+0x200),
                (R.UC_ARM_REG_R8,RECORD+0x21a0),(R.UC_ARM_REG_R11,preference),(R.UC_ARM_REG_R10,mode))
        else:
            start,end=0x921232,0x921264;put(sp+0x14,mode);put(sp+0x18,preference)
            registers=((R.UC_ARM_REG_R0,enabled),(R.UC_ARM_REG_R5,RECORD),
                (R.UC_ARM_REG_R4,HEADER),(R.UC_ARM_REG_R6,OUTPUT),
                (R.UC_ARM_REG_R8,HEADER+0x200),(R.UC_ARM_REG_R9,RECORD+0x21a0))
        for reg,value in registers:u.reg_write(reg,value)
        state['stop']=end;u.emu_start(start|1,STOP,count=200)
        assert u.reg_read(R.UC_ARM_REG_PC)==end;state['stop']=0
        before=tuple(u.reg_read(x) for x in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3))
        stack=bytes(u.mem_read(sp,20))
        if ported:u.reg_write(R.UC_ARM_REG_R1,compiled(enabled,flag,present))
        actual=tuple(u.reg_read(x) for x in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3))
        assert actual[0]==before[0] and actual[2:]==before[2:] and bytes(u.mem_read(sp,20))==stack
        u.reg_write(R.UC_ARM_REG_LR,STOP|1);u.emu_start(helper|1,STOP,count=500)
        assert u.reg_read(R.UC_ARM_REG_PC)==STOP
        return dict(native_guard=before[1],guard=actual[1],other_arguments=(actual[0],actual[2],actual[3]),
            child_calls=list(state['calls']),common_output=bytes(u.mem_read(OUTPUT+0xac,8)).hex(),
            return_value=u.reg_read(R.UC_ARM_REG_R0))
    cases=[];changed=0;disabled=0
    for variant,enabled,flag,present,mode,preference in itertools.product(
            (0,1),(0,1),(0,1,255),(0,1,255),(0,1),(0,1)):
        original=execute('C2',variant,enabled,flag,present,mode,preference)
        donor_result=execute('A1II',variant,enabled,flag,present,mode,preference)
        adjusted=execute('C2',variant,enabled,flag,present,mode,preference,True)
        for key in ('guard','other_arguments','child_calls','common_output','return_value'):assert adjusted[key]==donor_result[key],(variant,enabled,flag,present,mode,preference,key,adjusted,donor_result)
        if not enabled:assert adjusted==original;disabled+=1
        changed+=adjusted['guard']!=original['guard']
        cases.append(dict(variant=variant,enabled=enabled,source_flag=flag,present=present,mode=mode,
            preference=preference,C2=original,A1II=donor_result,adjusted_C2=adjusted))
    report=dict(camera_IO=False,compiled_policy_cases=len(cases),original_native_helper_executions=len(cases)*3,
        changed_guard_cases=changed,disabled_cases_unchanged=disabled,
        both_original_callers_and_C2_helper_executed=True,only_C2_guard_argument_adjusted=True,
        native_downstream_calls_are_explicit_actors=True,physical_corruption_cause_unconfirmed=True,
        call_site_not_installed=True,cases=cases)
    (out/'report.private.json').write_text(json.dumps(report,indent=2))
    return {k:v for k,v in report.items() if k!='cases'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','cp','donor','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.zig,a.cp,a.donor,a.output),indent=2))
