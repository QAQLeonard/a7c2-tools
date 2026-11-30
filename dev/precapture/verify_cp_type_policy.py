"""Compare a compiled missing decision with both native type functions.

C2's original prefix and debug tail execute. Only the missing branch is
supplied by the compiled adapter, including the source-qualified C2 latch
write. Mapped input/global RAM is a fixture, not a camera installation.
"""
import argparse,itertools,json,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as R
from support.build import compile_shared
from support.elf import image_loader,MEM,STACK,STOP

def verify(zig,cp,donor,out):
    out.mkdir(exist_ok=False);root=Path(__file__).parent
    elf=out/'type-policy.elf';compile_shared(zig,'thumb',elf,
        [root/'cp_type_policy.c',root/'cp_native_type_policy.c'])
    policy,symbols=image_loader(elf,'thumb',('precapture_native_type_missing_decision',))
    policy.mem_map(0x1aa4000,4096);policy.mem_map(0x1ad4000,4096)
    S,T=0x40000000,0x50000000;models=[]
    for name,path,entry,boundary,flag,debug in (
        ('C2',cp,0x351a48,0x351a78,0x1aa4b4a,0x1ad4270),
        ('A1II',donor,0x379ed8,0,0x198d2bc,0x19bb8a5)):
        raw=path.read_bytes();u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
        u.mem_map(0x108000,(len(raw)+4095)&~4095);u.mem_write(0x108000,raw)
        for page in sorted({S,T,flag&~4095,debug&~4095,0x19bb000}):u.mem_map(page,4096)
        def diagnostic_actor(cpu,address,size,targets):
            if address in targets:
                cpu.reg_write(R.UC_ARM_REG_R0,0)
                cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
        targets=(0x627a2c,0x61f068,0x877b0c) if name=='C2' else (0x6798d0,0x670f0c,0x8dae10)
        u.hook_add(UC_HOOK_CODE,diagnostic_actor,user_data=targets)
        models.append((name,u,entry,boundary,flag,debug))
    fixture=[None];clear_state=[0]
    def native_missing_boundary(cpu,address,size,_):
        if address!=0x351a78:return
        args,enable,half=fixture[0]
        native=cpu.reg_read(R.UC_ARM_REG_R4)
        policy.mem_write(MEM,struct.pack('<6I',args[0],args[2],args[3],enable,half,native))
        policy.mem_write(0x1aa4b4e,struct.pack('<H',half));policy.mem_write(0x1ad46c1,b'\xa5')
        for reg,value in ((R.UC_ARM_REG_R0,MEM),(R.UC_ARM_REG_R1,half),(R.UC_ARM_REG_R2,MEM+20),
                (R.UC_ARM_REG_SP,STACK+0x3000),(R.UC_ARM_REG_LR,STOP|1)):policy.reg_write(reg,value)
        policy.emu_start(symbols['precapture_native_type_missing_decision'],STOP,count=100)
        assert policy.reg_read(R.UC_ARM_REG_PC)==STOP
        clear_state[0]=policy.reg_read(R.UC_ARM_REG_R0)
        assert bytes(policy.mem_read(0x1ad46c1,1))==(b'\0' if clear_state[0] else b'\xa5')
        candidate=struct.unpack('<I',policy.mem_read(MEM+20,4))[0]
        if not clear_state[0]:assert candidate==native
        cpu.reg_write(R.UC_ARM_REG_R4,candidate)
    models[0][1].hook_add(UC_HOOK_CODE,native_missing_boundary)
    count=adjusted=ordinary=0
    for args,enable,half,debug_value,override in itertools.product(
            itertools.product((0,1,2),repeat=4),(0,1,2),(0,1),(0,0x80,0x81,0x84),(None,0,1,2,3,4,5)):
        outputs=[];clear=0
        for name,u,entry,boundary,flag,debug in models:
            u.mem_write(flag+4,struct.pack('<H',half));u.mem_write(debug,bytes([debug_value]))
            u.mem_write(0x19bbd31,b'\xa5')
            u.mem_write(S+0x800,struct.pack('<6I',int(override is not None),override or 0,0,enable,0,0))
            for reg,value in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args):u.reg_write(reg,value)
            u.reg_write(R.UC_ARM_REG_SP,S+0x800);u.reg_write(R.UC_ARM_REG_LR,T|1)
            fixture[0]=(args,enable,half)
            u.emu_start(entry|1,T,count=200)
            clear=clear_state[0]
            assert u.reg_read(R.UC_ARM_REG_PC)==T
            outputs.append(u.reg_read(R.UC_ARM_REG_R0))
            if name=='A1II':assert bytes(u.mem_read(0x19bbd31,1))==(b'\0' if clear else b'\xa5')
        assert outputs[0]==outputs[1],(args,enable,half,debug_value,outputs)
        count+=1;adjusted+=clear;ordinary+=enable==0
    report=dict(camera_IO=False,compiled_ARM_policy_cases=count,missing_branch_cases=adjusted,
        disabled_cases_preserved=ordinary,native_prefix_and_debug_tail_executed=True,
        all_results_and_clear_intents_equal_original_donor=True,
        all_six_native_profile_overrides_executed=True,diagnostic_format_length_and_log_calls_are_actors=True,native_latch_C2_address='0x1ad46c1',
        compiled_native_latch_write_matches_donor=True,call_site_bridge_not_installed=True,
        actual_type1_failure_not_claimed_fixed=True,installed=False)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','cp','donor','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.zig,a.cp,a.donor,a.output),indent=2))
