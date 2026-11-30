"""Execute both original cache getters and the source-bound C2 candidate."""
import argparse,itertools,json,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as R

STACK,STOP=0x34000000,0x35000000

def verify(cp,donor,gateways,out):
    out.mkdir(exist_ok=False);models=[];gm=json.loads((gateways/'gateways.private.json').read_text())
    window=next(w for w in gm['windows'] if w['name']=='native_parameter_cache_ID_exception')
    for name,path,entry,cache,flag,log in (
            ('C2',cp,0xb0e1a4,0x171f4d8,0xd97,0xb4457a),
            ('A1II',donor,0xba2402,0x15ff170,0xf47,0xbd9e8c),
            ('candidate',cp,0xb0e1a4,0x171f4d8,0xd97,0xb4457a)):
        raw=path.read_bytes();u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
        u.mem_map(0x108000,(len(raw)+4095)&~4095);u.mem_write(0x108000,raw)
        for at,n in ((cache&~4095,8192),(STACK,0x4000),(STOP,4096)):u.mem_map(at,n)
        if name=='candidate':u.mem_write(entry,bytes.fromhex(window['after']))
        state=dict(calls=[],log=log)
        def logger(cpu,at,size,s):
            if at!=s['log']:return
            regs=[cpu.reg_read(x) for x in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3)]
            requested=struct.unpack('<I',cpu.mem_read(cpu.reg_read(R.UC_ARM_REG_SP),4))[0]
            s['calls'].append((regs,requested));cpu.reg_write(R.UC_ARM_REG_R0,0);cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
        u.hook_add(UC_HOOK_CODE,logger,user_data=state);models.append((name,u,entry,cache,flag,state))
    cases=exceptions=0
    for cached,requested,enabled in itertools.product((0,1,16,0xffffffff),(0,1,16,0xffffffff),(0,1,2,255)):
        observations=[]
        for name,u,entry,cache,flag,s in models:
            u.mem_write(cache,bytes(0x1000));u.mem_write(cache,struct.pack('<I',cached));u.mem_write(cache+flag,bytes([enabled]))
            before=bytes(u.mem_read(cache,0x1000));s['calls'].clear()
            saved=[0xabc00000+i for i in range(4,12)]
            for i,value in enumerate(saved,4):u.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),value)
            u.reg_write(R.UC_ARM_REG_R0,requested);u.reg_write(R.UC_ARM_REG_SP,STACK+0x3000);u.reg_write(R.UC_ARM_REG_LR,STOP|1)
            u.emu_start(entry|1,STOP,count=200)
            assert u.reg_read(R.UC_ARM_REG_PC)==STOP and u.reg_read(R.UC_ARM_REG_SP)==STACK+0x3000
            assert u.reg_read(R.UC_ARM_REG_R0)==cache+8 and bytes(u.mem_read(cache,0x1000))==before
            assert [u.reg_read(getattr(R,'UC_ARM_REG_R'+str(i))) for i in range(4,12)]==saved
            if s['calls']:assert s['calls'][0][0][3]==cached and s['calls'][0][1]==requested
            observations.append(list(s['calls']))
        assert bool(observations[1])==bool(observations[2])==(cached!=requested and not enabled)
        if not enabled:assert observations[0]==observations[2]
        exceptions+=bool(observations[0]) and not observations[2];cases+=1
    report=dict(camera_IO=False,installed=False,original_getter_cases=cases,
        preserved_off_diagnostic_cases=16,donor_enable_exceptions=exceptions,
        requested_and_cached_IDs_never_written=True,original_pointer_and_stack_ABI_preserved=True,
        all_decisions_match_original_donor=True,C2_off_diagnostic_arguments_unchanged=True,
        diagnostics_are_explicit_actors=True,physical_corruption_cause_unconfirmed=True)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','donor','gateways','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.cp,a.donor,a.gateways,a.output),indent=2))
