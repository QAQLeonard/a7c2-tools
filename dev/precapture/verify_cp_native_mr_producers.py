"""Execute donor publication suffixes versus C2 native getter/guard ports.

Both status getters execute original ROM. Guard provenance also executes the
original parameter initialization/invalidation prefixes; no service succeeds
through an actor. Controller hooks and buffer-side metadata are not installed.
"""
import argparse
import itertools
import json
import struct
from pathlib import Path

from unicorn import UC_HOOK_CODE
from unicorn import arm_const as R
from support.build import compile_shared
from support.elf import image_loader, STACK, STOP
from audit_native_end_preclean import Native

RAM=0x45000000
PUBLISHED=RAM+0x3000
WAIT=RAM+0x2000


def guard_lifecycles(cp,donor,output):
    models=(('C2',Native(cp,output),0xd3b,0x8ad0c6,0x8ad0ec,-192,
             0x8c378a,0x8c37c2,0x2007bb0,0x1350,0x1aa5e4a),
            ('A1II',Native(donor,output),0xdb4,0x916fb0,0x916fd0,-200,
             0x931000,0x93103a,0x1f091a0,0x1640,0x198e5bc))
    initialization=0;invalidations=[]
    for name,n,guard,start,end,delta,reset,reset_end,base,stride,debug in models:
        n.map(RAM,0x4000);n.map(base,stride*3);n.map(debug,4096)
        for initial in (0,1,255):
            n.cpu.mem_write(RAM,bytes([0xa5])*0x2000)
            n.cpu.mem_write(RAM+guard,bytes([initial]))
            n.cpu.mem_write(RAM+0x5d,bytes([initial]))
            before=bytearray(n.cpu.mem_read(RAM,0x2000))
            n.run(start,end,((0,RAM),),stack_delta=delta)
            before[guard]=before[0x5d]=0
            assert bytes(n.cpu.mem_read(RAM,0x2000))==bytes(before)
            initialization+=1
        rows=[]
        for mode,debug_value in itertools.product((0,1,2,0x13,0x18,0x1a,0x21),(0,1)):
            n.cpu.mem_write(base,bytes([0xa5])*(stride*3))
            n.cpu.mem_write(debug+3,bytes([debug_value]))
            n.run(reset,reset_end,((0,mode),),stack_delta=-48)
            flags=[n.cpu.mem_read(base+stride*i+guard,1)[0] for i in range(3)]
            assert flags[0]==1
            # The native selector owns mode-dependent slot choice. Compare
            # the resulting trajectories instead of replacing its result.
            rows.append((mode,debug_value,flags))
        invalidations.append(rows)
    assert invalidations[0]==invalidations[1]
    # The original completion flag is preserved in both parameter layouts;
    # the donor appends its separate MR byte AFTER the original store.
    completions=0
    for _,n,offset,start,end,reg in (
            ('C2',models[0][1],0x7e6,0x898772,0x898778,4),
            ('A1II',models[1][1],0x7e2,0x34d886,0x34d88c,8)):
        for initial in (0,1,255):
            n.cpu.mem_write(RAM,bytes([0xa5])*0x1000)
            n.cpu.mem_write(RAM+offset,bytes([initial]))
            before=bytearray(n.cpu.mem_read(RAM,0x1000))
            n.run(start,end,((reg,RAM),))
            before[offset]=1
            assert bytes(n.cpu.mem_read(RAM,0x1000))==bytes(before)
            completions+=1
    return dict(original_initialization_prefix_cases=initialization,
                original_parameter_invalidation_trajectories=len(invalidations[0])*2,
                original_completion_store_cases=completions,
                C2_guard_D3B_matches_donor_DB4_native_lifecycles=True,
                original_C2_completion_7E6_is_donor_7E2_not_new_MR_7EA=True)


def verify(zig,cp,donor,output):
    output.mkdir(exist_ok=False)
    lifecycle=guard_lifecycles(cp,donor,output)
    elf=output/'mr-producers.elf';root=Path(__file__).resolve().parent
    compile_shared(zig,'arm',elf,[root/'cp_native_mr_wait.c'],optimization='-O2')
    u,symbols=image_loader(elf,'arm',('pc_native_mr_publish_first','pc_native_mr_publish_second'))
    def map_region(at,size):
        for page in range(at&~4095,(at+size+4095)&~4095,4096):
            if not any(lo<=page<=hi for lo,hi,_ in u.mem_regions()):u.mem_map(page,4096)
    for path,spans in ((donor,((0x34d88c,0x1e),(0x34bba6,0x14),
                              (0xb3299a,0x16),(0xb2c32c,12))),
                       (cp,((0xa96df6,0x16),(0xa909b0,12)))):
        raw=path.read_bytes()
        for at,size in spans:
            map_region(at,size);u.mem_write(at,raw[at-0x108000:at-0x108000+size])
    for at,size in ((RAM,0x4000),(0x121d4a0,4),(0x18eced0,0x20),
                    (0x1107178,4),(0x1a03ac0,0x20)):map_region(at,size)
    observed={'reads':0}
    def observe(cpu,at,size,unused):
        if at in (0xb3299a,0xa96df6):observed['reads']+=1
    u.hook_add(UC_HOOK_CODE,observe)
    def put(at,value):u.mem_write(at,struct.pack('<I',value))
    def run(kind,native,blocked,callback,initial,result=0,enabled=0,state=0):
        u.mem_write(RAM+0xdb4,bytes([blocked]));u.mem_write(RAM+0xd3b,bytes([blocked]))
        put(RAM+0x1634,callback)
        u.mem_write(WAIT,struct.pack('<4BIHH',0xa5,0xa5,0xa5,0xa5,callback,59,0xbeef))
        saved_wait=bytes(u.mem_read(WAIT,12))
        u.mem_write(PUBLISHED-1,bytes([0xa5,initial,0x5a]))
        put(0x121d4a0,enabled);put(0x18eced0+0x10,state)
        put(0x1107178,enabled);put(0x1a03ac0+0x10,state)
        sp=STACK+0x3000;put(sp+0x20,result)
        for i in range(13):u.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),0xabc00000+i)
        if native:
            entry=symbols['pc_native_mr_publish_'+kind];end=STOP
            for reg,value in enumerate((WAIT,PUBLISHED,RAM,result)):
                u.reg_write(getattr(R,'UC_ARM_REG_R'+str(reg)),value)
        else:
            entry,end=(0x34d88d,0x34d8aa) if kind=='first' else (0x34bba7,0x34bbba)
            u.reg_write(R.UC_ARM_REG_R5,RAM)
            u.reg_write(R.UC_ARM_REG_R8,PUBLISHED-0x7ea)
            u.reg_write(R.UC_ARM_REG_R11,PUBLISHED-0x40d)
        observed['reads']=0
        u.reg_write(R.UC_ARM_REG_SP,sp);u.reg_write(R.UC_ARM_REG_LR,STOP)
        u.emu_start(entry,end,count=250)
        assert u.reg_read(R.UC_ARM_REG_PC)==end and u.reg_read(R.UC_ARM_REG_SP)==sp
        assert bytes(u.mem_read(WAIT,12))==saved_wait
        if native:
            assert [u.reg_read(getattr(R,'UC_ARM_REG_R'+str(i))) for i in range(4,12)]==[0xabc00000+i for i in range(4,12)]
        data=bytes(u.mem_read(PUBLISHED-1,3));assert data[0]==0xa5 and data[2]==0x5a
        return data[1],observed['reads']
    first=second=0
    for inputs in itertools.product((0,1,255),(0,1,0xffffffff),(0,1,255),
                                    (0,1,255),(0,1,2),(0,1,5,6,0xffffffff)):
        a=run('first',False,*inputs);c=run('first',True,*inputs)
        if a!=c:
            fault=dict(inputs=inputs,original=a,C2=c)
            (output/'failure.private.json').write_text(json.dumps(fault,indent=2));raise AssertionError(fault)
        first+=1
    for inputs in itertools.product((0,1,255),(0,1,0xffffffff),(0,1,255)):
        assert run('second',False,*inputs)==run('second',True,*inputs)
        second+=1
    report=dict(camera_IO=False,installed=False,**lifecycle,
        original_first_producer_vs_C2_native_adapter_cases=first,
        original_second_producer_vs_C2_native_adapter_cases=second,
        original_state_getters_and_conditional_read_order_executed=True,
        new_MR_flag_storage_is_caller_owned=True,native_success_actors=False,
        C2_actual_producer_callers_hooked=False,linked_into_controller=False,
        complete_precapture=False)
    (output/'report.private.json').write_text(json.dumps(report,indent=2));return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','cp','donor','output'):p.add_argument('--'+name,type=Path,required=True)
    args=p.parse_args();print(json.dumps(verify(args.zig,args.cp,args.donor,args.output),indent=2))
