"""Compare the C2 port with original A1 queue decisions and RAW accounting.

Queue removal and the native accounting notification are explicit actors.
Original error classifiers execute; no sensor/pixel/card/OS completion is
supplied. Inputs are synthetic metadata, not measurements of a camera.
"""
import argparse,itertools,json,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as R
from support.build import compile_shared
from support.elf import image_loader,MEM,STACK,STOP

BASE=0x108000
QUEUE,NODES,HOLDERS,FRAMES=0x38000000,0x38001000,0x38002000,0x39000000
DEBUG,POLICY,MANAGER=0x19386ac,0x19acc14,0x19245a8


def put(u,at,*words):u.mem_write(at,struct.pack('<'+'I'*len(words),*words))
def get(u,at):return struct.unpack('<I',u.mem_read(at,4))[0]


def verify(zig,cp,donor,out):
    out.mkdir(exist_ok=False)
    root=Path(__file__).parent;elf=out/'pressure.elf'
    compile_shared(zig,'arm',elf,[root/'cp_retention_pressure.c'])
    c,symbols=image_loader(elf,'arm',('pc_retention_prune','pc_retention_raw_remaining'))
    # The donor uses native Thumb UDIV. A9's Unicorn profile lacks that
    # instruction; A15 executes it directly, without a division actor.
    a=Uc(UC_ARCH_ARM,UC_MODE_THUMB);a.ctl_set_cpu_model(R.UC_CPU_ARM_CORTEX_A15)
    for u,path in ((c,cp),(a,donor)):
        raw=path.read_bytes();u.mem_map(BASE,(len(raw)+4095)&~4095);u.mem_write(BASE,raw)
        for at,size in ((QUEUE,0x4000),(FRAMES,0x50000),(DEBUG&~4095,4096),
                        (POLICY&~4095,4096),(MANAGER&~4095,4096)):
            u.mem_map(at,size)
    a.mem_map(STACK,0x10000);a.mem_map(STOP,4096)
    discarded={id(a):[],id(c):[]};notifications=[]

    def actor(u,at,size,_):
        if at in (0x4c1720,0x47a418):
            assert u.reg_read(R.UC_ARM_REG_R0)==QUEUE and u.reg_read(R.UC_ARM_REG_R1)==1
            count=get(u,QUEUE+12);assert count
            node=get(u,QUEUE+4);nxt=get(u,node)
            discarded[id(u)].append(get(u,get(u,node+8)))
            put(u,QUEUE+4,nxt);put(u,nxt+4,QUEUE+4);put(u,QUEUE+12,count-1)
            if count==1:put(u,QUEUE+8,QUEUE+4)
        elif at==0x4fd920:
            notifications.append(tuple(u.reg_read(r)for r in
                (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2)))
            u.reg_write(R.UC_ARM_REG_R0,0)
        else:return
        u.reg_write(R.UC_ARM_REG_PC,u.reg_read(R.UC_ARM_REG_LR))
    a.hook_add(UC_HOOK_CODE,actor);c.hook_add(UC_HOOK_CODE,actor)

    def call(u,entry,*args,extra=()):
        regs=(R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3)
        for r,value in zip(regs,args):u.reg_write(r,value)
        sp=STACK+0x3000
        if extra:put(u,sp,*extra)
        u.reg_write(R.UC_ARM_REG_SP,sp);u.reg_write(R.UC_ARM_REG_LR,STOP)
        u.emu_start(entry,STOP,count=20000)
        assert u.reg_read(R.UC_ARM_REG_PC)==STOP,'Unfinished original dependency: '+hex(u.reg_read(R.UC_ARM_REG_PC))
        assert u.reg_read(R.UC_ARM_REG_SP)==sp

    def fixture(u,count,cap,raw,mins,age,policy=0,limit=5,error=0,now=10000000):
        u.mem_write(QUEUE,bytes(0x4000));u.mem_write(FRAMES,bytes(0x50000))
        discarded[id(u)].clear();head=QUEUE+4
        put(u,head,NODES if count else head,NODES+(count-1)*12 if count else head,count)
        at=0x24 if u is a else 0x14;put(u,QUEUE+at,policy,limit,1)
        for n in range(count):
            node=NODES+12*n;holder=HOLDERS+4*n;frame=FRAMES+0x8000*n
            put(u,node,node+12 if n+1<count else head,node-12 if n else head,holder)
            put(u,holder,frame)
            put(u,frame+(0xbdc if u is a else 0xb98),(now-age)&0xffffffff)
            put(u,frame+(0x633c if u is a else 0x617c),error if n==count-1 else 0)
            if u is a:put(u,frame+0x68b4,now,cap,raw)
            else:put(u,frame+0x66f4,now)
        if u is a:
            u.mem_write(DEBUG,bytes(256));u.mem_write(POLICY,bytes(256))
            u.mem_write(POLICY+0xf0,bytes(mins))
        else:put(u,MEM,cap,raw,mins[0]|mins[1]<<8)

    cases=0
    inputs=itertools.product(range(6),(0,1,2,8,0xffffffff),
        (0,1,2,8,0xffffffff),((0,0),(1,1),(2,3)),(1,9999,10000,10001,0x80000001))
    for count,cap,raw,mins,age in inputs:
        for u in (a,c):fixture(u,count,cap,raw,mins,age)
        call(a,0x4c142d,QUEUE);call(c,symbols['pc_retention_prune'],QUEUE,MEM)
        assert discarded[id(a)]==discarded[id(c)],(count,cap,raw,mins,age)
        assert get(a,QUEUE+12)==get(c,QUEUE+12)
        cases+=1
    specials=0
    for policy,count,limit,error,now,age in itertools.product(
            (0,1,2),range(6),(0,1,2,4),(0,1,2,4,7,8),
            (10000000,0x20,0xfffffff0),(1,10000,10001)):
        for u in (a,c):fixture(u,count,0,0,(2,3),age,policy,limit,error,now)
        call(a,0x4c142d,QUEUE);call(c,symbols['pc_retention_prune'],QUEUE,MEM)
        assert discarded[id(a)]==discarded[id(c)],(policy,count,limit,error,hex(now),age)
        specials+=1
    raw_cases=0
    for kind,event,first,second,capacity,extra in itertools.product(
            (0x50504,0x50505,0x5056e,0x31e,0x320,0x99999),(0,1,2),
            (0,4),(0,2),(0,4,17),(0,1,5)):
        put(a,MANAGER+0x1c,first,second,capacity);put(a,QUEUE,0x12345678)
        notifications.clear()
        call(a,0x4be909,event,kind,QUEUE,extra)
        assert len(notifications)==1
        after=struct.unpack('<3I',a.mem_read(MANAGER+0x1c,12));put(c,MEM+32,0x12345678)
        call(c,symbols['pc_retention_raw_remaining'],kind,*after,extra=(extra,MEM+32))
        assert get(a,QUEUE)==get(c,MEM+32),(hex(kind),event,after,extra)
        raw_cases+=1
    report=dict(camera_IO=False,installed=False,complete_precapture=False,
        original_A1_vs_C2_pressure_and_time_cases=cases,
        count_error_and_timestamp_wrap_cases=specials,RAW_projection_cases=raw_cases,
        original_error_classifiers_executed=True,donor_instruction_CPU='Cortex-A15 (UDIV support)',
        dequeue_and_accounting_notification_are_explicit_actors=True,
        physical_threshold_defaults_and_second_reserve_not_bound=True,
        pixel_processing_card_save_and_final_image_release_tested=False)
    (out/'report.private.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','cp','donor','output'):p.add_argument('--'+n,type=Path,required=True)
    x=p.parse_args();print(json.dumps(verify(x.zig,x.cp,x.donor,x.output),indent=2))
