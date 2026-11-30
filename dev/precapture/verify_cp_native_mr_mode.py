"""Compare native MR reason coordination and observable service ordering.

Original begin/clear functions execute. Diagnostics and service calls are
explicit actors; this test qualifies policy/order, not native queue delivery,
the MR wait implementation, transport, or controller hook installation.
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

MASK=0x1923ea8
PENDING=MASK+4
OPS=0x45000000
CALLBACK=0x45001001
PORTS=(0x45002000,0x45002010,0x45002020,0x45002030)


def verify(zig,donor,output):
    output.mkdir(exist_ok=False);root=Path(__file__).resolve().parent
    elf=output/'mr-mode.elf'
    compile_shared(zig,'arm',elf,[root/'cp_native_mr_mode.c'],optimization='-O2')
    u,symbols=image_loader(elf,'arm',('pc_mr_mode_begin','pc_mr_mode_clear'))
    def map_region(at,size):
        for page in range(at&~4095,(at+size+4095)&~4095,4096):
            if not any(lo<=page<=hi for lo,hi,_ in u.mem_regions()):u.mem_map(page,4096)
    raw=donor.read_bytes()
    for at,size in ((0xba1a00,0x58),(0xba1aae,0x70)):
        map_region(at,size);u.mem_write(at,raw[at-0x108000:at-0x108000+size])
    service_map={0x9378ba:'register',0xb75b52:'set',0xb75baa:'clear',0x94ba78:'reply',
                 **dict(zip(PORTS,('register','set','clear','reply')))}
    for at in [MASK,OPS,CALLBACK,*service_map,0xbd88ac]:map_region(at,4096)
    u.mem_write(OPS,struct.pack('<4I',*PORTS))
    observed={}
    def word(at):return struct.unpack('<I',u.mem_read(at,4))[0]
    def put(at,value):u.mem_write(at,struct.pack('<I',value))
    def snapshot():return word(MASK),u.mem_read(PENDING,1)[0]
    def service(cpu,at,size,unused):
        if at==0xbd88ac:
            cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR));return
        kind=service_map.get(at)
        if kind is None:return
        arg=cpu.reg_read(R.UC_ARM_REG_R0) if kind!='reply' else None
        if kind=='register':
            assert arg in (CALLBACK,0xba1a59)
            arg=CALLBACK # Normalize observer identity; do not change ROM/R0.
        observed['events'].append((kind,arg,snapshot()))
        # Explicit reentry model: test that begin rereads the mask after
        # calling its register service, rather than using an early snapshot.
        if kind=='register' and observed['register_mask'] is not None:
            put(MASK,observed['register_mask'])
        cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
    u.hook_add(UC_HOOK_CODE,service)
    def run(kind,native,reason,mask,pending,register_mask=None):
        put(MASK,mask);u.mem_write(PENDING,bytes([pending]))
        observed.update(events=[],register_mask=register_mask)
        sp=STACK+0x3000
        for i in range(13):u.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),0xabc00000+i)
        if native:
            entry=0xba1a01 if kind=='begin' else 0xba1aaf
            args=(reason,)
        else:
            entry=symbols['pc_mr_mode_'+kind]
            args=(reason,PENDING,MASK,CALLBACK,OPS) if kind=='begin' else (reason,PENDING,MASK,OPS)
        for i,value in enumerate(args):
            if i<4:u.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),value)
            else:put(sp+(i-4)*4,value)
        u.reg_write(R.UC_ARM_REG_SP,sp);u.reg_write(R.UC_ARM_REG_LR,STOP)
        u.emu_start(entry,STOP,count=400)
        assert u.reg_read(R.UC_ARM_REG_PC)==STOP and u.reg_read(R.UC_ARM_REG_SP)==sp
        assert [u.reg_read(getattr(R,'UC_ARM_REG_R'+str(i))) for i in range(4,12)]==[0xabc00000+i for i in range(4,12)]
        return snapshot(),observed['events'][:]
    cases=0
    for kind,reason,mask,pending in itertools.product(('begin','clear'),(0,1,2,4,6),(0,1,2,4,6,0x10000),(0,1,255)):
        mutations=(None,0,4) if kind=='begin' and reason==2 else (None,)
        for mutate in mutations:
            a=run(kind,True,reason,mask,pending,mutate)
            c=run(kind,False,reason,mask,pending,mutate)
            if a!=c:
                fault=dict(kind=kind,reason=reason,mask=mask,pending=pending,reentry_mask=mutate,original=a,port=c)
                (output/'failure.private.json').write_text(json.dumps(fault,indent=2));raise AssertionError(fault)
            if kind=='begin':assert not any(e[0]=='reply' for e in c[1])
            if kind=='clear' and reason!=2:assert not any(e[0]=='reply' for e in c[1])
            cases+=1
    report=dict(camera_IO=False,installed=False,original_begin_clear_policy_cases=cases,
        service_order_and_state_at_each_call_match=True,mode_mask_reread_after_register=True,
        ordinary_clear_preserves_MR_reason_while_pending=True,reply_only_from_MR_clear=True,
        diagnostics_and_register_event_reply_services_are_actors=True,
        native_queue_delivery_executed=False,linked_into_controller=False,complete_precapture=False)
    (output/'report.private.json').write_text(json.dumps(report,indent=2));return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','donor','output'):p.add_argument('--'+name,type=Path,required=True)
    args=p.parse_args();print(json.dumps(verify(args.zig,args.donor,args.output),indent=2))
