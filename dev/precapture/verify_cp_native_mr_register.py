"""Compare MR registration with complete original935b0e, including reentry.

Native getters run on explicit RAM; the callback is an observation actor.
No native completion slot, queue, transport or hardware is exercised.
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

OWNER=0x1f1b920
STATE=OWNER+0x1630
FORCED=OWNER+0x5e0
CALLBACK=0x45001000


def verify(zig,donor,cp,output):
    output.mkdir(exist_ok=False)
    root=Path(__file__).resolve().parent
    elf=output/'mr-register.elf'
    compile_shared(zig,'arm',elf,[root/'cp_native_mr_wait.c'],optimization='-O2')
    u,symbols=image_loader(elf,'arm',('pc_mr_wait_register','pc_native_mr_wait_register'))
    pages=set()
    def map_region(at,size):
        for page in range(at&~4095,(at+size+4095)&~4095,4096):
            if page not in pages and not any(lo<=page<=hi for lo,hi,_ in u.mem_regions()):
                u.mem_map(page,4096)
            pages.add(page)
    for path,spans in ((donor,((0x935b0e,0x46),(0x8dade8,10),(0xb9bedc,12))),
                       (cp,((0xb08868,12),))):
        raw=path.read_bytes()
        for at,size in spans:
            map_region(at,size);u.mem_write(at,raw[at-0x108000:at-0x108000+size])
    for at,size in ((OWNER,0x2000),(0x1a07000,4096),(0x1b1d000,4096),(CALLBACK,4096)):
        map_region(at,size)
    u.mem_write(CALLBACK,b'\x70\x47')
    observed={}
    def put(at,value):u.mem_write(at,struct.pack('<I',value))
    def snapshot():
        return bytes(u.mem_read(STATE,12)).hex(),bytes(u.mem_read(FORCED,4)).hex()
    def observe(cpu,at,size,unused):
        if at in (0xb9bedc,0xb08868):observed['reads']+=1
        if at!=CALLBACK:return
        observed['callbacks'].append(snapshot())
        if observed['mutate']:
            # Registration differs from update: an inactive callback's new
            # pending/callback values survive; forced and ticks are reset.
            cpu.mem_write(STATE,b'\x7f')
            put(STATE+4,CALLBACK+0x41)
            cpu.mem_write(STATE+8,struct.pack('<H',123))
            put(FORCED,2)
    u.hook_add(UC_HOOK_CODE,observe)
    def run(entry,inputs):
        active,pending,old_callback,age,force,mutate=inputs
        u.mem_write(STATE,struct.pack('<4BIHH',pending,0xa5,0x5a,0xff,old_callback,age,0xbeef))
        put(FORCED,force)
        u.mem_write(0x1a07042,bytes([active]))
        u.mem_write(0x1b1dea5,bytes([active]))
        observed.update(reads=0,callbacks=[],mutate=mutate)
        sp=STACK+0x3000
        for i in range(13):u.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),0xabc00000+i)
        args=(CALLBACK|1,) if entry==0x935b0f else (STATE,FORCED,CALLBACK|1,active)
        for i,value in enumerate(args):u.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),value)
        u.reg_write(R.UC_ARM_REG_SP,sp);u.reg_write(R.UC_ARM_REG_LR,STOP)
        u.emu_start(entry,STOP,count=500)
        assert u.reg_read(R.UC_ARM_REG_PC)==STOP and u.reg_read(R.UC_ARM_REG_SP)==sp
        assert [u.reg_read(getattr(R,'UC_ARM_REG_R'+str(i))) for i in range(4,12)]==[0xabc00000+i for i in range(4,12)]
        return snapshot(),observed['callbacks'][:],observed['reads']
    cases=0
    for inputs in itertools.product((0,1,2,255),(0,1,255),(0,CALLBACK+0x81),
                                    (0,59,65535),(0,1,2),(False,True)):
        original=run(0x935b0f,inputs)
        generic=run(symbols['pc_mr_wait_register'],inputs)
        native=run(symbols['pc_native_mr_wait_register'],inputs)
        if generic[:2]!=original[:2] or generic[2] or native!=original:
            fault=dict(inputs=inputs,original=original,generic=generic,native=native)
            (output/'failure.private.json').write_text(json.dumps(fault,indent=2))
            raise AssertionError(fault)
        cases+=1
    report=dict(camera_IO=False,installed=False,original_full_registration_cases=cases,
        original_and_C2_activity_getters_executed=True,
        callback_before_forced_and_age_reset_and_reentry_preserved=True,
        existing_callback_and_padding_preserved_on_inactive_branch=True,
        native_completion_slots_used=False,linked_into_controller=False,
        native_C2_caller_fields_bound=False,complete_precapture=False)
    (output/'report.private.json').write_text(json.dumps(report,indent=2));return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','donor','cp','output'):p.add_argument('--'+name,type=Path,required=True)
    args=p.parse_args();print(json.dumps(verify(args.zig,args.donor,args.cp,args.output),indent=2))
