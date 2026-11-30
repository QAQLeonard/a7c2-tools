"""Execute the complete donor MR latch and compare owned-state C2 ports.

All state is explicit RAM. Original activity getters execute; no native call
is made successful, and this does not establish a live controller call site.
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

RAM=0x45000000


def verify(zig,donor,cp,output):
    output.mkdir(exist_ok=False)
    root=Path(__file__).resolve().parent
    elf=output/'mr-latch.elf'
    compile_shared(zig,'arm',elf,[root/'cp_native_mr_wait.c'],optimization='-O2')
    cpu,symbols=image_loader(elf,'arm',('pc_mr_latch_update','pc_native_mr_latch_update'))
    pages=set()
    def map_region(at,size):
        for page in range(at&~4095,(at+size+4095)&~4095,4096):
            if page not in pages:cpu.mem_map(page,4096);pages.add(page)
    for path,spans in ((donor,((0x90c6ae,0x68),(0xb9bed0,12))),
                       (cp,((0xb0885c,12),))):
        raw=path.read_bytes()
        for at,size in spans:
            map_region(at,size);cpu.mem_write(at,raw[at-0x108000:at-0x108000+size])
    for at,size in ((RAM,4096),(0x19bb000,4096),(0x1a07000,4096),(0x1b1d000,4096)):map_region(at,size)
    observed={'reads':0}
    def read_getter(uc,at,size,unused):
        if at in (0xb9bed0,0xb0885c):observed['reads']+=1
    cpu.hook_add(UC_HOOK_CODE,read_getter)
    def put(at,value):cpu.mem_write(at,struct.pack('<I',value))
    def run(entry,inputs):
        enabled,first,second,identifier,gate,capturing,pending,requested=inputs
        observed['reads']=0
        cpu.mem_write(0x19bbc94,bytes([pending]))
        cpu.mem_write(RAM+0x100,struct.pack('<H',requested))
        cpu.mem_write(RAM+0x200,struct.pack('<BBH',pending,0xa5,requested))
        cpu.mem_write(0x1a07041,bytes([capturing]))
        cpu.mem_write(0x1b1dea4,bytes([capturing]))
        sp=STACK+0x3000
        for i in range(13):cpu.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),0xabc00000+i)
        args=(enabled,first,second,identifier,gate,RAM+(0x100 if entry==0x90c6af else 0x200),capturing)
        for i,value in enumerate(args):
            if i<4:cpu.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),value)
            else:put(sp+(i-4)*4,value)
        cpu.reg_write(R.UC_ARM_REG_SP,sp);cpu.reg_write(R.UC_ARM_REG_LR,STOP)
        cpu.emu_start(entry,STOP,count=300)
        assert cpu.reg_read(R.UC_ARM_REG_PC)==STOP and cpu.reg_read(R.UC_ARM_REG_SP)==sp
        assert [cpu.reg_read(getattr(R,'UC_ARM_REG_R'+str(i))) for i in range(4,12)]==[0xabc00000+i for i in range(4,12)]
        if entry==0x90c6af:
            state=(bytes(cpu.mem_read(0x19bbc94,1)).hex(),bytes(cpu.mem_read(RAM+0x100,2)).hex())
        else:
            data=bytes(cpu.mem_read(RAM+0x200,4));assert data[1]==0xa5
            state=(data[:1].hex(),data[2:].hex())
        return state,observed['reads']
    cases=0
    for inputs in itertools.product((0,1,2),(0,1,255),(0,1,2),(0,1,255,256,0xffff,0x10000),(0,1),(0,1,2),(0,1,2),(0,1,255,0xffff)):
        original=run(0x90c6af,inputs)
        generic=run(symbols['pc_mr_latch_update'],inputs)
        native=run(symbols['pc_native_mr_latch_update'],inputs)
        if generic[0]!=original[0] or generic[1] or native!=original:
            failure=dict(inputs=inputs,original=original,generic=generic,native_C2=native)
            (output/'failure.private.json').write_text(json.dumps(failure,indent=2))
            raise AssertionError(failure)
        cases+=1
    report=dict(camera_IO=False,installed=False,complete_original_donor_latch_cases=cases,
                C2_original_activity_getter_and_read_point_verified=True,
                requested_sentinel_existing_value_pending_and_capture_branches_preserved=True,
                identifier_native_halfword_truncation_preserved=True,
                callee_saved_stack_ABI_and_owned_reserved_byte_preserved=True,
                native_success_or_schedule_actors=False,
                native_C2_caller_fields_bound=False,linked_into_controller=False,complete_precapture=False)
    (output/'report.private.json').write_text(json.dumps(report,indent=2));return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','donor','cp','output'):p.add_argument('--'+name,type=Path,required=True)
    args=p.parse_args();print(json.dumps(verify(args.zig,args.donor,args.cp,args.output),indent=2))
