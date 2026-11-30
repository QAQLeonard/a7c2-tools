"""Execute native field producers and full original MR consumer/wait chain.

Only the terminal callback is an observation actor. Parameter values and
buffer flags are explicit inputs; no native parameter application, scheduling
or transport completion is supplied. Controller call sites remain unwired.
"""
import argparse
import itertools
import json
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import UC_HOOK_CODE
from unicorn import arm_const as R
from support.build import compile_shared
from support.elf import image_loader, STACK, STOP
from audit_native_end_preclean import Native

STATE=0x45000000
CALLBACK=0x45001000
A_OWNER,A_WORK,A_CONTROL=0x1f1b920,0x173e42c,0x1f16030
C_OWNER,C_WORK,C_CONTROL=0x2018df8,0x186bf24,0x2013da8


def producers(cp,donor,output):
    c,a=Native(cp,output),Native(donor,output)
    for n in (c,a):n.map(STATE,0x4000)
    fields=0
    for values in ((0,1,255,65535),(65535,256,1,0),(0x10000,0x1ffff,0xffffffff,0x12345678)):
        for n,start,end,target_reg,registers,offset in (
                (a,0x34b2c2,0x34b2d2,11,(5,6,4,10),0x164),
                (c,0x3240fe,0x32410e,8,(6,5,9,10),0x15c),
                (a,0x34b7b2,0x34b7c2,11,(1,2,0,3),0x224),
                (c,0x324466,0x324476,8,(1,2,0,3),0x20c)):
            n.cpu.mem_write(STATE,bytes([0xa5])*0x1000)
            n.run(start,end,((target_reg,STATE),*zip(registers,values)))
            assert bytes(n.cpu.mem_read(STATE+offset,8))==struct.pack('<4H',*(v&65535 for v in values))
            fields+=1
    guard=identifiers=0
    for value in (0,1,255):
        for n,start,end,offset in ((a,0x9029e2,0x9029ec,0x11d9),(c,0x89d378,0x89d382,0x109d)):
            n.cpu.mem_write(STATE,bytes([0xa5])*0x2000)
            n.cpu.mem_write(STATE+0x302e,bytes([value]))
            before=bytearray(n.cpu.mem_read(STATE,0x2000))
            n.run(start,end,((5,STATE),(6,STATE+0x3000)))
            before[offset]=value
            assert bytes(n.cpu.mem_read(STATE,0x2000))==bytes(before);guard+=1
        for n,start,end,target,source,from_offset,to_offset in (
                (a,0x90314c,0x903154,8,0,0xdc9,0x264),
                (c,0x89db1c,0x89db24,11,1,0x93d,0x244)):
            n.cpu.mem_write(STATE,bytes([0xa5])*0x2000)
            n.cpu.mem_write(STATE+0x2000+from_offset,bytes([value]))
            n.run(start,end,((target,STATE),(source,STATE+0x2000)))
            assert n.cpu.mem_read(STATE+to_offset,1)[0]==value;identifiers+=1
    return dict(original_work_parameter_field_store_cases=fields,
                original_fallback_flag_provider_copy_cases=guard,
                original_current_identifier_producer_copy_cases=identifiers)


def verify(zig,cp,donor,output):
    output.mkdir(exist_ok=False);source=Path(__file__).resolve().parent
    field_cases=producers(cp,donor,output)
    elf=output/'mr-parameters.elf'
    compile_shared(zig,'arm',elf,[source/n for n in ('cp_native_mr_wait.c','cp_native_mr_buffers.c','cp_native_mr_parameters.c')],optimization='-O2')
    u,symbols=image_loader(elf,'arm',('pc_native_mr_parameter_wait',))
    def map_region(at,size):
        for page in range(at&~4095,(at+size+4095)&~4095,4096):
            if not any(lo<=page<=hi for lo,hi,_ in u.mem_regions()):u.mem_map(page,4096)
    a=donor.read_bytes();c=cp.read_bytes()
    for raw,spans in ((a,((0x935492,0x50),(0x90a314,0xe6),(0x93a420,0x4c),
                         (0x8dae06,10),(0xb9bed0,24))),
                      (c,((0x877a08,20),(0x877ada,10),(0xb0885c,24)))):
        for at,size in spans:
            map_region(at,size);u.mem_write(at,raw[at-0x108000:at-0x108000+size])
    dis=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    getter=list(dis.disasm(a[0x8dae06-0x108000:0x8dae10-0x108000],0x8dae06))
    diagnostic=int(getter[0].op_str.split('#')[1],0)|(int(getter[1].op_str.split('#')[1],0)<<16)
    for at,size in ((STATE,0x2000),(A_OWNER,0x2000),(C_OWNER,0x2000),(A_WORK,0x500),
                    (C_WORK,0x400),(A_CONTROL,0x800),(C_CONTROL,0x800),
                    (0x1a07000,4096),(0x1b1d000,4096),(diagnostic,0x2000)):map_region(at,size)
    u.mem_write(CALLBACK,b'\x70\x47')
    seen={}
    def observe(cpu,at,size,unused):
        if at==CALLBACK:seen['calls']+=1
        if at in (0xb9bed0,0xb0885c):seen['reads'].append('capturing')
        if at in (0xb9bedc,0xb08868):seen['reads'].append('precapturing')
    u.hook_add(UC_HOOK_CODE,observe)
    def put(at,value):u.mem_write(at,struct.pack('<I',value))
    def run(native,inputs):
        equal,fallback,enabled,requested,current,detected,first,second,active,forced=inputs
        age=59
        wait=struct.pack('<4BIHH',0x7f,0xa5,0x5a,0xff,CALLBACK|1,age,0xbeef)
        u.mem_write(A_OWNER+0x1630,wait);put(A_OWNER+0x5e0,forced)
        u.mem_write(A_OWNER+0x5e8,struct.pack('<H',requested))
        for at,value in ((A_OWNER+0xd97,enabled),(A_OWNER+0x264,current),(A_OWNER+0x9d0,detected),
                         (A_OWNER+0x11d9,fallback),(A_CONTROL+0x7ea,first),(A_WORK+0x40d,second),
                         (C_OWNER+0x244,current),(C_OWNER+0x940,detected),(C_OWNER+0x109d,fallback)):
            u.mem_write(at,bytes([value]))
        for base,one,two in ((A_WORK,0x164,0x224),(C_WORK,0x15c,0x20c)):
            u.mem_write(base+one,struct.pack('<H',123));u.mem_write(base+two,struct.pack('<H',123 if equal else 456))
        u.mem_write(STATE,bytes([0xa5])*12+wait+struct.pack('<BBHII',0x5a,0xa5,requested,enabled,forced))
        u.mem_write(STATE+5,bytes([first]));u.mem_write(STATE+11,bytes([second]))
        preserved=bytes(u.mem_read(C_WORK,0x3d4)),bytes(u.mem_read(C_CONTROL,0x7e8))
        u.mem_write(0x1a07041,bytes([active,active]));u.mem_write(0x1b1dea4,bytes([active,active]))
        sp=STACK+0x3000;put(sp+0x44,A_WORK)
        for i in range(13):u.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),0xabc00000+i)
        if native:
            entry=symbols['pc_native_mr_parameter_wait'];end=STOP;u.reg_write(R.UC_ARM_REG_R0,STATE)
        else:
            entry=0x935493;end=0x9354e2
            u.reg_write(R.UC_ARM_REG_R6,A_OWNER);u.reg_write(R.UC_ARM_REG_R4,A_CONTROL)
        u.reg_write(R.UC_ARM_REG_SP,sp);u.reg_write(R.UC_ARM_REG_LR,STOP)
        seen.update(calls=0,reads=[]);u.emu_start(entry,end,count=1200)
        if u.reg_read(R.UC_ARM_REG_PC)!=end or u.reg_read(R.UC_ARM_REG_SP)!=sp:
            fault=dict(native=native,inputs=inputs,PC=hex(u.reg_read(R.UC_ARM_REG_PC)),
                       SP=hex(u.reg_read(R.UC_ARM_REG_SP)),expected_SP=hex(sp),end=hex(end),seen=seen)
            (output/'execution-failure.private.json').write_text(json.dumps(fault,indent=2));raise AssertionError(fault)
        if native:
            assert [u.reg_read(getattr(R,'UC_ARM_REG_R'+str(i))) for i in range(4,12)]==[0xabc00000+i for i in range(4,12)]
            assert preserved==(bytes(u.mem_read(C_WORK,0x3d4)),bytes(u.mem_read(C_CONTROL,0x7e8)))
            return bytes(u.mem_read(STATE+12,12)).hex(),bytes(u.mem_read(STATE+32,4)).hex(),u.mem_read(STATE+5,1)[0],u.mem_read(STATE+11,1)[0],seen['calls'],seen['reads'][:]
        return bytes(u.mem_read(A_OWNER+0x1630,12)).hex(),bytes(u.mem_read(A_OWNER+0x5e0,4)).hex(),u.mem_read(A_CONTROL+0x7ea,1)[0],u.mem_read(A_WORK+0x40d,1)[0],seen['calls'],seen['reads'][:]
    cases=0
    for inputs in itertools.product((0,1),(0,1,255),(0,1),(0,255,0xffff),(0,255),(0,255),(0,1),(0,1),(0,1),(0,1)):
        original=run(False,inputs);actual=run(True,inputs)
        if original!=actual:
            fault=dict(inputs=inputs,original=original,C2=actual)
            (output/'failure.private.json').write_text(json.dumps(fault,indent=2));raise AssertionError(fault)
        cases+=1
    report=dict(camera_IO=False,installed=False,**field_cases,
        original_parameter_consumer_and_wait_vs_C2_native_cases=cases,
        actual_C2_parameter_image_and_activity_getters_executed=True,
        C2_original_work_and_control_images_preserved=True,callback_only_is_observer_actor=True,
        native_parameter_loop_hooked=False,latched_enable_and_identifier_producer_hooked=False,
        linked_into_controller=False,complete_precapture=False)
    (output/'report.private.json').write_text(json.dumps(report,indent=2));return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','cp','donor','output'):p.add_argument('--'+name,type=Path,required=True)
    args=p.parse_args();print(json.dumps(verify(args.zig,args.cp,args.donor,args.output),indent=2))
