"""Target menu -> encoded packet -> CP setting -> S1/AF predicate, offline.

Uses exact target menu rows and compiled components in both instruction sets.
The AP sender remains a stop boundary. No menu visibility, service reply,
camera application or hardware operation is supplied as successful.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from unicorn import UC_HOOK_CODE
from unicorn import arm_const as A, arm64_const as B
from support.build import compile_shared
from support.elf import image_loader
from support.memory import MEM, STACK, STOP


AP_SHA = '2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b'
SEND = 0x21000000
TIMES = (5,10,20,30,40,50,60,70,80,90,100,200,300,400,500,600,700,800,900,1000)


def native_rows(ap, descriptor):
    # Original AP writable segment's VA/file bias is0x10000.
    at = descriptor - 0x10000
    count = struct.unpack_from('<I', ap, at + 0x54)[0]
    pointer = struct.unpack_from('<Q', ap, at + 0x58)[0] - 0x10000
    return [struct.unpack_from('<I', ap, pointer + i * 0xb8 + 0x60)[0]
            for i in range(count)]


def verify(zig, ap, output):
    times = native_rows(ap, 0x5a31160)
    triggers = native_rows(ap, 0x59fa790)
    assert times == list(range(20)) and triggers == [1,2,0]
    result = {}
    for arch in ('thumb', 'aarch64'):
        sources = ('ap_transport.c', 'offline_codec.c', 'cp_control_state.c',
                   's1_trigger.c', 'capture_gate.c')
        elf = output / (arch + '-native-menu.elf')
        compile_shared(zig, arch, elf,
            [Path(__file__).with_name(name) for name in sources])
        names = ('encode_setting', 'encode_native_menu_setting',
                 'precapture_cp_setting', 'precapture_target_s1_active',
                 'precapture_ap_native_menu_setting')
        u, symbols = image_loader(elf, arch, names)
        regs = ((A.UC_ARM_REG_R0,A.UC_ARM_REG_R1,A.UC_ARM_REG_R2,A.UC_ARM_REG_R3,
                 A.UC_ARM_REG_R4,A.UC_ARM_REG_R5) if arch == 'thumb' else
                (B.UC_ARM64_REG_X0,B.UC_ARM64_REG_X1,B.UC_ARM64_REG_X2,B.UC_ARM64_REG_X3,
                 B.UC_ARM64_REG_X4,B.UC_ARM64_REG_X5))
        sp,lr,pc = ((A.UC_ARM_REG_SP,A.UC_ARM_REG_LR,A.UC_ARM_REG_PC) if arch=='thumb'
                   else (B.UC_ARM64_REG_SP,B.UC_ARM64_REG_LR,B.UC_ARM64_REG_PC))
        def call(name, *args):
            for reg,value in zip(regs,args):u.reg_write(reg,value)
            u.reg_write(sp,STACK+0x3000);u.reg_write(lr,STOP | (arch=='thumb'))
            u.emu_start(symbols[name],STOP,count=2000)
            assert u.reg_read(pc)==STOP
            v=u.reg_read(regs[0])&0xffffffff
            return v if v<0x80000000 else v-(1<<32)
        u.mem_write(MEM+0x400,bytes(0x800))
        u.mem_write(MEM+0x538,struct.pack('<I',1))
        u.mem_write(MEM+0xb00,struct.pack('<I',1))
        cases = 0
        for duration in times:
            for trigger in triggers:
                context = 0x30170000 + cases
                u.mem_write(MEM,struct.pack('<3I',duration,trigger,context))
                assert call(names[1],MEM,MEM+0x100,16)==16
                packet=bytes(u.mem_read(MEM+0x100,16))
                group,zero,command,ctx,bits,ms=struct.unpack('<BBH3I',packet)
                assert (group,zero,command,ctx,ms)==(5,0,0x4172,context,TIMES[duration])
                u.mem_write(MEM+0x200,bytes(32))
                assert call(names[2],MEM+0x200,MEM+0x100,16)==1
                cp_trigger,cp_ms=struct.unpack('<2I',u.mem_read(MEM+0x204,8))
                assert (cp_trigger,cp_ms)==(bits,ms)
                for button,native_option in ((2,1),(0x40000,2)):
                    wanted=trigger in (0,native_option)
                    assert call(names[3],1,cp_trigger,MEM+0x400,button,0,0)==int(wanted)
                    assert call(names[3],0,cp_trigger,MEM+0x400,button,0,0)==0
                cases+=1
        # Same raw0 means Both in the target menu, but maps to Half in the
        # preserved donor-domain API. Make that incompatibility observable.
        u.mem_write(MEM,struct.pack('<4I',14,0,0,0x1234))
        assert call(names[0],MEM,MEM+0x100,16)==16
        assert struct.unpack('<I',u.mem_read(MEM+0x108,4))[0]==1
        before=b'\xa5'*16
        refusals=0
        for duration,trigger in ((20,0),(0,3),(0xffffffff,0),(14,0xffffffff)):
            u.mem_write(MEM,struct.pack('<3I',duration,trigger,1))
            u.mem_write(MEM+0x100,before)
            assert call(names[1],MEM,MEM+0x100,16)==-22
            assert bytes(u.mem_read(MEM+0x100,16))==before
            refusals+=1
        result[arch]=dict(native_menu_CP_button_compositions=cases,
            invalid_menus_leave_packet_unchanged=refusals,
            native_Both_is_distinct_from_donor_enum_zero=True)
        if arch=='aarch64':
            u.mem_map(SEND,4096)
            captured=[]
            def boundary(cpu,at,size,_):
                if at==SEND:
                    args=[cpu.reg_read(r) for r in regs]
                    captured.append((args,bytes(cpu.mem_read(args[1],args[2]))))
                    cpu.emu_stop()
            u.hook_add(UC_HOOK_CODE,boundary)
            for trigger in triggers:
                u.mem_write(MEM,struct.pack('<3I',0x12345678,14,trigger))
                u.mem_write(MEM+0x200,b'\xa5'*4)
                for reg,value in zip(regs,(MEM,MEM+0x200,SEND)):u.reg_write(reg,value)
                u.reg_write(sp,STACK+0x3000);u.reg_write(lr,STOP)
                u.emu_start(symbols[names[4]],STOP,count=2000)
                assert u.reg_read(pc)==SEND and bytes(u.mem_read(MEM+0x200,4))==b'\xa5'*4
                args,packet=captured[-1]
                assert args[0]==0x90030001 and args[2:]==[16,0,0,0]
                assert packet==struct.pack('<BBH3I',5,0,0x4172,0x12345678,
                                            trigger if trigger else 3,500)
            result[arch]['actual_AP_marshaller_sender_boundaries']=len(captured)
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('ap','zig','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();ap=a.ap.read_bytes()
    assert hashlib.sha256(ap).hexdigest()==AP_SHA
    a.output.mkdir(exist_ok=False)
    result=dict(schema='OFFLINE_TARGET_NATIVE_MENU_TRANSPORT/1',camera_IO=False,
        cases=verify(a.zig,ap,a.output),native_menu_visibility_or_callback_installed=False,
        actual_native_sender_executed=False,CP_applied_reply_or_physical_capture=False)
    (a.output/'report.private.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print('120 target menu/CP/button compositions;3 AP sender boundaries;no camera I/O')


if __name__=='__main__':main()
