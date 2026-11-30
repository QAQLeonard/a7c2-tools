"""Compare missing queue configuration decision to the full native donor.

The original donor function executes to return or its real assertion entry.
No callbacks, queue storage, pixel processing or physical capture are faked.
This component does not hook the C2's late reconfiguration callback yet.
"""
import argparse,itertools,json,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE
from unicorn import arm_const as R
from support.build import compile_shared
from support.elf import image_loader,MEM,STACK,STOP

QUEUE,DEBUG,NATIVE_STACK,NATIVE_STOP=0x33000000,0x19386ac,0x34000000,0x35000000

def verify(zig,donor,out):
    out.mkdir(exist_ok=False);root=Path(__file__).parent;elf=out/'queue-policy.elf'
    compile_shared(zig,'arm',elf,[root/'cp_queue_configuration_policy.c'],optimization='-O2')
    u,symbols=image_loader(elf,'arm',('precapture_queue_configuration_policy',))
    raw=donor.read_bytes();v=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    v.mem_map(0x108000,(len(raw)+4095)&~4095);v.mem_write(0x108000,raw)
    for page in (QUEUE,DEBUG&~4095,NATIVE_STACK,NATIVE_STOP):v.mem_map(page,4096)
    assertion=[]
    def actor(cpu,at,size,_):
        if at==0xbd9e8c:
            assertion.append(tuple(cpu.reg_read(x) for x in (R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2)))
            cpu.emu_stop()
    v.hook_add(UC_HOOK_CODE,actor)
    cases=changed=busy_noops=assertions=0
    for duration,flags,policy,selection,busy,matching in itertools.product(
            (0,1,5,100,500,1000,0xffffffff),(0,1,0x10,0x90),(0,1,2,255),(0,1,100,255),(0,1,2),(False,True)):
        initial=duration if matching else duration^0x55
        original=bytearray(b'\xa5'*64);struct.pack_into('<3I',original,0x24,7,initial,busy)
        v.mem_write(QUEUE,bytes(original));v.mem_write(DEBUG+0xf0,bytes([flags,0,policy,selection]));assertion.clear()
        v.reg_write(R.UC_ARM_REG_R0,QUEUE);v.reg_write(R.UC_ARM_REG_R1,duration)
        v.reg_write(R.UC_ARM_REG_SP,NATIVE_STACK+0x800);v.reg_write(R.UC_ARM_REG_LR,NATIVE_STOP|1)
        v.emu_start(0xba5d53,NATIVE_STOP,count=200)
        expected=struct.unpack('<3I',v.mem_read(QUEUE+0x24,12))
        u.mem_write(MEM,b'\xa5'*64);u.mem_write(MEM+0x14,struct.pack('<3I',7,initial,busy))
        for r,value in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),(MEM,duration,flags,policy)):u.reg_write(r,value)
        u.reg_write(R.UC_ARM_REG_SP,STACK+0x3000);u.mem_write(STACK+0x3000,struct.pack('<I',selection));u.reg_write(R.UC_ARM_REG_LR,STOP)
        u.emu_start(symbols['precapture_queue_configuration_policy'],STOP,count=200)
        assert u.reg_read(R.UC_ARM_REG_PC)==STOP
        status=u.reg_read(R.UC_ARM_REG_R0);status=status if status<0x80000000 else status-0x100000000
        assert struct.unpack('<3I',u.mem_read(MEM+0x14,12))==expected,(duration,flags,policy,selection,busy,matching)
        assert bytes(u.mem_read(MEM,0x14))==b'\xa5'*0x14 and bytes(u.mem_read(MEM+0x20,32))==b'\xa5'*32
        if assertion:
            assert status==-16 and assertion[0][2]==0x34 and busy and not matching
            assert bytes(v.mem_read(QUEUE,64))==bytes(original);assertions+=1
        elif busy:
            assert status==0 and matching;busy_noops+=1
        else:
            assert status==1 and v.reg_read(R.UC_ARM_REG_PC)==NATIVE_STOP
            changed+=1
        cases+=1
    report=dict(camera_IO=False,installed=False,native_donor_cases=cases,empty_configuration_cases=changed,
        native_busy_equal_duration_noops=busy_noops,native_busy_conflict_assertion_boundaries=assertions,
        source_flags_never_written=True,only_C2_policy_limit_words_written=True,
        all_decisions_and_queue_fields_match_original_donor=True,
        late_native_callback_bridge_not_implemented=True,physical_corruption_cause_unconfirmed=True)
    (out/'report.private.json').write_text(json.dumps(report,indent=2));return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('zig','donor','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.zig,a.donor,a.output),indent=2))
