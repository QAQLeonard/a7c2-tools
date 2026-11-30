"""Original MR identifier-readiness wrapper plus wrap-aware comparison."""
import argparse
import itertools
import json
from pathlib import Path

from unicorn import arm_const as R
from support.build import compile_shared
from support.elf import image_loader, STACK, STOP


def verify(zig, donor, output):
    output.mkdir(exist_ok=False)
    root=Path(__file__).resolve().parent
    elf=output/'mr-reflection.elf'
    compile_shared(zig,'arm',elf,[root/'cp_native_mr_wait.c'],optimization='-O2')
    cpu,symbols=image_loader(elf,'arm',('pc_mr_reflected',))
    raw=donor.read_bytes()
    mapped=set()
    for at,count in ((0x90a314,34),(0x93a420,0x4c)):
        page=at&~4095
        if page not in mapped:cpu.mem_map(page,4096);mapped.add(page)
        cpu.mem_write(at,raw[at-0x108000:at-0x108000+count])
    def run(entry,args):
        for i in range(13):cpu.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),0xabc00000+i)
        for i,value in enumerate(args):cpu.reg_write(getattr(R,'UC_ARM_REG_R'+str(i)),value)
        sp=STACK+0x3000
        cpu.reg_write(R.UC_ARM_REG_SP,sp);cpu.reg_write(R.UC_ARM_REG_LR,STOP)
        cpu.emu_start(entry,STOP,count=200)
        assert cpu.reg_read(R.UC_ARM_REG_PC)==STOP and cpu.reg_read(R.UC_ARM_REG_SP)==sp
        assert [cpu.reg_read(getattr(R,'UC_ARM_REG_R'+str(i))) for i in range(4,12)]==[0xabc00000+i for i in range(4,12)]
        return cpu.reg_read(R.UC_ARM_REG_R0)
    cases=0
    for inputs in itertools.product((0,1,2),(0,1,127,128,254,255,0x100,0x101,0x8000,0xffff),(0,1,2,127,128,253,254,255),(0,1,2,127,128,253,254,255)):
        native=run(0x90a315,inputs)
        candidate=run(symbols['pc_mr_reflected'],inputs)
        if native!=candidate:
            failure=dict(inputs=inputs,native=native,candidate=candidate)
            (output/'failure.private.json').write_text(json.dumps(failure,indent=2))
            raise AssertionError(failure)
        cases+=1
    report=dict(camera_IO=False,installed=False,original_wrapper_and_identifier_cases=cases,
                original_sentinel_low_byte_and_wrap_comparison_executed=True,
                native_services_or_success_actors=False,callee_saved_and_stack_ABI_preserved=True,
                C2_native_input_fields_bound=False,linked_into_controller=False,complete_precapture=False)
    (output/'report.private.json').write_text(json.dumps(report,indent=2));return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('zig','donor','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();print(json.dumps(verify(args.zig,args.donor,args.output),indent=2))
