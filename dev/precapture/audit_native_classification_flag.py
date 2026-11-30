"""Trace original Frame header-copy writes; no device, digest or success actor."""
import json,struct,traceback
from pathlib import Path
from unicorn import UC_HOOK_MEM_WRITE
from unicorn import arm_const as R
from support.capture_native import NativeCapture,BASE,OWNER,STACK,STOP

task=Path('E:/CodexData/a7c2-precapture-20261110')
out=task/'native-parameter-source-01';out.mkdir(exist_ok=False)
raw=Path('P:/a7c2-fl23/firmware/a7c2-2.01/components/cpapp-b.bin').read_bytes()
n=NativeCapture(raw,cpu_model=R.UC_CPU_ARM_CORTEX_A15);u=n.u
frame,source=OWNER,OWNER+0x8000
u.mem_write(frame,bytes([0xa5])*0x6800)
pattern=b''.join(struct.pack('<I',0x12340000+i)for i in range(0x6000//4))
u.mem_write(source,pattern)
u.cpr_write(15,0,1,0,2,0,False,0xf00000);u.reg_write(R.UC_ARM_REG_FPEXC,0x40000000)
writes=[]
def write(cpu,kind,at,size,value,_):
    if at<frame+0xa0e and at+size>frame+0xa0d:
        writes.append(dict(PC=hex(cpu.reg_read(R.UC_ARM_REG_PC)),at=hex(at),bytes=size,value=hex(value)))
u.hook_add(UC_HOOK_MEM_WRITE,write)
report=dict(scope='original4714AC header-copy source investigation',camera_IO=False,
    input='distinct source-word pattern, destination A5 sentinel; no flag1 fixture',flag_writes=writes)
try:
    result=n.run(0x4714ac-BASE,(),((R.UC_ARM_REG_R0,frame+0x20),(R.UC_ARM_REG_R1,source),
        (R.UC_ARM_REG_SP,STACK+0x8000),(R.UC_ARM_REG_LR,STOP|1)),instruction_budget=100000)
    report.update(stop=result,returned=result['address']==STOP,flag_after=u.mem_read(frame+0xa0d,1).hex())
except Exception:
    report.update(PC=hex(u.reg_read(R.UC_ARM_REG_PC)),error=traceback.format_exc());raise
finally:(out/'header-copy-source.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
