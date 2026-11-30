"""Observe the new flag provenance in the existing native producer runner.

No replacement Frame, forced flags or invented sensor completion is added.
The existing CAIF frontier is expected and is not treated as capture success.
"""
import json,traceback,sys
from pathlib import Path
from collections import deque
from unicorn import UC_HOOK_MEM_WRITE,UC_HOOK_CODE
from unicorn import arm_const as R
import trace_native_frame_ingress as original

TASK=Path('E:/CodexData/a7c2-precapture-20261110')
out=TASK/('native-parameter-source-01/'+(sys.argv[1]if len(sys.argv)>1 else'producer-watch-01'));out.mkdir(exist_ok=False)
rows=[];returns=[];tail=deque(maxlen=16)
instances=[]
source_writes=[]
Base=original.NativeCapture
class ObservedCapture(Base):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        instances.append(self)
        def code(cpu,at,size,_):
            tail.append(hex(at))
            if at==0x475396:
                frame=cpu.reg_read(R.UC_ARM_REG_R0)
                if frame:returns.append(dict(frame=hex(frame),classification_flag=cpu.mem_read(frame+0xa0d,1)[0]))
        def write(cpu,kind,at,size,value,_):
            if at<=0x1731658<at+size:
                source_writes.append(dict(PC=hex(cpu.reg_read(R.UC_ARM_REG_PC)),
                    LR=hex(cpu.reg_read(R.UC_ARM_REG_LR)),at=hex(at),bytes=size,value=hex(value),
                    registers=[hex(cpu.reg_read(getattr(R,'UC_ARM_REG_R'+str(i))))for i in range(13)],
                    history=list(tail)))
            for i in range(12):
                frame=original.ARENA+i*0x67b8;flag=frame+0xa0d
                if at<=flag<at+size:
                    row=dict(frame=hex(frame),PC=hex(cpu.reg_read(R.UC_ARM_REG_PC)),
                        LR=hex(cpu.reg_read(R.UC_ARM_REG_LR)),at=hex(at),bytes=size,
                        value=hex(value),history=list(tail))
                    if cpu.reg_read(R.UC_ARM_REG_PC)==0xb0ba16:
                        ptr=cpu.reg_read(R.UC_ARM_REG_R11)
                        row.update(parameter_source=hex(ptr),source_flag=cpu.mem_read(ptr+0x9f0,1)[0],
                            parameter_bundle=hex(cpu.reg_read(R.UC_ARM_REG_R8)))
                    rows.append(row)
        self.u.hook_add(UC_HOOK_CODE,code)
        self.u.hook_add(UC_HOOK_MEM_WRITE,write)
original.NativeCapture=ObservedCapture
error=None
try:
    original.trace(TASK/'fixed-resident-11',Path('P:/a7c2-fl23/firmware/a7c2-2.01/components/CX89700_ALLLANG.bin'),out/'native-run')
except Exception:error=traceback.format_exc()
u=instances[-1].u
source=int.from_bytes(u.mem_read(0x173efe8+12,4),'little')
(out/'native-parameter-source.bin').write_bytes(u.mem_read(source,0x1000))
seed=out/'parameter-replay-seed';seed.mkdir()
regions=[]
for lo,hi,permissions in u.mem_regions():
    name=hex(lo)+'.bin';(seed/name).write_bytes(u.mem_read(lo,hi-lo+1))
    regions.append(dict(address=lo,bytes=hi-lo+1,permissions=permissions,file=name))
(seed/'regions.json').write_text(json.dumps(regions,indent=2)+'\n')
report=dict(scope='new classification-flag write provenance only',flag_writes=rows,
    source_writes=source_writes,parameter_replay_seed=str(seed),
    factory_returns=returns,native_frontier_error=error,whole_ingress_accepted=False,
    source_base=hex(source),source_flag_at_9F0=u.mem_read(source+0x9f0,1)[0],
    manual_Frame_or_flag_writes_added=False,camera_IO=False)
(out/'flag-provenance.json').write_text(json.dumps(report,indent=2)+'\n')
print(json.dumps(report,indent=2))
