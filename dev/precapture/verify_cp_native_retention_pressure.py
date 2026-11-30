"""Execute two new sampling windows through the native C2 dispatcher.

CapID reply, allocator, context locks and accounting IPC are explicit actors.
Original history clearing and RAW bookkeeping execute. No pixel buffer,
sensor, card write, physical capacity or firmware boot is claimed.
"""
import argparse,itertools,json
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import arm_const as R
from verify_cp_native_mr_gateways import NativeWindows
from verify_cp_native_mr_runtime import STATE,CODE,REGS
from verify_cp_native_hook_pipeline import layout

FRAME,HEAP,RESULT=0x38000000,0x39000000,STATE+0x13000


class Sampling(NativeWindows):
    def __init__(self,cp,controller,gateways,out,code):
        self.sampling=False
        super().__init__(cp,controller,gateways,out,code)
        self.map(FRAME,0x7000);self.map(HEAP,4096)
        for at,size in ((0x17208f0,24),(0x1a45c70,64),(0x1a3f380,64)):
            self.map(at,size)
        _,fields=layout(controller/'precapture-control.elf','precapture_feature')
        self.binding=STATE+fields['parameters']
        with (controller/'precapture-control.elf').open('rb')as stream:
            elf=ELFFile(stream)
            origin=json.loads((controller/'feature.private.json').read_text())['ELF_code_origin']
            self.fn={s.name:code+s['st_value']-origin for s in elf.get_section_by_name('.symtab').iter_symbols()
                     if s.name in ('pc_parameter_bind_header','pc_parameter_read_pressure')}
        self.sampling=True

    def actor(self,cpu,at,size,unused):
        if not self.sampling:return super().actor(cpu,at,size,unused)
        args=[cpu.reg_read(reg)for reg in REGS[:4]]
        if at==0x5f267c:result=0
        elif at==0x5ee450:
            assert args[0]==0x36 and self.depth==0;self.depth=1;result=0
        elif at==0x5ee8a8:
            assert args[0]==0x36 and self.depth==1;self.depth=0;result=0
        elif at==0x618aec:
            assert self.depth==0 and self.allocated==0
            self.allocated+=1;result=HEAP
        elif at==0xae2ccc:
            assert self.depth==0
            self.cap_queries+=1;result=self.cap_reply  # Explicit D009 reply-count input.
        elif at==0x4b3d48:
            assert self.depth==0
            self.notifications.append(tuple(args[:3]));result=0
        else:return super().actor(cpu,at,size,unused)
        cpu.reg_write(R.UC_ARM_REG_R0,result)
        cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))

    def setup(self,loaded,enabled,bound,cap):
        self.depth=self.allocated=self.cap_queries=0
        self.notifications=[];self.cap_reply=cap
        self.prepare(loaded=loaded,enabled=enabled)
        self.u.mem_write(FRAME,bytes(0x7000))
        self.u.mem_write(HEAP,bytes(4096))
        self.put(FRAME+4,2)
        if bound:assert self.call(self.fn['pc_parameter_bind_header'],(self.binding,FRAME,1))==0
        self.before_allocated=self.allocated

    def values(self):
        self.call(self.fn['pc_parameter_read_pressure'],(self.binding,FRAME,RESULT))
        assert self.depth==0 and self.allocated==self.before_allocated
        return self.word(RESULT),self.word(RESULT+4)


def verify(cp,controller,gateways,out):
    out.mkdir(exist_ok=False);cap_cases=raw_cases=0
    for code in (CODE,0x37000000):
        w=Sampling(cp,controller,gateways,out,code)
        for loaded,enabled,bound,marker,cap in itertools.product(
                (False,True),(0,1),(0,1),(0,1,2,3,4),(0,1,9,0xffffffff)):
            w.setup(loaded,enabled,bound,cap)
            w.put(FRAME+0x66e8,marker)
            w.u.mem_write(0x17208f0,b'\xa5'*24);w.put(0x1a45ca8,0xa5a5a5a5)
            w.call(0x4753c2,extra=((6,FRAME),),end=0x4753c6)
            assert bytes(w.u.mem_read(0x17208f0,24))==bytes(24)
            assert w.word(0x1a45ca8)==0
            active=loaded and enabled and bound and marker in (2,3)
            assert w.cap_queries==int(active)
            assert w.values()==(cap if active else 0xffffffff,0xffffffff)
            cap_cases+=1
        for loaded,enabled,bound,kind,capacity in itertools.product(
                (False,True),(0,1),(0,1),
                (0x50504,0x50505,0x5056e,0x31e,0x320,0x99999),(0,4,17)):
            w.setup(loaded,enabled,bound,8)
            w.put(0x1a3f39c,0,0,capacity)
            w.call(0xb0cfcc,(1,kind),extra=((4,FRAME),),end=0xb0cfd0)
            weight={0x50504:1,0x50505:2,0x5056e:4,0x31e:2,0x320:4}.get(kind,0)
            assert w.notifications==[(weight,0,capacity)]
            assert w.word(0x1a3f39c)==weight
            raw=0xffffffff
            if loaded and enabled and bound and weight:
                if kind in (0x31e,0x320):raw=((capacity-weight)&0xffffffff)//weight
                else:raw=capacity//weight
                if raw>=0x80000000:raw=0
            assert w.values()==(0xffffffff,raw),(loaded,enabled,bound,hex(kind),capacity,w.values())
            raw_cases+=1
    report=dict(camera_IO=False,installed=False,complete_precapture=False,
        native_C2_CapID_call_window_cases=cap_cases,native_C2_RAW_account_window_cases=raw_cases,
        code_addresses=[hex(CODE),'0x37000000'],
        original_history_and_RAW_bookkeeping_executed=True,
        original_fallback_and_disabled_paths_preserved=True,
        sampling_never_allocates_or_adds_image_references=True,
        CapID_reply_heap_context_locks_and_accounting_IPC_are_actors=True,
        second_family_reserve_and_pressure_consumer_not_hooked=True)
    (out/'report.private.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','controller','gateways','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.cp,a.controller,a.gateways,a.output),indent=2))
