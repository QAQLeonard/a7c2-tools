"""New DMM -> direct/prepared -> Frame -> production-prune instruction chain.

Native C2 acquisition, prepared descriptor transfer and accounting execute.
Allocation/IPC/locks remain explicit actors; no pixel memory is mapped. The
discard boundary is observed separately from actual develop/write completion.
"""
import argparse,itertools,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import arm_const as R
from verify_cp_native_retention_pressure import Sampling,FRAME,RESULT
from verify_cp_native_mr_runtime import CODE,STATE,STACK,REGS

POOL,REQUEST,REPLY,QUEUE=0x3b000000,0x3c000000,0x3c001000,0x3c002000
PREPARED=0x17202b0


class Pipeline(Sampling):
    def __init__(self,cp,controller,gateways,out,code):
        super().__init__(cp,controller,gateways,out,code)
        self.map(POOL,0x10000);self.map(REQUEST,0x6000);self.map(PREPARED,0x400)
        self.map(0x1a8c558,4);self.map(FRAME+0x10000,0x7000)
        self.put(0x1a8c558,POOL)
        with (controller/'precapture-control.elf').open('rb')as stream:
            elf=ELFFile(stream);origin=json.loads((controller/'feature.private.json').read_text())['ELF_code_origin']
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if s.name in ('pc_parameter_allocated_count','pc_parameter_prepared_count_take'):
                    self.fn[s.name]=code+s['st_value']-origin
        self.kind=0x5056e;self.direct=0;self.fail=False;self.allocations=0;self.resource_guard=0;self.discards=[]

    def actor(self,cpu,at,size,unused):
        if not self.sampling:return super().actor(cpu,at,size,unused)
        args=[cpu.reg_read(reg)for reg in REGS[:4]]
        if at in (0x4740d4,0x4741d0):result=self.kind
        elif at==0xb1616c:result=self.direct
        elif at in (0xb0f4b4,0xb0fdf6,0x4786dc,0xb4361c):result=0
        elif at==0x4a9940:
            self.allocations+=1
            if self.fail:result=0xfffffeff
            else:cpu.mem_write(args[3],self.info);result=0
        elif at==0x5e6d8c:
            assert args[0]==14 and not self.resource_guard;self.resource_guard=1;result=0
        elif at==0xb0e97e:
            assert self.resource_guard;self.resource_guard=0;result=0
        elif at==0x47a418:
            # The native consumer reached the real discard function. This
            # actor only advances explicit queue metadata, not RAW release.
            assert args[:2]==[QUEUE,1]
            node=self.word(QUEUE+4);nxt=self.word(node)
            self.discards.append(self.word(self.word(node+8)))
            self.put(QUEUE+4,nxt);self.put(nxt+4,QUEUE+4)
            self.put(QUEUE+12,self.word(QUEUE+12)-1)
            result=0
        else:return super().actor(cpu,at,size,unused)
        cpu.reg_write(R.UC_ARM_REG_R0,result)
        cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))

    def dmm_count(self,loaded,kind,count):
        self.u.mem_write(POOL,bytes(0x10000))
        for i in range(count):
            self.put(POOL+64*i,kind)
            # Include deferred resources with zero owner bytes; state+C
            # remains live until final release, as in donor CB7670.
            self.u.mem_write(POOL+64*i+12,struct.pack('<H',1 if i&1 else 4))
        self.put(REQUEST+0x10,kind);self.put(REQUEST+4,0x12345678)
        self.u.mem_write(REQUEST+12,struct.pack('<H',0x20))
        self.u.mem_write(REPLY,bytes(256));self.u.mem_write(REPLY+6,b'\x55\0')
        self.call(0xc1af5a,extra=((5,REQUEST),(10,REPLY)),end=0xc1af5e)
        expected=count if loaded and kind in (0x50504,0x50505,0x5056e,0x4fa)else 0
        assert int.from_bytes(self.u.mem_read(REPLY+4,2),'little')==expected
        assert bytes(self.u.mem_read(REPLY+6,2))==b'\x55\0'
        assert self.u.reg_read(R.UC_ARM_REG_R1)==0x12345678 and self.u.reg_read(R.UC_ARM_REG_R2)==0x20
        self.info=bytearray(216)
        self.info[4:8]=self.u.mem_read(REPLY+4,4)
        struct.pack_into('<HI',self.info,8,1,0)  # Number is at8; handle written separately atC.
        struct.pack_into('<I',self.info,12,0x8400)
        struct.pack_into('<3I',self.info,24,0x80000000,5,70*1024*1024)
        self.info=bytes(self.info)

    def prepared(self,index,observed):
        self.u.mem_write(PREPARED,bytes(0x400));self.setbyte(PREPARED,1)
        self.setbyte(PREPARED+0x308,16);self.put(0x1a3f3d0,2)
        entry=PREPARED+index*48
        self.put(entry+12,self.kind);self.put(entry+16,0x8400)
        self.u.mem_write(entry+20,b'\1\0')
        self.put(entry+24,0x80000000,5,70*1024*1024)
        if observed:
            # Entire native prepare-result publication window: info is at
            # original SP+18, index inR0, ready flag inR3, entry base inR1.
            self.u.mem_write(STACK+0x8018,self.info)
            self.call(0x478b5e,(index,entry,0,1),extra=((6,PREPARED),),end=0x478b62)
        else:self.setbyte(entry+8,1)
        return entry

    def acquire(self,family,ready):
        field=0x5adc if family=='second'else 0x5ad8
        self.put(FRAME+field,0xffffffff)
        self.put(FRAME+0xba8,1);self.put(FRAME+0x6150,1);self.put(FRAME+0x6078,1)
        self.put(FRAME+0x5c08,0);self.put(0x1a3f384,3)
        result=self.call(0xb0ce24 if family=='second'else 0xb0cf28,(FRAME,))
        assert not self.resource_guard and self.allocated==self.before_allocated
        if ready:
            assert result==0x8400 and self.word(FRAME+field)==0x8400
            assert self.word(FRAME+(0x5ec8 if family=='second'else 0x5eb0))==0x80000000
        else:assert result==0xffffffff

    def prune(self,loaded,enabled):
        old=FRAME+0x10000;head=QUEUE+4;nodes=QUEUE+0x100;holders=QUEUE+0x200
        self.put(QUEUE+4,nodes,nodes+12,2);self.put(QUEUE+20,0,500,1)
        self.put(nodes,nodes+12,head,holders);self.put(nodes+12,head,nodes,holders+4)
        self.put(holders,old,FRAME)
        self.put(old+0xb98,1000000);self.put(FRAME+0x66f4,1000001)
        self.put(FRAME+0x617c,0);self.discards.clear()
        cap,raw=self.values()
        self.call(0x47a2fc,(QUEUE,))
        expected=bool(loaded and enabled and(cap<8 or raw<12))
        assert bool(self.discards)==expected,(loaded,enabled,cap,raw,self.discards)
        assert self.word(QUEUE+12)==2-int(expected)


def verify(cp,controller,gateways,out):
    out.mkdir(exist_ok=False);cases=0;rows=[]
    for code in (CODE,0x37000000):
        w=Pipeline(cp,controller,gateways,out,code)
        for loaded,enabled,direct,family,count,observed,failed in itertools.product(
                (False,True),(0,1),(0,1),('first','second'),(0,21,33),(False,True),(False,True)):
            # Failed allocation is only selected by the direct path here.
            if failed and not direct:continue
            w.setup(loaded,enabled,1,16);w.direct=direct;w.fail=failed;w.allocations=0;w.resource_guard=0
            w.put(FRAME+0x66e8,2)
            w.call(0x4753c2,extra=((6,FRAME),),end=0x4753c6)
            w.dmm_count(loaded,w.kind,count)
            entry=w.prepared(0,observed)
            # First family has no bypass flag: its direct route is the
            # original prepared-miss fallback, not a newly forced flag.
            if direct:w.setbyte(PREPARED,0)
            w.put(0x1a3f39c,0,0,128)
            w.acquire(family,not failed)
            cap,raw=w.values()
            active=loaded and enabled and not failed
            sample=count if direct or observed else 0xffff
            expected=0xffffffff
            if active and(family=='first'or sample!=0xffff):expected=max(0,32-(sample if family=='second'else 0))
            assert raw==expected,(loaded,enabled,direct,family,count,observed,failed,raw,expected)
            assert w.allocations==int(bool(direct)),(loaded,enabled,direct,family,count,observed,failed,
                w.allocations,w.byte(entry+8),hex(w.word(entry+12)),hex(w.word(entry+16)),list(w.trace))
            if not direct:assert w.byte(entry+8)==0 and w.word(entry+16)==0xffffffff
            w.prune(loaded,enabled)
            rows.append(dict(code=hex(code),loaded=loaded,enabled=enabled,direct=direct,
                family=family,live_kind_count=count,prepared_observed=observed,
                failed=failed,raw_snapshot=raw,discard_boundary_calls=len(w.discards)))
            cases+=1
    report=dict(camera_IO=False,installed=False,complete_precapture=False,
        native_DMM_prepared_direct_Frame_prune_cases=cases,
        original_C2_resource_acquisition_and_prepared_transfer_executed=True,
        original_C2_accounting_and_prune_entry_executed=True,
        no_extra_image_reference_or_allocation=True,
        descriptor_stack_size_and_exception_unwind_layout_unchanged=True,
        allocation_IPC_locks_and_discard_completion_are_actors=True,
        preexisting_unobserved_prepared_count_stays_unknown=True,
        actual_pixels_card_save_or_final_RAW_return_tested=False,rows=rows)
    (out/'report.private.json').write_text(json.dumps(report,indent=2)+'\n')
    return{k:v for k,v in report.items()if k!='rows'}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','controller','gateways','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();print(json.dumps(verify(a.cp,a.controller,a.gateways,a.output),indent=2))
