"""Execute new fixed-resident display hooks against original A1 branches.

Device calls, metadata heap, OS locks, queue delivery are interface actors.
No display capture, pixels, user VM, device or digest operations.
"""
import argparse,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_INVALID
from unicorn import arm_const as R

BASE,CODE,STACK,STOP=0x108000,0x2700400,0x34000000,0x35000000
PARENT,HOLDER,VT,ACQUIRE,FINISH=0x38100000,0x38200000,0x39000000,0x39000100,0x39000110
REGS=[getattr(R,'UC_ARM_REG_R'+str(i))for i in range(13)]

class Model:
    def __init__(self,raw,output,bundle=None,*,cpu_model=R.UC_CPU_ARM_CORTEX_A9):
        self.output=output;self.a1=bundle is None;self.events=[];self.status=0
        self.next_heap=0x3a000000;self.allocated={};self.allocations=0;self.freed=0;self.depth=0
        self.frames=[];self.index=0;self.symbols={};self.device=0x11e59e0 if self.a1 else 0x10f5480
        self.u=u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model(cpu_model)
        def mapped(at,size):
            cursor=at&~4095;end=(at+size+4095)&~4095
            for lo,hi,_ in sorted(u.mem_regions()):
                hi+=1
                if hi<=cursor:continue
                if lo>=end:break
                if lo>cursor:u.mem_map(cursor,lo-cursor)
                cursor=max(cursor,hi)
            if cursor<end:u.mem_map(cursor,end-cursor)
        mapped(BASE,len(raw));u.mem_write(BASE,raw)
        for at,size in ((STACK,0x10000),(STOP,4096),(0x38000000,0x90000),
                        (PARENT,0x8000),(HOLDER,4096),(VT,4096),(0x3a000000,0x10000),
                        (self.device,4096),(0x1a53000,4096)):
            mapped(at,size)
        self.put(self.device,VT);self.put(VT+0x18,ACQUIRE|1);self.put(VT+0x1c,FINISH|1)
        if bundle:
            report=json.loads((bundle/'report.private.json').read_text())
            mapped(0x2700000,0x400000);u.mem_write(0x2700000,(bundle/'fixed-code.bin').read_bytes())
            for dest,src,size in report['initialized_state_copies']:u.mem_write(dest,raw[src:src+size])
            with (bundle/'controller/precapture-control.elf').open('rb')as f:
                e=ELFFile(f);origin=e.get_section_by_name('.text')['sh_addr']
                self.symbols={s.name:CODE+s['st_value']-origin for s in e.get_section_by_name('.symtab').iter_symbols()if s['st_value']}
        def actor(cpu,at,size,_):
            args=[cpu.reg_read(r)for r in REGS[:4]]
            if at==STOP:cpu.emu_stop();return
            if at==ACQUIRE:self.events.append(('acquire',));value=self.status&0xffffffff
            elif at==FINISH:self.events.append(('finish',));value=0
            elif at in (0x50ff1c,0xbd86d0):
                job=struct.unpack('<5I',cpu.mem_read(args[1],20))
                assert args[2]==HOLDER
                assert job[2]==(0x4bc6e5 if self.a1 else 0x475d99)
                self.events.append(('capture',args[2]));value=0
            elif at in (0xbb2bc0,0x4b0d20):
                assert args[:3]==[HOLDER,0x1000,1]
                self.events.append(('notify',0x1000));value=0
            elif at==0xb1ea08:
                self.events.append(('view',));value=args[0]
            elif at==0x5f267c:value=1
            elif at==0x5ee5a0:
                assert not self.depth;self.depth=1;value=0
            elif at==0x5ee988:
                assert self.depth==1;self.depth=0;value=0
            elif at==0x618aec:
                assert not self.depth
                value=self.next_heap;self.next_heap+=0x100
                self.allocated[value]=args[0];self.allocations+=1
            elif at==0x618b8c:
                assert not self.depth and args[0]in self.allocated
                del self.allocated[args[0]];self.freed+=1;value=0
            else:return
            cpu.reg_write(R.UC_ARM_REG_R0,value)
            cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
        def invalid(cpu,access,at,size,value,_):
            (output/('fault-A1.json'if self.a1 else'fault-candidate.json')).write_text(json.dumps(
                dict(PC=hex(cpu.reg_read(R.UC_ARM_REG_PC)),LR=hex(cpu.reg_read(R.UC_ARM_REG_LR)),address=hex(at),bytes=size),indent=2))
            return False
        u.hook_add(UC_HOOK_CODE,actor);u.hook_add(UC_HOOK_MEM_INVALID,invalid)
        self.parameters=self.call(self.symbols['precapture_feature_parameters'])if bundle else 0

    def put(self,at,*values):self.u.mem_write(at,struct.pack('<'+'I'*len(values),*values))
    def word(self,at):return struct.unpack('<I',self.u.mem_read(at,4))[0]
    def call(self,entry,args=(),*,end=STOP,extra=(),sp=None,return_sp=None):
        sp=STACK+0x8000 if sp is None else sp
        for i,r in enumerate(REGS):self.u.reg_write(r,0xabc00000+i)
        for r,v in zip(REGS,args):self.u.reg_write(r,v)
        for r,v in extra:self.u.reg_write(r,v)
        self.u.reg_write(R.UC_ARM_REG_SP,sp);self.u.reg_write(R.UC_ARM_REG_LR,STOP|1)
        try:self.u.emu_start(entry,end,count=40000)
        except Exception as error:
            (self.output/'failed-execution.json').write_text(json.dumps(dict(entry=hex(entry),PC=hex(self.u.reg_read(R.UC_ARM_REG_PC)),error=str(error)),indent=2));raise
        assert self.u.reg_read(R.UC_ARM_REG_PC)==end,hex(self.u.reg_read(R.UC_ARM_REG_PC))
        assert self.u.reg_read(R.UC_ARM_REG_SP)==(sp if return_sp is None else return_sp)
        assert not self.depth
        return self.u.reg_read(R.UC_ARM_REG_R0)
    def invoke(self,name,*args):return self.call(self.symbols[name],args)
    def frame(self,kind,marker,*,parent=True,owned=True):
        self.frame_at=at=0x38000000+self.index*0x10000;self.index+=1
        self.put(HOLDER,at)
        self.put(at+(0xbfc if self.a1 else 0xbb4),kind)
        self.put(at+(0x68a8 if self.a1 else 0x66e8),marker)
        self.put(at+(0x5c28 if self.a1 else 0x5aa0),PARENT if parent else 0)
        if not self.a1 and owned:
            assert self.invoke('pc_parameter_bind_header',self.parameters,at,1)==0
            self.frames.append(at)
        self.events=[]
        return at
    def pending(self):
        return self.u.mem_read(PARENT+0x5b70,1)[0]if self.a1 else self.invoke('pc_parameter_display_pending',self.parameters,PARENT)
    def acquire(self,later=False,status=0):
        self.status=status
        if self.a1:
            self.call(0x4e30c3 if later else 0x4e2c79,end=0x4e30d8 if later else 0x4e2c8e,extra=((R.UC_ARM_REG_R5,PARENT),))
        else:
            self.call(0x49ad25 if later else 0x49aaad,(self.device,),end=0x49ad2a if later else 0x49aab2,extra=((R.UC_ARM_REG_R4,self.frame_at),))
            assert self.u.reg_read(R.UC_ARM_REG_R0)==status&0xffffffff
        assert self.pending()==1
    def complete(self):
        assert self.call(0xba9ecf if self.a1 else 0xb15ea1,(HOLDER,))==0
        return list(self.events),self.pending()
    def cleanup(self,kind):
        if self.a1:
            if kind=='processed':self.call(0x4e0aa1,end=0x4e0ac2,extra=((R.UC_ARM_REG_R9,PARENT),))
            elif kind=='view':self.call(0x4e0e97,end=0x4e0eb8,extra=((R.UC_ARM_REG_R4,HOLDER),))
            else:self.call(0xbac159,end=0xbac172,extra=((R.UC_ARM_REG_R4,PARENT),))
        elif kind=='processed':
            # Execute the ORIGINAL pointer publication and later status move.
            # At the hook R10=Frame+5B40, but R5 is a processing result.
            self.call(0x498c5b,end=0x498c64,extra=((R.UC_ARM_REG_R5,self.frame_at),
                (R.UC_ARM_REG_R10,0x5f28),(R.UC_ARM_REG_R6,0x5b40)))
            anchor=self.u.reg_read(R.UC_ARM_REG_R10)
            assert anchor==self.frame_at+0x5b40
            self.call(0x498ce7,(17,),end=0x498ce8,extra=((R.UC_ARM_REG_R10,anchor),))
            result=self.u.reg_read(R.UC_ARM_REG_R5);assert result==17
            self.call(0x498d13,end=0x498d16,extra=((R.UC_ARM_REG_R5,result),
                (R.UC_ARM_REG_R10,anchor),(R.UC_ARM_REG_R8,0x1a533a4)))
            assert self.u.reg_read(R.UC_ARM_REG_R5)==17
            assert self.u.reg_read(R.UC_ARM_REG_R10)==anchor
        elif kind=='view':
            raise ValueError('49905E initializes a temporary object, not a Frame cleanup; C2 counterpart remains unresolved')
        else:
            sp=STACK+0x8000-24;self.put(sp,0xabc0000b,0xabc00004,0xabc00005,0xabc00006,0xabc00007,STOP|1)
            assert self.call(0xb183d5,extra=((R.UC_ARM_REG_R6,self.frame_at),),sp=sp,return_sp=STACK+0x8000)==0
        assert self.pending()==0
    def retire(self):
        for frame in self.frames+[PARENT]:
            delegate=frame+8;method=self.word(delegate)
            if method:self.call(method,(delegate,frame))
        assert not self.allocated and self.allocations==self.freed

def verify(bundle,a1,out,processed_only=False):
    out.mkdir(exist_ok=False)
    donor=Model(a1.read_bytes(),out);current=Model((bundle/'cp-fixed-precapture.bin').read_bytes(),out,bundle)
    cases=[]
    if processed_only:
        for model in(donor,current):
            model.frame(0,2);model.acquire(later=True);model.complete();model.cleanup('processed')
        assert donor.events==current.events
        current.retire()
        report=dict(passed=True,candidate=str(bundle),scope='only corrected processing cleanup ABI; unchanged passed branches not rerun',
            events=current.events,original_R10_field_anchor_executed=True,original_R5_status_move_executed=True,
            R5_processing_status_preserved=17,metadata_allocations=current.allocations,metadata_freed=current.freed,
            original_A1_cleanup_events_match=True,actors=['device calls','native queue','metadata heap','OS locks'],
            camera_IO=False,physical_display_or_black_screen_tested=False,pixels_or_saved_photo_tested=False)
        (out/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
        return report
    # One new connected scenario per branch; no old matrices rerun.
    for name,kind,marker,acquire,cleanup in (
        ('precapture_skips_late_display',4,2,True,None),
        ('ordinary_owned_consumes_pending',4,1,True,None),
        ('ordinary_owned_no_pending_still_notifies',4,1,False,None),
        ('nonclass4_defers_display_to_processing',0,2,True,'processed')):
        for model in (donor,current):model.frame(kind,marker)
        before=current.allocations
        if acquire:
            for model in(donor,current):model.acquire(later=name.startswith('nonclass'))
        a,p=donor.complete();b,q=current.complete()
        assert (a,p)==(b,q),(name,(a,p),(b,q))
        assert len([e for e in b if e[0]=='capture'])==1
        if cleanup:
            for model in(donor,current):model.cleanup(cleanup)
            assert [e for e in donor.events if e[0]!='view']==[e for e in current.events if e[0]!='view']
        # First use adds one parent record, later requests reuse it.
        assert current.allocations-before==(1 if name=='precapture_skips_late_display'else 0)
        cases.append(dict(case=name,events=current.events,pending=current.pending(),extra_metadata_allocations=current.allocations-before))
    for model in(donor,current):
        model.frame(4,1,parent=False)
    assert donor.complete()==current.complete()
    cases.append(dict(case='no_parent_preserves_capture_and_notification',events=current.events))
    # Native acquisition errors still carry pending ownership, exactly A1.
    for model in(donor,current):
        model.frame(4,2);model.acquire(status=-7);model.cleanup('error')
    assert donor.events==current.events
    cases.append(dict(case='native_acquire_error_cleanup',events=current.events,pending=current.pending()))
    # Explicit non-admitted fallback is original C2 behavior, not A1 parity.
    current.frame(0,2,owned=False);assert current.call(0xb15ea1,(HOLDER,))==0
    assert [e[0]for e in current.events]==['finish','capture']
    cases.append(dict(case='nonadmitted_native_C2_fallback',events=current.events))
    current.retire()
    report=dict(passed=True,candidate=str(bundle),new_cases=cases,
        original_A1_and_candidate_instruction_paths_executed=True,
        view_cleanup_counterpart_unresolved=True,original_C2_capture_job_continuation=True,
        metadata_allocations=current.allocations,metadata_freed=current.freed,
        repeated_parent_acquire_allocates_again=False,metadata_final_delegate_cleanup=True,
        actors=['device acquire/finish','native queue delivery','notification delivery','metadata heap','OS locks','view constructor'],
        production_cold_boot=False,physical_display_or_black_screen_tested=False,
        pixels_or_saved_photo_tested=False,camera_IO=False)
    (out/'report.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
    return report

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in('bundle','a1-cp','output'):p.add_argument('--'+key,type=Path,required=True)
    p.add_argument('--processed-only',action='store_true')
    a=p.parse_args();report=verify(a.bundle,a.a1_cp,a.output,a.processed_only)
    print(json.dumps(report,ensure_ascii=False,indent=2))
