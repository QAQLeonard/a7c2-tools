"""Verify exact writer-receipt identity and ambiguous/early-event retention.

Inputs are explicit synthetic native-format packets,not camera observations.
Neither successful writes nor native APIs are stubbed into an original call.
"""
import argparse,json,struct
from pathlib import Path
from unicorn import arm_const as A,arm64_const as X
from support.build import compile_shared
from support.elf import image_loader
from support.memory import MEM,STACK,STOP

STATE,ACTION,INPUT,BINDING,PACKET,COMPLETION,VIEW=MEM,MEM+0x2000,MEM+0x2100,MEM+0x2300,MEM+0x2400,MEM+0x2500,MEM+0x2600
ENTRIES=tuple('precapture_writer_'+n for n in ('reserve','reserve_native','bind','notify','notify_event','check_completion','commit','view'))


class VM:
    def __init__(self,path,arch):
        self.u,self.syms=image_loader(path,arch,ENTRIES);self.arch=arch
        self.u.mem_map(MEM+0x1000,0x3000)
        self.u.mem_write(ACTION,struct.pack('<8IQ',6,7,9,1,0x1001,500,20,1,10000000))
        raw=bytearray(0x150);struct.pack_into('<Q',raw,0x18,0x1234567800001000)
        self.u.mem_write(INPUT,bytes(raw))
        self.u.mem_write(COMPLETION,struct.pack('<8I',6,7,9,1,1,0,0,1))
    def call(self,name,*args):
        u=self.u
        if self.arch=='aarch64':
            regs=[getattr(X,f'UC_ARM64_REG_X{i}') for i in range(8)]
            sp,lr,pc=X.UC_ARM64_REG_SP,X.UC_ARM64_REG_LR,X.UC_ARM64_REG_PC
        else:
            regs=[A.UC_ARM_REG_R0,A.UC_ARM_REG_R1,A.UC_ARM_REG_R2,A.UC_ARM_REG_R3]
            sp,lr,pc=A.UC_ARM_REG_SP,A.UC_ARM_REG_LR,A.UC_ARM_REG_PC
        for reg,val in zip(regs,args):u.reg_write(reg,val)
        u.reg_write(sp,STACK+0x3000);u.reg_write(lr,STOP|(self.arch=='thumb'))
        u.emu_start(self.syms['precapture_writer_'+name],STOP,count=100000)
        assert u.reg_read(pc)==STOP
        r=u.reg_read(regs[0])&0xffffffff
        return r if r<0x80000000 else r-(1<<32)
    def reserve(self):return self.call('reserve',STATE,ACTION,INPUT,0x150)
    def bind(self,pairs=((7,101),),*,status=0,raw=0x1234567800001000,tag=0x1d):
        body=bytearray(40);struct.pack_into('<2I',body,0,tag,len(pairs))
        for i,pair in enumerate(pairs):struct.pack_into('<2I',body,8+8*i,*pair)
        self.u.mem_write(BINDING,struct.pack('<iIQ',status,0,raw)+body)
        return self.call('bind',STATE,BINDING)
    def notify(self,media=7,record=101,*,error=0,kind=1,event=0x100c):
        body=bytearray(88)
        for off,value in ((0,0x100d),(4,kind),(8,media),(12,record),(84,error)):struct.pack_into('<I',body,off,value)
        self.u.mem_write(PACKET,bytes(body));return self.call('notify_event',STATE,event,PACKET,88)
    def view(self):
        assert self.call('view',STATE,VIEW)==1
        return tuple(struct.unpack('<8I',self.u.mem_read(VIEW,32)))


def exercise(path,arch):
    results=[]
    def new():return VM(path,arch)
    v=new();assert v.reserve()==1 and v.bind(((7,101),(8,202)))==1
    assert v.call('check_completion',STATE,COMPLETION)==-16
    assert v.notify(7,999)==0 and v.notify(8,101)==0
    assert v.notify()==1 and v.notify()==0 and v.view()[0]==2
    assert v.notify(8,202)==1 and v.view()[0]==3
    assert v.call('check_completion',STATE,COMPLETION)==1
    assert v.call('commit',STATE,COMPLETION)==1 and v.view()[0]==0
    results.append('exact-pair-all-media-and-explicit-completion')
    # Generation/ticket/lease are not present in the native notification. A
    # repeated native key must refuse even when the workflow generation changed.
    v.u.mem_write(ACTION+4,struct.pack('<3I',8,10,2))
    assert v.reserve()==1 and v.bind()==-5 and v.view()[0]==4
    results.append('native-key-reuse-between-generations-retains-unknown')
    for early_error in (0,1):
        v=new();assert v.reserve()==1 and v.notify(error=early_error)==1
        assert v.bind()==(1 if not early_error else -5)
        assert v.view()[0]==(3 if not early_error else 4)
        results.append('early-event-'+str(early_error))
    v=new();assert v.reserve()==1
    for i in range(16):assert v.notify(10+i,100+i)==1
    assert v.notify()==-5 and v.view()[0]==4
    results.append('early-queue-overflow-is-unknown')
    for name,kwargs in (('native-error',dict(status=1)),('RAW-object-changed',dict(raw=0x1000)),
                        ('untyped-result',dict(tag=0)),('foreign-result-tag',dict(tag=0x19)),
                        ('empty-output',dict(pairs=())),('duplicate-output',dict(pairs=((7,101),(7,101))))):
        v=new();assert v.reserve()==1 and v.bind(**kwargs)==-5 and v.view()[0]==4
        frozen=bytes(v.u.mem_read(STATE,4376))
        assert v.reserve()==-5 and v.notify()==-5
        assert bytes(v.u.mem_read(STATE,4376))==frozen
        results.append(name+'-retains-entire-state')
    for event,kind in ((0,1),(0x100c,0),(0x100c,2),(0x100d,1)):
        v=new();assert v.reserve()==1 and v.bind()==1
        frozen=bytes(v.u.mem_read(STATE,4376))
        assert v.notify(event=event,kind=kind)==0
        assert bytes(v.u.mem_read(STATE,4376))==frozen
        results.append('foreign-event-'+str(event)+'-'+str(kind))
    v=new();assert v.reserve()==1 and v.bind()==1
    v.notify(event=0x100d);frozen=bytes(v.u.mem_read(STATE,4376))
    assert v.call('notify',STATE,PACKET,88)==-95
    assert bytes(v.u.mem_read(STATE,4376))==frozen
    assert v.call('check_completion',STATE,COMPLETION)==-16
    results.append('bare-or-countdown-payload-never-acknowledges-save')
    v=new();assert v.reserve()==1 and v.bind()==1 and v.notify(error=1)==-5
    results.append('matched-write-error-never-completes')
    for offset in (4,8,16):
        v=new();assert v.reserve()==1 and v.bind()==1 and v.notify()==1
        v.u.mem_write(COMPLETION+offset,struct.pack('<I',99))
        frozen=bytes(v.u.mem_read(STATE,4376))
        assert v.call('commit',STATE,COMPLETION)==-116
        assert bytes(v.u.mem_read(STATE,4376))==frozen
        results.append('stale-completion-'+str(offset))
    v=new();v.u.mem_write(INPUT+0x20,struct.pack('<Q',0x1234))
    assert v.reserve()==-95 and bytes(v.u.mem_read(STATE,4376))==bytes(4376)
    results.append('two-RAW-inputs-refuse-before-native-submit')
    v=new();assert v.reserve()==1 and v.bind()==1 and v.notify()==1
    assert v.call('commit',STATE,COMPLETION)==1
    v.u.mem_write(STATE+36,struct.pack('<I',509))
    frozen=bytes(v.u.mem_read(STATE,4376))
    assert v.reserve()==-28 and bytes(v.u.mem_read(STATE,4376))==frozen
    results.append('history-capacity-refuses-before-native-submit')
    v=new();assert v.reserve()==1
    v.u.mem_write(COMPLETION+12,struct.pack('<I',2))
    assert v.call('check_completion',STATE,COMPLETION)==-5 and v.view()[0]==4
    results.append('unknown-completion-retains-binding')
    def source(v,key=0xa27f,*,pointer_mismatch=False,both=False,second=False):
        v.u.mem_write(ACTION+16,struct.pack('<I',0xa27f))
        body=bytearray(680);pointer=0x1234567800001000
        struct.pack_into('<Q',body,0,pointer+int(pointer_mismatch))
        struct.pack_into('<Q',body,8+(0x20 if second else 0x18),pointer)
        if both:struct.pack_into('<Q',body,8+0x20,pointer+0x1000)
        struct.pack_into('<I',body,8+0x150+0x120,key)
        v.u.mem_write(MEM+0x2800,bytes(body))
    for second in (False,True):
        v=new();source(v,second=second)
        assert v.call('reserve_native',STATE,ACTION,MEM+0x2800,680)==1
        assert v.bind()==1 and v.notify()==1
        assert v.call('check_completion',STATE,COMPLETION)==1
        results.append('native-RAW120-key-bound-slot-'+str(int(second)))
    for name,kwargs,wanted in (
        ('different-held-handle',dict(key=0xce2a),-116),
        ('different-RAW-pointer',dict(pointer_mismatch=True),-116),
        ('two-RAW-objects',dict(both=True),-95),
        ('zero-key',dict(key=0),-22),('unmarked-key',dict(key=0x1001),-22),
        ('wide-key',dict(key=0x18001),-22),('invalid-slot',dict(key=0x83ff),-22)):
        v=new();source(v,**kwargs)
        frozen=bytes(v.u.mem_read(STATE,4376))
        assert v.call('reserve_native',STATE,ACTION,MEM+0x2800,680)==wanted
        assert bytes(v.u.mem_read(STATE,4376))==frozen
        results.append('native-source-'+name+'-refused-before-submit')
    return results


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--zig',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();a.output.mkdir(exist_ok=False);results={}
    for arch in ('thumb','aarch64'):
        elf=a.output/(arch+'-writer.elf')
        compile_shared(a.zig,arch,elf,[Path(__file__).with_name('writer_receipt.c')])
        results[arch]=exercise(elf,arch)
    assert results['thumb']==results['aarch64']
    report=dict(schema='OFFLINE_NATIVE_FORMAT_WRITER_RECEIPT_COMPONENT/1',camera_IO=False,
        cases_per_ISA=len(results['thumb']),cases=results['thumb'],
        real_CP_RAW_to_AP_RawInfo_binding_proven=False,physical_write_or_durability_proven=False)
    (a.output/'report.private.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(len(results['thumb']),'writer identity/lifetime cases per ISA;no camera IO')


if __name__=='__main__':main()
