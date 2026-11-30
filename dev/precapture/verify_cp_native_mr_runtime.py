"""Compare original MR request/queued wait/clear/reply with the real controller.

Both native frozen-job serializers and member-invoke thunks execute. Queue OS,
event services, diagnostics and terminal transport are explicit actors. Native
parameter-loop/copy/producer windows remain separate from export composition.
"""
import argparse
import itertools
import json
import struct
from functools import lru_cache
from collections import deque
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn import arm_const as R

BASE, CODE, STATE = 0x108000, 0x36000000, 0x33000000
STACK, STOP, PACKET, RESPONSE = 0x34000000, 0x35000000, 0x33010000, 0x33011000
REGS = tuple(getattr(R, 'UC_ARM_REG_R'+str(i)) for i in range(13))
@lru_cache(maxsize=None)
def controller_layouts(path):
    names={'precapture_feature','pc_native_mr_runtime','pc_mr_parameter_state'}
    found={}
    with path.open('rb') as stream:
        dwarf=ELFFile(stream).get_dwarf_info()
        for unit in dwarf.iter_CUs():
            for die in unit.iter_DIEs():
                if die.tag!='DW_TAG_structure_type':continue
                attr=die.attributes.get('DW_AT_name')
                if attr is None or 'DW_AT_byte_size' not in die.attributes:continue
                name=attr.value.decode()
                if name not in names:continue
                found[name]={child.attributes['DW_AT_name'].value.decode():
                    child.attributes['DW_AT_data_member_location'].value
                    for child in die.iter_children() if child.tag=='DW_TAG_member'}
                if names<=found.keys():return found
    raise AssertionError('Controller MR layouts absent: '+str(names-found.keys()))


class World:
    def __init__(self, cp, controller, output, native=False, code=CODE):
        self.native=native;self.output=output;self.code=code
        self.u=Uc(UC_ARCH_ARM,UC_MODE_ARM);self.pages=set()
        raw=cp.read_bytes();self.map(BASE,len(raw));self.u.mem_write(BASE,raw)
        self.map(STACK,0x10000);self.map(STOP,4096);self.map(STATE,0x14000)
        self.queue=deque();self.events=[];self.trace=deque(maxlen=24)
        self.queue_calls=0;self.invoke_calls=0;self.reject_queue=False;self.reads=[];self.copies=[]
        if native:
            self.owner=0x1f1b920;self.work=0x173e42c;self.control=0x1f16030
            self.mask=0x1923ea8;self.pending=self.mask+4;self.master=0x1502ec8
            self.queue_owner=0x1923e58;self.queue_os=0x63e830
            self.serializer=0x5604e0;self.invoke=0x94c05e
            self.wait=self.owner+0x1630;self.force=self.owner+0x5e0
            self.latch=self.owner+0x5e6;self.age=self.wait+8
            self.first=self.control+0x7ea;self.second=self.work+0x40d
            self.activity=0x1a07041;self.current=0x264;self.detected=0x9d0
            self.fallback=0x11d9;self.guard=0xdb4
            self.services={0xbd88ac:'diagnostic',0xbb544a:'diagnostic',
                           0xb75b52:'set',0xb75baa:'clear',0x4fd820:'reply'}
            for at,size in ((self.owner,0x4000),(self.work,0x500),(self.control,0x800),
                            (0x19386ac,4096),(0x1743000,4096),(0x19bbc94,4)):
                self.map(at,size)
        else:
            fm=json.loads((controller/'feature.private.json').read_text())
            payload=bytearray((controller/fm['code_file']).read_bytes())
            struct.pack_into('<I',payload,fm['state_binding']['offset'],STATE)
            self.map(code,len(payload));self.u.mem_write(code,bytes(payload))
            self.exports={name:code+offset for name,offset in fm['exports'].items()}
            self.owner=0x2018df8;self.work=0x186bf24;self.control=0x2013da8
            self.mask=0x1a3ab00;self.master=0x165a720
            self.queue_owner=0x1a3aae0;self.queue_os=0x5ecb84
            self.serializer=0x50ff1c;self.invoke=0xb1685a
            layouts=controller_layouts(controller/'precapture-control.elf')
            feature,runtime,parameters=(layouts[name] for name in
                ('precapture_feature','pc_native_mr_runtime','pc_mr_parameter_state'))
            self.runtime=STATE+feature['mr'];self.params=self.runtime+runtime['parameters']
            self.input_forced=self.runtime+runtime['input_forced']
            self.latched_enabled=self.params+parameters['latched_enabled']
            self.pending=self.runtime+runtime['mode_pending']
            self.wait=self.params+parameters['wait'];self.force=self.params+parameters['forced']
            self.latch=self.params+parameters['identifier'];self.age=self.wait+8
            self.first=self.params+parameters['published']+5;self.second=self.first+6
            self.activity=0x1b1dea4;self.current=0x244;self.detected=0x940
            self.fallback=0x109d;self.guard=0xd3b
            self.services={0xb20bce:'diagnostic',0xae25e2:'set',0xae263a:'clear',0x4b3c48:'reply'}
            self.map(self.owner,0x2000);self.map(self.work,0x400);self.map(self.control,0x800)
        for at,size in ((self.master,0x1000),(self.mask,0x100),
                        (self.queue_owner,0x100),(self.activity,4)):
            self.map(at,size)
        self.u.hook_add(UC_HOOK_CODE,self.actor)
        if not native:self.call(self.exports['cp_precapture_initialize'],(STATE,))

    def map(self,at,size):
        for page in range(at&~4095,(at+size+4095)&~4095,4096):
            if page not in self.pages:self.u.mem_map(page,4096);self.pages.add(page)
    def put(self,at,*values):self.u.mem_write(at,struct.pack('<'+'I'*len(values),*values))
    def word(self,at):return struct.unpack('<I',self.u.mem_read(at,4))[0]
    def byte(self,at):return self.u.mem_read(at,1)[0]
    def setbyte(self,at,value):self.u.mem_write(at,bytes([value]))
    def actor(self,cpu,at,size,_):
        self.trace.append(hex(at))
        if at in (0xb9bed0,0xb0885c):self.reads.append('capturing')
        if at in (0xb9bedc,0xb08868):self.reads.append('precapturing')
        if at==0x61e60c and not self.native:
            self.copies.append(tuple(cpu.reg_read(reg) for reg in REGS[:3]))
        if at==self.serializer:self.queue_calls+=1
        if at==self.invoke:self.invoke_calls+=1
        args=[cpu.reg_read(reg) for reg in REGS[:4]]
        if at==self.queue_os:
            assert args[0]==0x38 and args[2]==28
            if not self.reject_queue:self.queue.append(bytes(cpu.mem_read(args[1],28)))
            # Return0 is the explicit OS queue-acceptance input, not native
            # scheduling or camera progress. The serializer executes in ROM.
            result=1 if self.reject_queue else 0
        else:
            kind=self.services.get(at)
            if kind is None:return
            if kind in ('set','clear'):
                assert args[0]==0x10000
                self.events.append((kind,self.word(self.mask),self.byte(self.pending)))
            elif kind=='reply':
                assert args[1]==12
                reply=bytes(cpu.mem_read(args[0],12))
                # Byte1 is the original reply constructor's padding.
                normalized=reply[:1]+b'\0'+reply[2:]
                self.events.append((kind,normalized.hex(),args[2],self.word(self.mask),self.byte(self.pending)))
            result=0
        cpu.reg_write(R.UC_ARM_REG_R0,result)
        cpu.reg_write(R.UC_ARM_REG_PC,cpu.reg_read(R.UC_ARM_REG_LR))
    def call(self,at,args=(),extra=(),end=STOP):
        sp=STACK+0x8000
        for i,reg in enumerate(REGS):self.u.reg_write(reg,0xabc00000+i)
        for i,value in enumerate(args):
            if i<4:self.u.reg_write(REGS[i],value)
            else:self.put(sp+(i-4)*4,value)
        for reg,value in extra:self.u.reg_write(REGS[reg],value)
        self.u.reg_write(R.UC_ARM_REG_SP,sp);self.u.reg_write(R.UC_ARM_REG_LR,STOP|1)
        entry=at if not self.native and self.code<=at<self.code+0x100000 else at|1
        try:self.u.emu_start(entry,end,count=20000)
        except Exception:
            (self.output/('donor-fault.json' if self.native else 'controller-fault.json')).write_text(
                json.dumps(dict(PC=hex(self.u.reg_read(R.UC_ARM_REG_PC)),trace=list(self.trace)),indent=2))
            raise
        assert self.u.reg_read(R.UC_ARM_REG_PC)==end
        assert self.u.reg_read(R.UC_ARM_REG_SP)==sp
        if end==STOP:
            assert [self.u.reg_read(REGS[i]) for i in range(4,12)]==[0xabc00000+i for i in range(4,12)]
        return self.u.reg_read(R.UC_ARM_REG_R0)
    def reset(self,mode,mask,active,forced,blocked=0):
        self.queue.clear();self.events.clear();self.reject_queue=False
        if self.native:
            self.u.mem_write(self.wait,bytes(12));self.put(self.force,0)
            self.setbyte(self.owner+0xd97,1)
        else:
            self.call(self.exports['cp_precapture_initialize'],(STATE,))
        self.put(self.mask,mask);self.setbyte(self.pending,0)
        self.put(self.master+(0x148 if self.native else 0x138),mode)
        self.put(self.queue_owner+0x18,0x38)
        self.u.mem_write(self.activity,bytes([0,active]))
        self.setbyte(self.owner+self.guard,blocked)
        self.setbyte(self.owner+0xa,1);self.setbyte(self.owner+0xb,1)
        self.setbyte(self.owner+self.current,0);self.setbyte(self.owner+self.detected,0)
        self.setbyte(self.owner+self.fallback,1)
        self.setbyte(self.first,0);self.setbyte(self.second,0)
        # Original native state getters return0 while their switch is0.
        for at in ((0x121d4a0,0x18eced0) if self.native else (0x1107178,0x1a03ac0)):
            self.map(at,0x20);self.put(at,0)
        packet=struct.pack('<II4BHH4B',0x40df0005,0x12345678,2,1,0,0,0x123,0x456,forced,0,0,0)
        self.put(PACKET-12,0x80020002,20,0);self.u.mem_write(PACKET,packet)
        self.u.mem_write(RESPONSE,struct.pack('<BBHII',1,0,0x40df,0x12345678,0xf000))
    def request(self):
        if self.native:self.call(0x3838f0,(PACKET,))
        else:self.call(self.exports['cp_precapture_mr_reply'],(RESPONSE,12,0x80020002,PACKET))
    def invoke_next(self):
        job=self.queue.popleft();self.u.mem_write(RESPONSE+0x100,job)
        self.call(struct.unpack_from('<I',job)[0],(RESPONSE+0x100,*struct.unpack_from('<II',job,20)))
    def apply(self):
        if self.native:
            # Full original MR copy is tested separately; execute its extra
            # forced suffix and the original callback/active reset suffix.
            self.call(0x90c680,extra=((4,self.owner),(8,RESPONSE+0x200)),end=0x90c69c)
            self.call(0x351b86,extra=((10,self.owner),),end=0x351bac)
        else:self.call(self.exports['cp_precapture_mr_parameter_applied'],(1,))
    def publish(self,ready):
        if self.native:
            self.setbyte(self.first,ready);self.setbyte(self.second,ready)
        else:
            # Export-level producer attachment; actual native producer/copy
            # windows are not supplied by this scenario.
            self.setbyte(self.first,ready);self.setbyte(self.second,ready)
    def wait_update(self,ready):
        self.setbyte(self.owner+self.current,1)
        if self.native:
            self.u.mem_write(self.owner+0x5e8,struct.pack('<H',0))
            self.u.mem_write(self.work+0x164,struct.pack('<H',123))
            self.u.mem_write(self.work+0x224,struct.pack('<H',123 if ready else 456))
            self.put(STACK+0x8044,self.work)
            self.call(0x935492,extra=((6,self.owner),(4,self.control)),end=0x9354e2)
        else:
            self.u.mem_write(self.latch+2,struct.pack('<H',0))
            self.u.mem_write(self.work+0x15c,struct.pack('<H',123))
            self.u.mem_write(self.work+0x20c,struct.pack('<H',123 if ready else 456))
            assert self.call(self.exports['cp_precapture_mr_parameter_wait'])==0
    def snapshot(self):
        return dict(mask=self.word(self.mask),pending=self.byte(self.pending),
                    callback=bool(self.word(self.wait+4)),age=int.from_bytes(self.u.mem_read(self.age,2),'little'),
                    forced=self.word(self.force),first=self.byte(self.first),second=self.byte(self.second),
                    queued=len(self.queue),events=self.events[:])

    def buffer_setup(self,slot,active):
        if self.native:
            self.buffer_layouts=((0x1f0d460,0x173bb80,0x1f16030,0x7ec,0xfd8,0x8da934,0x8daa86),
                                 (0x173cb88,0x173b330,0x173e42c,0x424,0x848,0x8da890,0x8daa54))
        else:
            self.buffer_layouts=((0x200b5a0,0x1868ae0,0x2013da8,0x7e8,0xfd0,0x8776be,0x8777b6),
                                 (0x1869ab4,0x1868330,0x186bf24,0x3d4,0x7a8,0x87761a,0x877784))
        for kind,(first,committed,reader,stride,meta,_,_) in enumerate(self.buffer_layouts):
            for at,size in ((first,stride*3),(committed,stride*2+0x20),(reader,stride)):
                self.map(at,size);self.u.mem_write(at,bytes(size))
            self.u.mem_write(committed+meta,bytes([active,15,0,0]))
            if kind==1:
                for offset in ((0x164,0x224) if self.native else (0x15c,0x20c)):
                    self.u.mem_write(first+slot*stride+offset,struct.pack('<H',123))
        self.put(0x121d4a0 if self.native else 0x1107178,1)
        self.put((0x18eced0 if self.native else 0x1a03ac0)+0x10,5)

    def buffer_publish(self,slot,result):
        control=self.buffer_layouts[0][0]+slot*self.buffer_layouts[0][3]
        work=self.buffer_layouts[1][0]+slot*self.buffer_layouts[1][3]
        if self.native:
            self.put(STACK+0x8020,result)
            self.call(0x34d88c,extra=((5,self.owner),(8,control)),end=0x34d8aa)
            self.call(0x34bba6,extra=((5,self.owner),(11,work)),end=0x34bbba)
        else:
            assert self.call(self.exports['cp_precapture_mr_publish'],(0,self.owner,control,result))==0
            assert self.call(self.exports['cp_precapture_mr_publish'],(1,self.owner,work,0))==0
        for kind,(first,_,_,stride,_,commit,reader) in enumerate(self.buffer_layouts):
            for function,args in ((commit,(first+slot*stride,)),(reader,())):
                self.copies.clear();self.call(function,args)
                if not self.native:
                    # Explicit companions to actual native copies. Installing
                    # these companions at the copy sites is still outstanding.
                    for destination,source,size in self.copies:
                        assert self.call(self.exports['cp_precapture_mr_copy'],
                                         (kind,destination,source,size))==0


def verify(cp,donor,controller,output,extended_only=False):
    output.mkdir(exist_ok=False)
    a=World(donor,controller,output,native=True)
    worlds=[World(cp,controller,output,code=base) for base in (CODE,CODE+0x1000000)]
    cases=transitions=0
    inputs=() if extended_only else itertools.product((0,1,2,0x1a),(0,4),(0,1),(0,1,255),(0,1))
    for mode,mask,active,forced,ready in inputs:
        for c in worlds:
            for w in (a,c):
                w.reset(mode,mask,active,forced)
                if w.native:
                    w.put(RESPONSE+0x200,w.master)
                    w.put(w.master+0x408,forced)
            def equal(stage):
                nonlocal transitions
                original,actual=a.snapshot(),c.snapshot()
                if original!=actual:
                    fault=dict(inputs=(mode,mask,active,forced,ready),stage=stage,original=original,controller=actual)
                    (output/'failure.json').write_text(json.dumps(fault,indent=2));raise AssertionError(fault)
                transitions+=1
            for w in (a,c):w.request()
            equal('request')
            if mode in (1,0x1a):
                assert not any(e[0]=='reply' for e in c.events)
                for w in (a,c):w.invoke_next()
                equal('begin-delivered')
                assert not any(e[0]=='reply' for e in c.events)
                if active:
                    for w in (a,c):w.apply();w.publish(ready);w.wait_update(ready)
                    equal('parameter-wait')
                # Queue admission/callback returns cannot produce the reply.
                assert not any(e[0]=='reply' for e in c.events)
                if c.queue:
                    for w in (a,c):w.invoke_next()
                    equal('clear-delivered')
                    assert c.events[-1][0]=='reply'
                else:assert active and not ready and forced!=1
            cases+=1
    apply_cases=latch_cases=interleavings=deadline_steps=legacy_cases=cache_lifetimes=buffer_cases=0
    for c in worlds:
        for callback,capturing,active,pending,forced in itertools.product(
                (0,0x45000001),(0,1),(0,1,2),(0,255),(0,1,255)):
            outcomes=[]
            for w in (a,c):
                w.reset(1,0,active,forced)
                w.u.mem_write(w.activity,bytes([capturing,active]))
                w.put(w.wait+4,callback);w.setbyte(w.wait,pending);w.put(w.force,0x1234)
                if w.native:w.put(RESPONSE+0x200,w.master);w.put(w.master+0x408,forced)
                else:w.put(w.input_forced,forced)
                w.reads.clear();w.apply()
                outcomes.append((w.byte(w.wait),w.word(w.force),w.reads[:]))
            assert outcomes[0]==outcomes[1],(callback,capturing,active,pending,forced,outcomes)
            apply_cases+=1
        for enabled,first,second,callback,capturing,pending,requested in itertools.product(
                (0,1),(0,1),(0,1),(0,0x45000001),(0,1),(0,1),(2,0xffff)):
            outcomes=[]
            for w in (a,c):
                w.setbyte(w.owner+0xb,first);w.setbyte(w.owner+0xa,second)
                w.setbyte(w.owner+w.current,255);w.setbyte(w.activity,capturing)
                w.put(w.wait+4,callback);w.reads.clear()
                if w.native:
                    w.setbyte(0x19bbc94,pending)
                    w.u.mem_write(w.owner+0x5e8,struct.pack('<H',requested))
                    w.call(0x90c6ae,(enabled,first,second,255,callback,w.owner+0x5e8))
                    outcomes.append((w.byte(0x19bbc94),bytes(w.u.mem_read(w.owner+0x5e8,2)),w.reads[:]))
                else:
                    w.put(w.latched_enabled,enabled)
                    w.u.mem_write(w.latch,struct.pack('<BBH',pending,0xa5,requested))
                    w.call(w.exports['cp_precapture_mr_parameter_latch'],(w.owner,))
                    assert w.byte(w.latch+1)==0xa5
                    outcomes.append((w.byte(w.latch),bytes(w.u.mem_read(w.latch+2,2)),w.reads[:]))
            assert outcomes[0]==outcomes[1],(enabled,first,second,callback,capturing,pending,requested,outcomes)
            latch_cases+=1
        for initial_mask in (0,4):
            for w in (a,c):w.reset(1,initial_mask,1,0);w.request();w.invoke_next()
            # Ordinary completion may clear its own block, but must retain
            # reason2 and must not send the cached MR reply.
            a.call(0xba1aae,(4,));c.call(c.exports['cp_precapture_mr_clear'],(4,))
            assert a.snapshot()==c.snapshot() and c.word(c.mask)==2
            assert not any(e[0]=='reply' for e in c.events)
            for w in (a,c):w.publish(1);w.wait_update(1)
            assert a.snapshot()==c.snapshot()
            for w in (a,c):w.invoke_next()
            assert a.snapshot()==c.snapshot() and c.word(c.mask)==0
            interleavings+=1
        for w in (a,c):w.reset(1,0,1,255);w.request();w.invoke_next();w.publish(1)
        for tick in range(60):
            for w in (a,c):w.wait_update(0)
            assert a.snapshot()==c.snapshot()
            assert len(c.queue)==(1 if tick==59 else 0)
            assert not any(e[0]=='reply' for e in c.events)
            deadline_steps+=1
        for w in (a,c):w.invoke_next()
        assert a.snapshot()==c.snapshot()
        for w in (a,c):
            w.reset(1,0,0,0);w.request()
            # The original AP request and immediate reply stack can vanish
            # before either queued job executes. Retain copied values only.
            w.u.mem_write(PACKET,b'\xcc'*20);w.u.mem_write(RESPONSE,b'\xdd'*12)
            w.invoke_next();w.invoke_next()
        assert a.snapshot()==c.snapshot();cache_lifetimes+=1
        # A16-byte legacy AP packet abuts unmapped memory. The original
        # length accessor must prevent reading the donor-only byte16.
        c.reset(0,0,0,0);short=0x45000ff0;c.map(short-12,28)
        c.put(short-12,0x80020002,16,0)
        c.u.mem_write(short,struct.pack('<II4BHH',0x40df0005,0x12345678,2,1,0,0,0x123,0x456))
        c.call(c.exports['cp_precapture_mr_reply'],(RESPONSE,12,0x80020002,short))
        assert c.word(c.input_forced)==0 and c.events[-1][0]=='reply';legacy_cases+=1
        for slot,active,blocked,result in itertools.product((0,2),(0,1),(0,1),(0,1,255)):
            for w in (a,c):
                w.reset(1,0,1,0,blocked);w.request();w.invoke_next()
                if w.native:w.put(RESPONSE+0x200,w.master)
                w.apply();w.buffer_setup(slot,active);w.buffer_publish(slot,result)
                w.wait_update(1)
            assert a.snapshot()==c.snapshot(),(slot,active,blocked,result,a.snapshot(),c.snapshot())
            assert bool(c.queue)==bool(not blocked and result)
            if c.queue:
                for w in (a,c):w.invoke_next()
                assert a.snapshot()==c.snapshot()
            buffer_cases+=1
    report=dict(camera_IO=False,installed=False,complete_precapture=False,
                original_request_wait_clear_reply_lifecycle_cases=cases,
                compared_stage_snapshots=transitions,independent_RX_bases=2,
                C2_original_queue_serializer_calls=sum(w.queue_calls for w in worlds),
                C2_original_member_invoke_calls=sum(w.invoke_calls for w in worlds),
                original_forced_apply_and_pending_reset_cases=apply_cases,
                original_latch_caller_input_cases=latch_cases,
                non_MR_clear_interleavings=interleavings,
                native_60_update_deadline_steps=deadline_steps,
                queued_reply_survives_request_stack_release_cases=cache_lifetimes,
                legacy_16_byte_request_unmapped_boundary_cases=legacy_cases,
                original_publish_copy_reader_wait_lifecycle_cases=buffer_cases,
                C2_native_activity_and_parameter_image_getters_executed=True,
                actual_controller_exports_executed=True,
                OS_queue_event_diagnostic_terminal_transport_are_actors=True,
                native_producer_loop_and_copy_sites_hooked=False,
                actual_RTOS_delivery_or_camera_card_write=False)
    (output/'report.private.json').write_text(json.dumps(report,indent=2));return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','donor','controller','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--extended-only',action='store_true')
    args=p.parse_args();print(json.dumps(verify(args.cp,args.donor,args.controller,args.output,args.extended_only),indent=2))
