"""New combined native diagnostic,offline original instructions;not installed."""
import argparse,hashlib,io,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import UC_HOOK_CODE
from support.build import compile_shared
from support.raw_lease_model import Fixture,POOL,NODE
from support.raw_probe_layout import build,STATE,BASE
from support.memory import STOP
from verify_raw_probe_layout import mapper_audit,bootstrap_audit
from unicorn import arm_const as R

PREP,RECORD='precapture_roundtrip_prepare','precapture_roundtrip_record'
MAGIC=0x34545250


def exercise(elf,cp,*,guard=True):
    f=Fixture(elf,cp,memory_guard=guard,component_names=(PREP,RECORD),
        extra_regions=((0x2c16000,8192),),image_state=((STATE,24),))
    e=ELFFile(io.BytesIO(elf.read_bytes()));text=e.get_section_by_name('.text')
    waits=[i.address for i in Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(text.data(),text['sh_addr']) if i.mnemonic=='wfe']
    assert len(waits)==1;f.component_stops.update(waits)
    def reset(**kw):
        f.stack_top=0x2c17f00;f.reset(kind=0x5056e,**kw)
        f.u.mem_write(STATE,struct.pack('<6I',MAGIC,1,0x218ac671,0,0,0))
    def state():return struct.unpack('<6I',f.u.mem_read(STATE,24))
    def fields():
        s=state();return dict(phase=s[1]&7,task=(s[1]>>3)&511,count=(s[1]>>12)&15,
            flags=(s[1]>>16)&255,reason=s[1]>>24,handle_counts=s[3],data=s[4])
    timeline=[]
    def entry(cpu,at,size,user):
        if at in (BASE+0xb16778,BASE+0xb16a52,BASE+0xb16b4c,BASE+0xb16bd6,BASE+0x4e68a8):
            timeline.append(dict(entry=hex(at-BASE),owners=f.state()['owners'],pins=f.state()['pins'],IRQ=f.state()['IRQ']))
    f.u.hook_add(UC_HOOK_CODE,entry)
    cases=[]
    for options in ({},{'count':12},{'pins':1},{'owners':254},{'pins':254}):
        reset(**options);before=bytes(f.u.mem_read(POOL,64));timeline.clear()
        _,boundary=f.call(RECORD,0x8400)
        assert boundary==STOP and fields()==dict(phase=3,task=136,count=options.get('count',1),flags=255,reason=0,
            handle_counts=0x8400|(options.get('owners',1)<<16)|(options.get('pins',0)<<24),data=77)
        assert bytes(f.u.mem_read(POOL,64))==before and not f.state()['IRQ'] and f.state()['lock']==0
        assert [t['entry'] for t in timeline]==['0xb16778','0xb16a52','0xb16b4c','0xb16bd6','0x4e68a8']
        assert all(t['IRQ'] for t in timeline)
        o,p=options.get('owners',1),options.get('pins',0)
        assert [(t['owners'],t['pins']) for t in timeline]==[(o,p),(o+1,p),(o+1,p+1),(o+1,p),(o,p)]
        cases.append(dict(case='native_atomic_roundtrip',options=options,state=fields(),timeline=timeline.copy()))
        before=state();f.call(RECORD,0x8400);assert state()==before and not f.calls
    for label,kw in [('wrong_task',dict(task=137)),('busy_lock',dict(occupied=1)),
        ('stale_generation',dict(generation=2)),('owner_saturated',dict(owners=255)),
        ('pin_saturated',dict(pins=255)),('invalid_count',dict(count=13)),
        ('wrong_domain',dict(high=8)),('out_of_bounds',dict(offset=0x3ffff000,size=8192))]:
        reset(**kw);before=bytes(f.u.mem_read(POOL,64));_,boundary=f.call(RECORD,0x8400)
        assert boundary==STOP and fields()['phase']==4 and fields()['reason']
        assert bytes(f.u.mem_read(POOL,64))==before
        assert '0xb16778' not in f.calls and '0xb16a52' not in f.calls
        cases.append(dict(case=label+'_refuses_before_ownership',state=fields()))
    reset();f.stack_top=0x2c16700;_,boundary=f.call(RECORD,0x8400)
    assert boundary==STOP and fields()['reason']==2 and '0x4e66f0' not in f.calls
    cases.append(dict(case='stack_refuses_before_lock',state=fields()))
    reset();f.put(NODE+0x28,POOL+64);before=bytes(f.u.mem_read(POOL,64));f.call(RECORD,0x8400)
    assert fields()['reason']==5 and bytes(f.u.mem_read(POOL,64))==before and '0xb16778' not in f.calls
    cases.append(dict(case='foreign_node_refuses_before_ownership',state=fields()))
    reset();f.put(POOL,0x50504);before=bytes(f.u.mem_read(POOL,64));f.call(RECORD,0x8400)
    assert fields()['reason']==4 and bytes(f.u.mem_read(POOL,64))==before
    cases.append(dict(case='other_kind_refused',state=fields()))
    reset()
    def change_pin_input(cpu,at,size,user):
        if at==BASE+0xb16a52:f.put(NODE+12,8)
    hook=f.u.hook_add(UC_HOOK_CODE,change_pin_input);_,boundary=f.call(RECORD,0x8400);f.u.hook_del(hook)
    assert boundary in waits and fields()['reason']==8 and fields()['phase']==4
    assert f.state()['owners']==2 and f.state()['pins']==1 and not f.state()['IRQ']
    assert '0xb16b4c' not in f.calls and '0xb16bd6' not in f.calls
    cases.append(dict(case='changed_native_pin_output_retained_before_WFE',state=fields(),returned_to_shooting=False))
    reset();f.u.mem_write(STATE,bytes(24));before=bytes(f.u.mem_read(POOL,64));f.call(RECORD,0x8400)
    assert not f.calls and bytes(f.u.mem_read(POOL,64))==before
    cases.append(dict(case='default_OFF_inert'))
    assert not f.pixel_reads
    return cases


def linked(elf,current,target,info):
    frame,message=0x35000000,0x36000100
    names=(PREP,RECORD);e=ELFFile(io.BytesIO(elf.read_bytes()));text=e.get_section_by_name('.text')
    syms={s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols()}
    def make(image):
        return Fixture(elf,image,component_names=names,extra_regions=((0x2c16000,8192),(frame,0x6000),(message&~4095,4096)),
            image_state=((STATE,24),),extra_spans=((0xa04e24,32),(0x45e6d8,0x120),(0x45e7d0,40),
                (info['raw_wrapper']-BASE,28),(info['payload']-BASE,info['payload_bytes'])),
            extra_stops=(0x45e708,0x45e728,0x45e730,0x45e736,0x45e7a4))
    old,new=make(current),make(target)
    for n in names:new.symbols[n]=(syms[n]-text['sh_addr']+info['payload'])|1
    regs=tuple(getattr(R,f'UC_ARM_REG_R{i}') for i in range(13))+(R.UC_ARM_REG_SP,R.UC_ARM_REG_CPSR)
    def reset(f):
        f.stack_top=0x2c17f00;f.reset(kind=0x5056e);f.u.mem_write(STATE,bytes(24))
        for i in range(13):f.u.reg_write(getattr(R,f'UC_ARM_REG_R{i}'),0xc1000000+i)
        f.u.reg_write(R.UC_ARM_REG_CPSR,0xa80f0013)
    expected=int.from_bytes(target[info['call_site']:info['call_site']+4],'little')
    def callback(f,mode):
        p=bytearray(24);p[0]=mode;struct.pack_into('<I',p,20,0x218ac671);f.u.mem_write(message,bytes(p))
        _,b=f.call(0x45e6d8,message,native=True)
        return b,tuple(f.u.reg_read(r) for r in regs),bytes(f.u.mem_read(message,24))
    for mode in range(256):
        reset(old);reset(new);a,b=callback(old,mode),callback(new,mode)
        if mode in (0xe2,0xe3):
            assert b[0]==STOP and b[2][1]==0x62
            assert struct.unpack_from('<3I',b[2],8)==((1,0,expected) if mode==0xe2 else (0,0,0))
            assert a[1][4:13]==b[1][4:13] and a[1][13]==b[1][13]
        else:assert a==b
    for armed in (False,True):
        out=[]
        for f in (old,new):
            reset(f)
            if f is new and armed:assert callback(f,0xe2)[2][1]==0x62
            for i in range(13):f.u.reg_write(getattr(R,f'UC_ARM_REG_R{i}'),0xc1000000+i)
            f.u.reg_write(R.UC_ARM_REG_CPSR,0xa80f0013)
            f.put(frame+0x5adc,0x8400);before=bytes(f.u.mem_read(POOL,64))
            value,b=f.call(info['raw_wrapper']-BASE if f is new else 0xa04e24,frame,native=True)
            assert value==0x8400 and b==STOP and bytes(f.u.mem_read(POOL,64))==before
            out.append(tuple(f.u.reg_read(r) for r in regs))
        assert out[0]==out[1]
        if armed:
            s=struct.unpack('<6I',new.u.mem_read(STATE,24));assert s[1]&7==3 and s[4]==77
    return dict(modes=256,disabled_and_active_original_getter_ABI_equal=True,
        mapping=mapper_audit(current,target,info),bootstrap=bootstrap_audit(target,info))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','current-cp','zig','output'):p.add_argument('--'+n,type=Path,required=True)
    p.add_argument('--execution-control-only',action='store_true')
    a=p.parse_args();a.output.mkdir(exist_ok=False);elf=a.output/'roundtrip.elf'
    compile_shared(a.zig,'thumb',elf,[Path(__file__).with_name('cp_raw_roundtrip.c')],
        extra_flags=('-mrestrict-it','-flto','-fvisibility=hidden',f'-DPRECAPTURE_ROUNDTRIP_STATE={STATE:#x}u'))
    cp=a.cp.read_bytes();current=a.current_cp.read_bytes()
    cases=exercise(elf,cp,guard=not a.execution_control_only)
    if not a.execution_control_only:assert cases==exercise(elf,cp,guard=False)
    target,windows,info=build(cp,current,elf.read_bytes(),profile='roundtrip-stack')
    linkage=None if a.execution_control_only else linked(elf,current,target,info)
    report=dict(schema='OFFLINE_COMBINED_NATIVE_RAW_ROUNDTRIP/1',camera_io=False,
        installed=False,physical_installation_admitted=False,RAW_kind=0x5056e,
        cases=cases,layout=info,linked=linkage,ELF_sha256=hashlib.sha256(elf.read_bytes()).hexdigest(),
        target_sha256=hashlib.sha256(target).hexdigest(),execution_control_only=a.execution_control_only,
        original_native_services_stubbed=False,heap_allocations=False,pixel_reads=False,
        limits=['One lock covers the whole new test;IRQ-masked latency is not physically measured',
            'Atomic reference exercise does not prove long retention,terminal backing completion or pre-S2 exposure',
            'Placement/runtime callback/loaded-word admission still needs separate qualification'])
    (a.output/'candidate.private.bin').write_bytes(target)
    (a.output/'report.private.json').write_text(json.dumps(report,indent=2)+'\n')
    print(len(cases),'new combined native cases passed;code',info['payload_bytes'],'bytes;uninstalled')


if __name__=='__main__':main()
