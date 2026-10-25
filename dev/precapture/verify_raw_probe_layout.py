"""Run the uninstalled RAW test at its candidate addresses;no camera I/O.

Original mapper/getter/heap/ownership code executes on explicit synthetic RAM.
This checks placement and ABI,not a camera boot or hardware ownership.
"""
import argparse,hashlib,itertools,json,struct
from pathlib import Path
import unicorn
from unicorn import arm_const as R
from support import raw_probe_layout as p,cp_mapping as mapping
from support.raw_lease_model import Fixture,POOL
from support.memory import STOP,STACK
from verify_raw_probe import exercise,REGIONS,SPANS,ENTRIES,ENTRY,MAGIC,STATE,HEAP

MESSAGE,FRAME=0x36000100,0x35000000
REGS=tuple(getattr(R,f'UC_ARM_REG_R{i}') for i in range(13))+(R.UC_ARM_REG_SP,)


def mapper_audit(current,target,info):
    states=[];tables=[];translations=[]
    for image,regions,patched in ((current,info['original'],False),(target,info['projected'],True)):
        u=mapping.emulator(image)
        u.mem_map(info['mapper_wrapper']&~4095,4096)
        at=info['mapper_wrapper'];u.mem_write(at,target[at-p.BASE:at-p.BASE+80])
        for label,segment in regions.items():
            if label=='bss':
                for i in range(4,13):u.reg_write(getattr(R,f'UC_ARM_REG_R{i}'),0xabc00000+i)
                u.reg_write(R.UC_ARM_REG_CPSR,0xa80f0013)
            mapping.invoke(u,at if patched and label=='bss' else p.MAPPER,segment)
        states.append(tuple(u.reg_read(reg) for reg in REGS)+(u.reg_read(R.UC_ARM_REG_CPSR),))
        tables.append(bytes(u.mem_read(0x30000000,0x50000)))
        translations.append(mapping.translation(u,info['payload']))
    assert states[0]==states[1], 'Mapper wrapper changes native output registers/APSR'
    changed=[i for i,(a,b) in enumerate(zip(*tables)) if a!=b]
    assert len(changed)==1 and tables[0][changed[0]]^tables[1][changed[0]]==1
    assert translations[0]['physical']==translations[1]['physical']==info['payload']
    assert translations[0]['xn'] and not translations[1]['xn']
    return dict(all_registers_SP_APSR_equal=True,table_changed_bytes=changed,
        only_XN_bit_changed=True,translations=translations,physical_MMU_executed=False)


def bootstrap_audit(target,info):
    from audit_bootstrap_memory import translate,startup_clear
    results=[]
    for alternate in (0,1):
        u=unicorn.Uc(unicorn.UC_ARCH_ARM,unicorn.UC_MODE_ARM)
        regions=((p.BASE,8192),(0x128000,4096),(0x1b80000,0x20000),
            (0x3e42000,4096),(STOP,4096),(info['mapper_wrapper']&~4095,4096))
        for at,n in regions:u.mem_map(at,n)
        u.mem_write(p.BASE,target[:8192]);u.mem_write(0x128000,target[0x20000:0x21000])
        at=info['mapper_wrapper'];u.mem_write(at,target[at-p.BASE:at-p.BASE+80])
        u.mem_write(0x3e42000,bytes([alternate]));stops=set()
        def stop(cpu,address,size,user):
            if address in stops:cpu.emu_stop()
        u.hook_add(unicorn.UC_HOOK_CODE,stop)
        def run(start,end):
            stops.clear();stops.add(end);u.emu_start(start,0xffffffff,count=1000000)
            assert u.reg_read(R.UC_ARM_REG_PC)==end
        u.reg_write(R.UC_ARM_REG_SP,0x109f20)
        run(0x108398,0x108974)  # Stop before the actual boot poll.
        run(0x1083a4,0x108768)  # Independent post-poll table/copy slice.
        assert bytes(u.mem_read(0x108da0,0x17c))==target[0x20000:0x2017c]
        run(p.MAPPER,0x1084bc);run(0x1084bc,0x108524)
        first,coarse=0x1b88000,0x1b8c000
        before={k:translate(u,first,info[k]) for k in ('mapper_wrapper','raw_wrapper','payload','state')}
        assert all(not before[k]['xn'] for k in ('mapper_wrapper','raw_wrapper','payload'))
        assert before['state']['xn'] and before['state']['physical']==STATE
        assert before['payload']['physical']==info['payload']
        for k in ('mapper_wrapper','raw_wrapper'):
            expected=info[k] if not alternate else 0xd0220000+info[k]-0x128000
            assert before[k]['physical']==expected
        # Execute the original late low-address unmap with an explicit MMU
        # manager object;the new high regions must survive without a guard.
        for at in (0x610000,0x61a000):
            u.mem_map(at,4096);u.mem_write(at,target[at-p.BASE:at-p.BASE+4096])
        u.mem_map(0x37000000,0x5000)
        context=bytearray(0x430);struct.pack_into('<3I',context,0,first,coarse,32)
        context[12:524]=b'\xff'*512
        used=struct.unpack('<I',u.mem_read(0x108d9c,4))[0];assert 0<used<=32
        for i in range(used,32):context[12+i//8]&=~(1<<(i&7))
        struct.pack_into('<II',context,0x20c,first,coarse);u.mem_write(0x37000000,bytes(context))
        for reg,value in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),
                (0x37000000,0,0x128000,0)):u.reg_write(reg,value)
        u.reg_write(R.UC_ARM_REG_SP,0x37004f00);u.mem_write(0x37004f00,struct.pack('<I',0xffffffff))
        u.reg_write(R.UC_ARM_REG_LR,STOP);run(0x61a1f4,STOP)
        assert u.reg_read(R.UC_ARM_REG_R0)==0
        assert {k:translate(u,first,info[k]) for k in before}==before
        results.append(dict(alternate_text_source=alternate,native_header_copy=True,
            native_four_mappers_and_wrapper=True,late_low_unmap_preserves_regions=True,mappings=before))
    # The native clear still uses its original fixed start and end. An
    # explicit pre-BSS guard tests the proposed journal location independently.
    clear=startup_clear(target)
    return dict(cases=results,native_clear=clear,boot_poll_executed=False,
        physical_copy_cache_MMU_or_NOR_execution=False)


def fixture(elf,image,info,guard=True):
    extra=((0x45e6d8,0x120),(0x45e7d0,40),(0xa04f28,32),
        (info['raw_wrapper']-p.BASE,28),(info['payload']-p.BASE,info['payload_bytes']))
    f=Fixture(elf,image,memory_guard=guard,component_names=(ENTRY,),
        extra_regions=REGIONS+((MESSAGE&~4095,4096),(FRAME,0x6000)),
        image_state=((STATE,24),),extra_spans=SPANS+extra,extra_entries=ENTRIES,
        extra_stops=(0x50ba58,0x45e708,0x45e728,0x45e730,0x45e736,0x45e7a4))
    return f


def callback_audit(elf,current,target,info,guard=True):
    old,new=fixture(elf,current,info,guard),fixture(elf,target,info,guard)
    def reset(f,mode,nonce=0x176ac713,state=bytes(24)):
        f.stack_top=STACK+0x3000;f.reset();f.u.mem_write(STATE,state)
        f.u.mem_write(STACK,b'\xa5'*0x4000)
        packet=bytearray(b'\x5a'*24);packet[0]=mode
        if mode in (0xe2,0xe3):packet[2:8]=bytes(6)
        struct.pack_into('<I',packet,20,nonce);f.u.mem_write(MESSAGE,bytes(packet))
        f.u.reg_write(R.UC_ARM_REG_CPSR,0xa80f0013)
        for i in range(13):f.u.reg_write(getattr(R,f'UC_ARM_REG_R{i}'),0xc1000000+i)
    def run(f):
        _,boundary=f.call(0x45e6d8,MESSAGE,native=True)
        return (boundary,tuple(f.u.reg_read(r) for r in REGS)+(f.u.reg_read(R.UC_ARM_REG_CPSR),),
            bytes(f.u.mem_read(MESSAGE,24)))
    def state(f):return struct.unpack('<6I',f.u.mem_read(STATE,24))
    readiness=[]
    def entry(cpu,at,size,user):
        if at==info['payload_entry']:readiness.append(state(new))
    new.u.hook_add(unicorn.UC_HOOK_CODE,entry)
    for mode in range(256):
        reset(old,mode);reset(new,mode);before=len(readiness)
        a,b=run(old),run(new)
        if mode in (0xe2,0xe3):
            assert b[0]==STOP and b[2][1]==p.STATUS
            assert struct.unpack_from('<3I',b[2],8)==(int(mode==0xe2),0,0)
            assert b[1][4:13]==a[1][4:13] and b[1][13]==a[1][13]
            assert len(readiness)-before==int(mode==0xe2)
            assert not new.calls and new.state()['owners']==1 and new.state()['pins']==0
            if mode==0xe2:assert readiness[-1][1]==0 and readiness[-1][2]==0x176ac713
        else:assert a==b and state(new)==(0,)*6,mode
    controls=[]
    for phase in range(5):
        for nonce in (0,1,0xffffffff):
            initial=struct.pack('<6I',MAGIC,phase,17,0x8400,0xffffff8c,0)
            reset(new,0xe2,nonce,initial);before=len(readiness);result=run(new)
            accepted=phase==0 and nonce!=0
            assert result[2][1]==(p.STATUS if accepted else 0x80)
            assert len(readiness)-before==int(accepted)
            if accepted:assert state(new)[:3]==(MAGIC,1,nonce)
            else:assert bytes(new.u.mem_read(STATE,24))==initial
            assert not new.calls
            controls.append(dict(phase=phase,nonce=nonce,armed=accepted))
    for phase in range(5):
        initial=struct.pack('<6I',MAGIC,phase,17,0x8400,0xffffff8c,0)
        reset(new,0xe3,state=initial);before=len(readiness);result=run(new)
        assert result[2][1]==p.STATUS and struct.unpack_from('<3I',result[2],8)==(phase,0x8400,0xffffff8c)
        assert bytes(new.u.mem_read(STATE,24))==initial and len(readiness)==before and not new.calls
    # Compare all register/flag outputs at the unchanged native cache boundary.
    arithmetic=0
    for low,tail,whole in itertools.product(range(64),range(64),(0,0x1000,0xffffffc0)):
        results=[]
        for f in (old,new):
            reset(f,0)
            f.u.reg_write(R.UC_ARM_REG_R1,0x12340000|low)
            f.u.reg_write(R.UC_ARM_REG_R2,0xfedcba98)
            f.u.reg_write(R.UC_ARM_REG_R3,whole|tail)
            _,boundary=f.call(p.ALIGN,native=True)
            results.append((boundary,tuple(f.u.reg_read(r) for r in REGS)+(f.u.reg_read(R.UC_ARM_REG_CPSR),)))
        assert results[0]==results[1];arithmetic+=1
    return dict(modes=256,arm_controls=controls,query_phases=5,readiness_before_ARMED=True,
        no_native_calls_in_readiness=True,cache_arithmetic_cases=arithmetic)


def hook_audit(elf,current,target,info,guard=True):
    results=[]
    for armed in (False,True):
        outputs=[]
        for patched in (False,True):
            f=fixture(elf,target if patched else current,info,guard)
            f.stack_top=0x2c17f00;f.reset();f.u.mem_write(STATE,bytes(24))
            f.u.mem_write(HEAP,b'\xa5'*0x10000)
            status,boundary=f.call(0x50e558,HEAP,65536,native=True,thumb=False)
            assert boundary==STOP and HEAP<=status<HEAP+65536;f.put(0x1a9ddb0,status)
            assert f.call(0x50b528,0x1b85a14,native=True,thumb=False)==(0,STOP)
            if armed:f.u.mem_write(STATE,struct.pack('<6I',MAGIC,1,0x176ac713,0,0,0))
            f.put(FRAME+0x5ad8,0x8400)
            f.u.reg_write(R.UC_ARM_REG_CPSR,0xa80f0013)
            for i in range(13):f.u.reg_write(getattr(R,f'UC_ARM_REG_R{i}'),0xc1000000+i)
            at=info['raw_wrapper']-p.BASE if patched else p.RAW_GET
            value,boundary=f.call(at,FRAME,native=True)
            assert boundary==STOP and value==0x8400
            outputs.append(tuple(f.u.reg_read(r) for r in REGS)+(f.u.reg_read(R.UC_ARM_REG_CPSR),))
            assert f.state()['owners']==1 and f.state()['pins']==0
            if patched:
                state=struct.unpack('<6I',f.u.mem_read(STATE,24))
                assert state[1]==(3 if armed else 0)
                assert bool(f.calls)==armed
        assert outputs[0]==outputs[1], 'Hook changes native getter output registers/SP/APSR'
        results.append(dict(armed=armed,all_registers_SP_APSR_equal=True,original_record_restored=True))
    return results


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','current-cp','component','output'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--execution-control-only',action='store_true')
    a=parser.parse_args();a.output.mkdir(exist_ok=False)
    current=a.current_cp.read_bytes();original=a.cp.read_bytes()
    target,windows,info=p.build(original,current,a.component.read_bytes())
    guard=not a.execution_control_only
    relocated,_=exercise(a.component,target,memory_guard=guard,placement=info)
    callback=callback_audit(a.component,current,target,info,guard)
    hook=hook_audit(a.component,current,target,info,guard)
    mapped=mapper_audit(current,target,info)
    boot=bootstrap_audit(target,info)
    report=dict(schema='OFFLINE_ORDINARY_RAW_TEST_LAYOUT/1',camera_io=False,installed=False,
        physical_test_admitted=False,emulator_version=unicorn.__version__,execution_control_only=a.execution_control_only,
        layout=info,relocated_component_cases=relocated,callback=callback,hook=hook,mapper=mapped,bootstrap=boot,
        source_sha256=hashlib.sha256(current).hexdigest(),target_sha256=hashlib.sha256(target).hexdigest(),
        component_sha256=hashlib.sha256(a.component.read_bytes()).hexdigest(),
        windows=[dict(offset=hex(at),bytes=len(raw)) for at,raw in windows],exact_inverse=True,
        limits=['Native task,heap,stack,frame and memory objects are synthetic',
            'Boot copy,late unmaps and all source/lifetime references still require qualification',
            'No camera write,hardware capture or terminal pixel release is established'])
    (a.output/'candidate-cp.private.bin').write_bytes(target)
    (a.output/'report.private.json').write_text(json.dumps(report,indent=2)+'\n')
    print('Relocated component,256 modes,15 arm controls,12288 cache cases,hook ABI and one-bit mapping passed; offline only')


if __name__=='__main__':main()
