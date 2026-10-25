"""Compile and execute a trace-only CP selector candidate,offline only."""
import argparse,hashlib,io,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from unicorn import arm_const as R
from support.build import compile_shared
from support.raw_lease_model import Fixture
from support.raw_probe_layout import build,STATE,BASE
from support.memory import STACK,STOP
from support.raw_ingress_reply import decode
from verify_raw_probe_layout import mapper_audit,bootstrap_audit

PREP,RECORD='precapture_ingress_prepare','precapture_ingress_record'
MESSAGE,MAGIC,CALL,SELECTOR=0x36000100,0x32545250,0x392e78,0xa12b90
REGS=tuple(getattr(R,f'UC_ARM_REG_R{i}') for i in range(13))+(R.UC_ARM_REG_SP,R.UC_ARM_REG_CPSR)


def exercise(elf,current,target,info,guard=True):
    names=(PREP,RECORD)
    spans=((0x45e6d8,0x120),(0x45e7d0,40),(0x392e78,0x3e),
        (SELECTOR,40),(0xa010f8,12),(info['raw_wrapper']-BASE,28),
        (info['payload']-BASE,info['payload_bytes']))
    def fixture(image):
        f=Fixture(elf,image,memory_guard=guard,component_names=names,
            extra_regions=((MESSAGE&~4095,4096),(0x1a53000,4096),(0x1b1d000,4096)),
            image_state=((STATE,24),),extra_spans=spans,
            extra_entries=(SELECTOR,0xa010f8),
            extra_stops=(0x45e708,0x45e728,0x45e730,0x45e736,0x45e7a4,0x392e92,0x392eb2))
        return f
    old,new=fixture(current),fixture(target)
    e=ELFFile(io.BytesIO(elf.read_bytes()));sec=e.get_section_by_name('.text')
    symbols={s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols()}
    for name in names:new.symbols[name]=(symbols[name]-sec['sh_addr']+info['payload'])|1
    expected=struct.unpack_from('<I',target,CALL)[0]
    packet=struct.pack('<BB6s4I',0xe2,0x60,bytes(6),1,0,expected,0x194be761)
    assert not decode(packet,0x194be761,expected,expected_mode=0xe2)['ingress_observed']
    corruptions=[]
    for at in (0,1,2,7,8,12,16,20):
        bad=bytearray(packet);bad[at]^=1
        try:decode(bytes(bad),0x194be761,expected,expected_mode=0xe2)
        except ValueError:corruptions.append(at)
        else:raise AssertionError('Unqualified reply admitted')
    def state(f):return struct.unpack('<6I',f.u.mem_read(STATE,24))
    def reset(f,phase=0,nonce=0,magic=MAGIC):
        f.reset();f.u.mem_write(STATE,struct.pack('<6I',magic,phase,nonce,0,0,0))
        for i in range(13):f.u.reg_write(getattr(R,f'UC_ARM_REG_R{i}'),0xc1000000+i)
        f.u.reg_write(R.UC_ARM_REG_CPSR,0xa80f0013)
    def callback(f,mode,nonce=0x194be761):
        packet=bytearray(b'\x5a'*24);packet[0]=mode
        if mode in (0xe2,0xe3):packet[2:8]=bytes(6)
        struct.pack_into('<I',packet,20,nonce);f.u.mem_write(MESSAGE,bytes(packet))
        _,boundary=f.call(0x45e6d8,MESSAGE,native=True)
        return boundary,tuple(f.u.reg_read(r) for r in REGS),bytes(f.u.mem_read(MESSAGE,24))
    # The default-OFF observation function cannot change the journal.
    reset(new);before=state(new);new.call(RECORD,1);assert state(new)==before and not new.calls
    # Explicit preparation reports the running call bytes,not a cached constant.
    reset(new,nonce=7);new.call(PREP);assert state(new)[3:]==(0,expected,0) and not new.calls
    alternate=struct.unpack_from('<I',current,CALL)[0]
    new.u.mem_write(BASE+CALL,struct.pack('<I',alternate));new.call(PREP)
    assert state(new)[4]==alternate and alternate!=expected
    new.u.mem_write(BASE+CALL,target[CALL:CALL+4])
    # Every diagnostic mode retains the original services/default behavior.
    for mode in range(256):
        reset(old,magic=0);reset(new,magic=0)
        a,b=callback(old,mode),callback(new,mode)
        if mode in (0xe2,0xe3):
            assert b[0]==STOP and b[2][1]==0x60
            words=struct.unpack_from('<3I',b[2],8)
            assert words==((1,0,expected) if mode==0xe2 else (0,0,0))
            assert b[1][4:13]==a[1][4:13] and b[1][13]==a[1][13]
        else:assert a==b,mode
    # Arm refuses repeated/nonzero-phase attempts and a zero nonce.
    refusals=0
    for phase,nonce in ((0,0),(1,9),(3,9)):
        reset(new,phase=phase,nonce=17);before=state(new)
        assert callback(new,0xe2,nonce)[2][1]==0x80 and state(new)==before
        refusals+=1
    # Run the ACTUAL original selector and its getter for both branch results.
    # Its two input bytes are synthetic;no native service return is supplied.
    branches=[]
    for enabled in (False,True):
        for a in (0,1,2,255):
            for b in (0,1,2,3,255):
                outputs=[]
                for f in (old,new):
                    reset(f,magic=0)
                    if f is new and enabled:
                        assert callback(f,0xe2)[2][1]==0x60
                    for i in range(13):f.u.reg_write(getattr(R,f'UC_ARM_REG_R{i}'),0xc1000000+i)
                    f.u.reg_write(R.UC_ARM_REG_CPSR,0xa80f0013)
                    f.byte(0x1b1dea8,a);f.byte(0x1a5340c,b)
                    f.u.reg_write(R.UC_ARM_REG_R4,0x35000000)
                    f.u.reg_write(R.UC_ARM_REG_R6,0x1a533a4)
                    _,boundary=f.call(CALL,native=True)
                    outputs.append((boundary,tuple(f.u.reg_read(r) for r in REGS)))
                    assert f.state()['owners']==1 and f.state()['pins']==0 and not f.pixel_reads
                    assert set(f.calls)<=set(map(hex,(SELECTOR,0xa010f8)))
                assert outputs[0]==outputs[1],(enabled,a,b)
                value=int(not(b&2) and bool((a|b)&1))
                assert outputs[1][0]==BASE+(0x392e92 if value else 0x392eb2)
                if enabled:
                    assert state(new)==(MAGIC,3,0x194be761,value,expected,0)
                    result=callback(new,0xe3)[2]
                    assert struct.unpack_from('<3I',result,8)==(3,value,expected)
                    before=state(new);new.call(RECORD,1-value);assert state(new)==before
                else:assert state(new)==(0,)*6
                branches.append(dict(enabled=enabled,input_bytes=[a,b],selector=value,
                    getter_call_FILE=hex(outputs[1][0]-BASE),all_registers_SP_APSR_equal=True))
    return dict(modes=256,arm_refusals=refusals,branches=branches,reply_corruptions_refused=corruptions,
        actual_original_selector_executed=True,trace_reports_loaded_call_bytes=True,
        stale_call_bytes_detected=True,default_OFF_inert=True,no_RAW_or_heap_calls=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','current-cp','zig','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(exist_ok=False)
    source=Path(__file__).with_name('cp_raw_ingress.c');elf=a.output/'selector-ingress.elf'
    compile_shared(a.zig,'thumb',elf,[source],extra_flags=('-mrestrict-it',f'-DPRECAPTURE_INGRESS_STATE={STATE:#x}u'))
    e=ELFFile(io.BytesIO(elf.read_bytes()));sec=e.get_section_by_name('.text')
    assert not any(i.mnemonic.startswith('it') and i.mnemonic!='it' for i in Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(sec.data(),sec['sh_addr']))
    original=a.cp.read_bytes();current=a.current_cp.read_bytes()
    target,windows,info=build(original,current,elf.read_bytes(),profile='selector-trace')
    primary=exercise(elf,current,target,info);control=exercise(elf,current,target,info,False)
    assert primary==control
    mapping=mapper_audit(current,target,info);bootstrap=bootstrap_audit(target,info)
    assert target[0x392e92:0x392e96]==current[0x392e92:0x392e96]
    report=dict(schema='OFFLINE_TRACE_ONLY_SELECTOR_INGRESS/1',camera_io=False,
        installed=False,live_installation_admitted=False,RAW_ownership_calls=False,
        tests=primary,mapping=mapping,bootstrap=bootstrap,layout=info,
        exact_inverse=True,observer_controls_identical=True,
        source_sha256=hashlib.sha256(current).hexdigest(),target_sha256=hashlib.sha256(target).hexdigest(),
        ELF_sha256=hashlib.sha256(elf.read_bytes()).hexdigest(),
        windows=[dict(offset=hex(at),bytes=len(raw)) for at,raw in windows],
        limits=['CP boot/mapping and physical ingress are not proven by emulation',
            'Readback of the running call instruction must match before a new physical shot',
            'A seen selector proves this scoped ingress only,not RAW ownership or pre-capture'])
    (a.output/'candidate.private.bin').write_bytes(target)
    (a.output/'report.private.json').write_text(json.dumps(report,indent=2)+'\n')
    print('Trace-only component',info['payload_bytes'],'bytes;',len(primary['branches']),
        'native selector/ABI cases;256 modes;loaded-call drift control;no camera I/O')


if __name__=='__main__':main()
