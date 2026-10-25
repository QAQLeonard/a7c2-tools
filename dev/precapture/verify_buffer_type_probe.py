"""Execute the original selector0 getter and read-only metadata observer."""
import argparse,hashlib,io,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import arm_const as R
from support.build import compile_shared
from support.raw_lease_model import Fixture,POOL
from support.raw_probe_layout import build,BASE,STATE
from support.memory import STOP
from support.raw_ingress_reply import decode
from verify_raw_probe_layout import mapper_audit,bootstrap_audit

PREP,RECORD='precapture_type_prepare','precapture_type_record'
FRAME,MESSAGE,MAGIC,CALL,GETTER=0x35000000,0x36000100,0x33545250,0x392eb2,0xa04e24
REGS=tuple(getattr(R,f'UC_ARM_REG_R{i}') for i in range(13))+(R.UC_ARM_REG_SP,R.UC_ARM_REG_CPSR)


def exercise(elf,current,target,info,guard=True):
    e=ELFFile(io.BytesIO(elf.read_bytes()));text=e.get_section_by_name('.text')
    symbols={s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols()}
    def fixture(image):
        f=Fixture(elf,image,memory_guard=guard,component_names=(PREP,RECORD),
            extra_regions=((FRAME,0x6000),(MESSAGE&~4095,4096)),image_state=((STATE,24),),
            extra_spans=((GETTER,32),(0x45e6d8,0x120),(0x45e7d0,40),
                (info['raw_wrapper']-BASE,28),(info['payload']-BASE,info['payload_bytes'])),
            extra_entries=(GETTER,),extra_stops=(0x45e708,0x45e728,0x45e730,0x45e736,0x45e7a4))
        return f
    old,new=fixture(current),fixture(target)
    for n in (PREP,RECORD):new.symbols[n]=(symbols[n]-text['sh_addr']+info['payload'])|1
    expected=int.from_bytes(target[CALL:CALL+4],'little')
    def reset(f,**options):
        f.reset(**options);f.u.mem_write(STATE,bytes(24))
        for i in range(13):f.u.reg_write(getattr(R,f'UC_ARM_REG_R{i}'),0xc1000000+i)
        f.u.reg_write(R.UC_ARM_REG_CPSR,0xa80f0013)
    def state():return struct.unpack('<6I',new.u.mem_read(STATE,24))
    def callback(f,mode,nonce=0x206ac752):
        raw=bytearray(b'\x5a'*24);raw[0]=mode
        if mode in (0xe2,0xe3):raw[2:8]=bytes(6)
        struct.pack_into('<I',raw,20,nonce);f.u.mem_write(MESSAGE,bytes(raw))
        _,boundary=f.call(0x45e6d8,MESSAGE,native=True)
        return boundary,tuple(f.u.reg_read(r) for r in REGS),bytes(f.u.mem_read(MESSAGE,24))
    for mode in range(256):
        reset(old);reset(new);a,b=callback(old,mode),callback(new,mode)
        if mode in (0xe2,0xe3):
            assert b[0]==STOP and b[2][1]==0x61
            assert struct.unpack_from('<3I',b[2],8)==((1,0,expected) if mode==0xe2 else (0,0,0))
            assert a[1][4:13]==b[1][4:13] and a[1][13]==b[1][13]
        else:assert a==b
    cases=[]
    for kind in (0x50504,0x50505,0x31e,0x320,0x347,0x3a8):
        outputs=[]
        for f in (old,new):
            reset(f,kind=kind)
            if f is new:assert callback(f,0xe2)[2][1]==0x61
            for i in range(13):f.u.reg_write(getattr(R,f'UC_ARM_REG_R{i}'),0xc1000000+i)
            f.u.reg_write(R.UC_ARM_REG_CPSR,0xa80f0013)
            f.u.mem_write(FRAME,b'\xa5'*0x6000);f.put(FRAME+0x5ad8,7);f.put(FRAME+0x5adc,0x8400)
            before=bytes(f.u.mem_read(FRAME,0x6000));record=bytes(f.u.mem_read(POOL,64))
            entry=info['raw_wrapper']-BASE if f is new else GETTER
            value,boundary=f.call(entry,FRAME,native=True)
            assert value==0x8400 and boundary==STOP
            assert bytes(f.u.mem_read(FRAME,0x6000))==before and bytes(f.u.mem_read(POOL,64))==record
            assert f.calls==[hex(GETTER)]
            outputs.append(tuple(f.u.reg_read(r) for r in REGS))
        assert outputs[0]==outputs[1]
        assert state()==(MAGIC,(kind<<8)|3,0x206ac752,0x8400,expected,kind)
        reply=callback(new,0xe3)[2]
        assert struct.unpack_from('<3I',reply,8)==((kind<<8)|3,0x8400,expected)
        decoded=decode(reply,0x206ac752,expected,expected_mode=0xe3,profile='buffer-type')
        assert decoded['metadata_kind']==kind and decoded['native_handle']==0x8400
        before=state();new.call(RECORD,0x8401);assert state()==before
        cases.append(dict(kind=kind,original_getter_handle=0x8400,frame_slot='0x5adc',
            original_frame_and_record_unchanged=True,registers_SP_APSR_equal=True))
    refused=[]
    for label,options,handle in [('stale_generation',dict(generation=2),0x8400),
        ('no_owner',dict(owners=0),0x8400),('invalid_sequence',dict(sequence=0xffffffff),0x8400),
        ('wide_handle',{},0x10008400),('missing_valid_bit',{},7),('reserved_slot',{},0x87ff)]:
        reset(new,**options);assert callback(new,0xe2)[2][1]==0x61
        before=bytes(new.u.mem_read(POOL,64));new.call(RECORD,handle)
        assert state()[1]==0xffffff03 and state()[3]==handle and state()[5]==0xffffffff
        assert bytes(new.u.mem_read(POOL,64))==before and not new.calls
        refused.append(label)
    reset(new);before=state();new.call(RECORD,0x8400);assert state()==before and not new.calls
    reset(new);assert callback(new,0xe2)[2][1]==0x61;before=state()
    assert callback(new,0xe2)[2][1]==0x80 and state()==before
    reset(new);assert callback(new,0xe2,0)[2][1]==0x80 and state()==(0,)*6
    assert not new.pixel_reads
    return dict(modes=256,original_getter_cases=cases,metadata_refusals=refused,
        default_OFF_inert=True,repeat_arm_refused=True,zero_nonce_refused=True,
        RAW_mutation_or_heap_calls=False,coherent_or_ABA_safe_metadata_snapshot=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','current-cp','zig','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(exist_ok=False);elf=a.output/'buffer-type.elf'
    compile_shared(a.zig,'thumb',elf,[Path(__file__).with_name('cp_buffer_type_probe.c')],
        extra_flags=('-mrestrict-it',f'-DPRECAPTURE_TYPE_STATE={STATE:#x}u'))
    current=a.current_cp.read_bytes();target,windows,info=build(a.cp.read_bytes(),current,elf.read_bytes(),profile='buffer-type-trace')
    tests=exercise(elf,current,target,info);assert tests==exercise(elf,current,target,info,False)
    report=dict(schema='OFFLINE_READONLY_BUFFER_TYPE_PROBE/1',camera_io=False,installed=False,
        physical_installation_admitted=False,tests=tests,layout=info,exact_inverse=True,
        mapping=mapper_audit(current,target,info),bootstrap=bootstrap_audit(target,info),
        target_sha256=hashlib.sha256(target).hexdigest(),ELF_sha256=hashlib.sha256(elf.read_bytes()).hexdigest(),
        windows=[dict(offset=hex(at),bytes=len(raw)) for at,raw in windows],
        limitations=['Metadata rechecks are not a lock,coherent snapshot or ABA proof',
            'Cached handle return is native execution on synthetic memory,not a physical capture',
            'Runtime task,actual type,pixels and RAW ownership remain unqualified'])
    (a.output/'candidate.private.bin').write_bytes(target)
    (a.output/'report.private.json').write_text(json.dumps(report,indent=2)+'\n')
    print('Read-only type component',info['payload_bytes'],'bytes;6 native getter/ABI cases;6 metadata refusals;256 modes;no camera I/O')


if __name__=='__main__':main()
