"""Original getter return plus its caller Frame identity; offline fixtures only."""
import argparse,hashlib,io,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import arm_const as R
from support.build import compile_shared
from support.raw_lease_model import Fixture,POOL
from support.raw_probe_layout import build,BASE,STATE
from support.raw_ingress_reply import decode
from support.memory import STOP
from verify_raw_probe_layout import mapper_audit,bootstrap_audit

FRAME,MESSAGE,MAGIC=0x35000000,0x36000100,0x37545250
GETTER,CALL,ENTRY=0xa04e24,0x392eb2,0x392eb0
NAMES=('precapture_identity_prepare','precapture_identity_record','precapture_identity_capture')
REGS=tuple(getattr(R,f'UC_ARM_REG_R{i}') for i in range(13))+(R.UC_ARM_REG_SP,R.UC_ARM_REG_CPSR)


def exercise(elf,current,target,info):
    def create(image):
        return Fixture(elf,image,component_names=NAMES,
            extra_regions=((FRAME,0x7000),(MESSAGE&~4095,4096)),image_state=((STATE,24),),
            extra_spans=((GETTER,32),(ENTRY,6),(0x45e6d8,0x120),
                (info['raw_wrapper']-BASE,28),(info['payload']-BASE,info['payload_bytes'])),
            extra_entries=(GETTER,),extra_stops=(0x392eb6,0x45e708,0x45e728,0x45e730,0x45e736,0x45e7a4))
    old,new=create(current),create(target)
    e=ELFFile(io.BytesIO(elf.read_bytes()));text=e.get_section_by_name('.text')
    symbols={s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols()}
    for name in NAMES:new.symbols[name]=(symbols[name]-text['sh_addr']+info['payload'])|1
    expected=int.from_bytes(target[CALL:CALL+4],'little');nonce=0x273ac751

    def reset(f,*,armed=False,frame=0,handle=0x8400,kind=0x5056e,owners=1,generation=1,sequence=77,root=POOL):
        f.reset(kind=kind,owners=owners,generation=generation,sequence=sequence)
        f.put(0x1a8c558,root);f.u.mem_write(FRAME,b'\xa5'*0x7000)
        f.put(FRAME+0x208,frame);f.put(FRAME+0x5adc,handle);f.put(FRAME+0x5ad8,0x1234)
        f.u.mem_write(STATE,struct.pack('<6I',MAGIC,int(armed),nonce if armed else 0,0,0,expected))
        for i in range(13):f.u.reg_write(getattr(R,f'UC_ARM_REG_R{i}'),0xc1000000+i)
        f.u.reg_write(R.UC_ARM_REG_R4,FRAME);f.u.reg_write(R.UC_ARM_REG_CPSR,0xa80f0013)

    def callback(f,mode):
        p=bytearray(b'\x5a'*24);p[0]=mode
        if mode in (0xe2,0xe3):p[2:8]=bytes(6)
        struct.pack_into('<I',p,20,nonce);f.u.mem_write(MESSAGE,bytes(p))
        _,stop=f.call(0x45e6d8,MESSAGE,native=True)
        return stop,tuple(f.u.reg_read(r) for r in REGS),bytes(f.u.mem_read(MESSAGE,24))

    for mode in range(256):
        for f in (old,new):reset(f);f.u.mem_write(STATE,bytes(24))
        a,b=callback(old,mode),callback(new,mode)
        if mode in (0xe2,0xe3):
            assert b[0]==STOP and b[2][1]==0x65
            assert struct.unpack_from('<3I',b[2],8)==((1,expected,0) if mode==0xe2 else (0,0,0))
        else:assert a==b

    cases=[]
    inputs=[('off',{},False),('first_frame_zero',{},True),
        ('later_frame',dict(frame=138179),True),('other_kind',dict(kind=0x50504),True),
        ('invalid_cached_handle',dict(handle=0xffff0001),True),('reserved_index',dict(handle=0x87ff),True),
        ('no_owner',dict(owners=0),True),('generation_mismatch',dict(generation=2),True),
        ('invalid_sequence',dict(sequence=0xffffffff),True),('wrong_root',dict(root=POOL+64),True),
        ('oversized_kind',dict(kind=0x1000000),True)]
    for label,options,armed in inputs:
        outputs=[]
        for patched,f in ((False,old),(True,new)):
            reset(f,armed=armed,**options)
            frame_before=bytes(f.u.mem_read(FRAME,0x7000));pool_before=bytes(f.u.mem_read(POOL,0x10000))
            # Run the ORIGINAL mov R0,R4 before the actual getter call.
            value,boundary=f.call(ENTRY,0xdeadbeef,native=True)
            assert boundary==BASE+0x392eb6 and value&0xffffffff==options.get('handle',0x8400)
            assert f.calls==[hex(GETTER)]
            assert bytes(f.u.mem_read(FRAME,0x7000))==frame_before
            assert bytes(f.u.mem_read(POOL,0x10000))==pool_before
            outputs.append(tuple(f.u.reg_read(r) for r in REGS))
        assert outputs[0]==outputs[1],label
        state=struct.unpack('<6I',new.u.mem_read(STATE,24))
        eligible=label in ('first_frame_zero','later_frame')
        if armed:
            assert state[3:5]==(options.get('frame',0),options.get('handle',0x8400))
            reply=callback(new,0xe3)[2]
            decoded=decode(reply,nonce,expected,expected_mode=0xe3,profile='frame-ingress-identity')
            assert decoded['RAW_identity_eligible']==eligible,label
            frozen=bytes(new.u.mem_read(STATE,24));new.call(NAMES[2],0x1234,0)
            assert bytes(new.u.mem_read(STATE,24))==frozen
        else:assert state[1]==0
        cases.append(dict(case=label,RAW_identity_eligible=eligible,original_getter_executed=True,
            original_caller_Frame_used=True,registers_SP_APSR_preserved=True,Frame_and_pool_unchanged=True))

    # A cached -1 enters the original allocator, outside this slice. Test only
    # the observer's explicit post-getter -1 input, without faking that allocator.
    reset(new,armed=True);new.call(NAMES[2],0xffffffff,FRAME)
    reply=callback(new,0xe3)[2]
    assert not decode(reply,nonce,expected,expected_mode=0xe3,profile='frame-ingress-identity')['RAW_identity_eligible']
    cases.append(dict(post_getter_error_input=True,original_allocator_not_executed=True,RAW_identity_eligible=False))
    for phase in (0,2,3,4,0x5056e03):
        reset(new);new.put(STATE+4,phase);new.put(STATE+8,nonce)
        frozen=bytes(new.u.mem_read(STATE,24));new.call(NAMES[2],0xffffffff,0)
        assert bytes(new.u.mem_read(STATE,24))==frozen
        cases.append(dict(inactive_phase=phase,no_invalid_Frame_read=True))
    reset(new);new.put(STATE+8,nonce)
    reply=callback(new,0xe2)[2]
    assert decode(reply,nonce,expected,expected_mode=0xe2,profile='frame-ingress-identity')['loaded_call_matches']
    for profile in ('frame-identity','roundtrip-init','buffer-type'):
        try:decode(reply,nonce,expected,expected_mode=0xe2,profile=profile)
        except ValueError:pass
        else:raise AssertionError('Different wire profile accepted')
    cases.append(dict(status65_ARM_code_match=True,other_wire_profiles_refuse=True))
    return dict(cases=cases,ordinary_modes_compared=254,private_modes=2,expected_loaded_call_word=expected,
        actual_frame_or_lease_identity_not_physically_verified=True,metadata_rechecks_not_atomic_or_ABA_safe=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','current-cp','zig','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(exist_ok=False);root=Path(__file__).parent
    elf=a.output/'frame-ingress-identity.elf'
    compile_shared(a.zig,'thumb',elf,[root/'cp_frame_ingress_identity.c',root/'cp_frame_identity.S'],
        extra_flags=('-DPRECAPTURE_ID_STATE=0x1209fa0u',))
    current=a.current_cp.read_bytes();target,windows,info=build(a.cp.read_bytes(),current,elf.read_bytes(),profile='frame-ingress-identity')
    checks=exercise(elf,current,target,info)
    report=dict(schema='OFFLINE_GETTER_FRAME_IDENTITY/1',camera_IO=False,installed=False,
        source_sha256=hashlib.sha256(current).hexdigest(),target_sha256=hashlib.sha256(target).hexdigest(),
        layout=info,checks=checks,mapper=mapper_audit(current,target,info),bootstrap=bootstrap_audit(target,info),
        exact_inverse=True,ownership_operations=False,
        windows=[dict(offset=at,before=current[at:at+len(raw)].hex(),after=raw.hex()) for at,raw in windows])
    (a.output/'NOT-INSTALLED-cp-frame-ingress-identity.bin').write_bytes(target)
    (a.output/'report.private.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(len(checks['cases']),'original-getter/Frame cases,256 modes,mapper/bootstrap; OFFLINE only')


if __name__=='__main__':main()
