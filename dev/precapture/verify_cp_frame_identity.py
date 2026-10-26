"""Original metadata-writer + relocated one-shot Frame witness,offline only."""
import argparse,hashlib,io,json,struct
from pathlib import Path
from elftools.elf.elffile import ELFFile
from unicorn import arm_const as R
from support.build import compile_shared
from support.raw_lease_model import Fixture
from support.raw_probe_layout import build,BASE,STATE
from support.raw_ingress_reply import decode
from support.memory import STOP
from verify_raw_probe_layout import mapper_audit,bootstrap_audit

FRAME,PARAM,MESSAGE=0x35000000,0x36000000,0x36000100
MAGIC=0x36545250
PREP,RECORD,CAPTURE='precapture_identity_prepare','precapture_identity_record','precapture_identity_capture'
REGS=tuple(getattr(R,f'UC_ARM_REG_R{i}') for i in range(13))+(R.UC_ARM_REG_SP,R.UC_ARM_REG_CPSR)


def exercise(elf,current,target,info):
    def create(image):
        return Fixture(elf,image,component_names=(PREP,RECORD,CAPTURE),
            extra_regions=((FRAME,0x7000),(PARAM,0x2000),(0x1743000,4096),(0x1ac5000,4096),(0x1b1e000,4096)),
            image_state=((STATE,24),),
            extra_spans=((0xa12082,0x54),(0xa3b0fc,0x2e),(0x516d00,0x100),
                         (0x45e6d8,0x120),(info['raw_wrapper']-BASE,28),
                         (info['payload']-BASE,info['payload_bytes'])),
            extra_entries=(0xa12082,),
            extra_stops=(0x45e708,0x45e728,0x45e730,0x45e736,0x45e7a4))
    old,new=create(current),create(target)
    with elf.open('rb') as f:
        e=ELFFile(f);text=e.get_section_by_name('.text');symbols={s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols()}
        for name in (PREP,RECORD,CAPTURE):new.symbols[name]=(symbols[name]-text['sh_addr']+info['payload'])|1
    expected=int.from_bytes(target[0x38fbe6:0x38fbea],'little')
    def reset(f,phase=0,nonce=0,tag=2):
        f.reset();f.u.mem_write(STATE,struct.pack('<6I',MAGIC,phase,nonce,0,0,expected))
        f.u.mem_write(0x1ac5ea9,bytes([tag]));f.u.mem_write(0x1b1e123,b'ABCDEF')
        f.u.mem_write(FRAME,b'\xa5'*0x7000)
        for off,v in ((0x208,138179),(0x20c,7),(0x5adc,0xce2a)):f.put(FRAME+off,v)
        f.u.mem_write(PARAM,b'\x5a'*0x100)
    def callback(f,mode,nonce=0x256ac751):
        p=bytearray(b'\x5a'*24);p[0]=mode
        if mode in (0xe2,0xe3):p[2:8]=bytes(6)
        struct.pack_into('<I',p,20,nonce);f.u.mem_write(MESSAGE,bytes(p))
        _,stop=f.call(0x45e6d8,MESSAGE,native=True)
        return stop,tuple(f.u.reg_read(r) for r in REGS),bytes(f.u.mem_read(MESSAGE,24))
    # All ordinary callback modes remain source-equivalent. New arm/result
    # status64 must never be decoded by the old roundtrip/type decoders.
    for mode in range(256):
        for f in (old,new):reset(f);f.u.mem_write(STATE,bytes(24))
        a,b=callback(old,mode),callback(new,mode)
        if mode in (0xe2,0xe3):
            assert b[0]==STOP and b[2][1]==0x64
            assert struct.unpack_from('<3I',b[2],8)==((1,expected,0) if mode==0xe2 else (0,0,0))
        else:assert a==b
    cases=[]
    for armed in (False,True):
        for tag in (2,9):
            outputs=[]
            for patched,f in ((False,old),(True,new)):
                reset(f,phase=int(armed),nonce=0x256ac751 if armed else 0,tag=tag)
                for i in range(13):f.u.reg_write(getattr(R,f'UC_ARM_REG_R{i}'),0xc1000000+i)
                f.u.reg_write(R.UC_ARM_REG_R4,FRAME)
                f.u.reg_write(R.UC_ARM_REG_CPSR,0xa80f0013)
                before=bytes(f.u.mem_read(FRAME,0x7000))
                _,boundary=f.call(info['raw_wrapper']-BASE if patched else 0xa12082,PARAM,6,native=True)
                assert boundary==STOP and f.calls==['0xa12082']
                assert bytes(f.u.mem_read(FRAME,0x7000))==before
                assert bytes(f.u.mem_read(PARAM,6))==(b'ABCDEF' if tag==9 else bytes(6))
                outputs.append(tuple(f.u.reg_read(r) for r in REGS))
            assert outputs[0]==outputs[1],'Witness must preserve original writer registers/SP/APSR'
            state=struct.unpack('<6I',new.u.mem_read(STATE,24))
            assert state[1]==(3 if armed else 0)
            if armed:
                assert state[3:5]==(138179,0xce2a)
                reply=callback(new,0xe3)[2]
                d=decode(reply,0x256ac751,expected,expected_mode=0xe3,profile='frame-identity')
                assert d['frame_identity_observed'] and d['frame_counter']==138179 and d['native_handle']==0xce2a
                frozen=bytes(new.u.mem_read(STATE,24));new.call(CAPTURE,0,FRAME+4)
                assert bytes(new.u.mem_read(STATE,24))==frozen
            cases.append(dict(armed=armed,native_metadata_tag=tag,original_writer_executed=True,
                native_Frame_unchanged=True,all_registers_SP_APSR_equal=True,one_shot_only=True))
    for phase in (0,2,3,4):
        reset(new,phase=phase,nonce=1)
        frozen=bytes(new.u.mem_read(STATE,24))
        new.call(CAPTURE,0,0) # Wrong frame is never read in an inactive state.
        assert bytes(new.u.mem_read(STATE,24))==frozen
        cases.append(dict(inactive_phase=phase,no_frame_dereference=True))
    for phase in (1,2,3,4):
        reset(new,phase=phase,nonce=1);frozen=bytes(new.u.mem_read(STATE,24))
        reply=callback(new,0xe2)[2];assert reply[1]==0x80
        assert bytes(new.u.mem_read(STATE,24))==frozen
        cases.append(dict(existing_phase=phase,rearm_refused=True))
    return dict(cases=cases,ordinary_modes_compared=254,private_modes=2,
                loaded_call_word=expected,frame_counter_or_handle_does_not_prove_owned_pixels=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','current-cp','zig','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(exist_ok=False);root=Path(__file__).parent
    elf=a.output/'frame-identity.elf'
    compile_shared(a.zig,'thumb',elf,[root/'cp_frame_identity.c',root/'cp_frame_identity.S'],
                   extra_flags=('-DPRECAPTURE_ID_STATE=0x1209fa0u',))
    current=a.current_cp.read_bytes();stock=a.cp.read_bytes()
    target,windows,info=build(stock,current,elf.read_bytes(),profile='frame-identity')
    checks=exercise(elf,current,target,info)
    d=dict(schema='OFFLINE_ORIGINAL_CP_FRAME_HANDOFF_WITNESS/1',camera_IO=False,
        source_sha256=hashlib.sha256(current).hexdigest(),target_sha256=hashlib.sha256(target).hexdigest(),
        layout=info,checks=checks,mapper=mapper_audit(current,target,info),
        bootstrap=bootstrap_audit(target,info),exact_inverse=True,
        native_ownership_pin_or_pixel_operations=False,physical_installation_or_boot_verified=False,
        windows=[dict(offset=at,bytes=len(raw)) for at,raw in windows])
    (a.output/'NOT-INSTALLED-cp-frame-identity.bin').write_bytes(target)
    (a.output/'report.private.json').write_text(json.dumps(d,indent=2)+'\n',encoding='utf-8')
    print(len(checks['cases']),'Frame witness/ABI cases,256 modes,native mapper/bootstrap;not installed')


if __name__=='__main__':main()
