"""Native boot copy/map/clear experiment; no camera and no sensor hook.

The CP file is supplied as an explicit loader input. Hardware transfer of its
tail remains unproven. The original poll is a boundary,not a successful stub.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from unicorn import UC_HOOK_CODE
from unicorn import arm_const as R
from support.high_runtime_layout import BASE,HIGH_BEGIN,BLOB_FILE,READY,digest,build,LIFETIME_BASE,LIFETIME_BYTES

STOP,STACK=0x20000000,0x37000000
REGS=tuple(getattr(R,f'UC_ARM_REG_R{i}') for i in range(13))+(R.UC_ARM_REG_SP,R.UC_ARM_REG_CPSR)


# Compatibility exports retained for the inherited private replays.
from support.high_runtime_model import boot, loader_refusals


def callback_modes(original,payload,info,target):
    fresh,boot_result=boot(target,payload,info)
    # The native boot/clear model already supplied the final resident/high
    # bytes. Original baseline uses the same explicit initialized object RAM.
    baseline,ignored=boot(target,payload,info)
    baseline.mem_write(BASE+0x45e6f4,original[0x45e6f4:0x45e6f6])
    baseline.mem_write(BASE+0x45e76c,original[0x45e76c:0x45e7a4])
    packet=0x33000000
    for u in (baseline,fresh):u.mem_map(packet,4096)
    boundaries={STOP,*(BASE+a for a in (0x45e708,0x45e728,0x45e730,0x45e736,0x45e7a4))}
    def once(u,mode,admit=False):
        found=[]
        def stop(cpu,at,size,_):
            if at in boundaries:found.append(at);cpu.emu_stop()
        hook=u.hook_add(UC_HOOK_CODE,stop)
        raw=bytes([mode,0])+bytes(6)+b'\xa5'*12+struct.pack('<I',0x309ac751)
        if admit:raw=raw[:8]+struct.pack('<2I',0x344d4441,7)+raw[16:]
        u.mem_write(packet,raw)
        for i in range(13):u.reg_write(getattr(R,f'UC_ARM_REG_R{i}'),0xc1000000+i)
        u.reg_write(R.UC_ARM_REG_R0,packet);u.reg_write(R.UC_ARM_REG_SP,STACK+0xf000)
        u.reg_write(R.UC_ARM_REG_LR,STOP|1);u.reg_write(R.UC_ARM_REG_CPSR,0xa80f0013)
        u.emu_start(BASE+0x45e6d8|1,0xffffffff,count=1000000);u.hook_del(hook)
        assert len(found)==1,(mode,hex(u.reg_read(R.UC_ARM_REG_PC)))
        return found[0],tuple(u.reg_read(r) for r in REGS),bytes(u.mem_read(packet,24))
    for mode in range(256):
        a,b=once(baseline,mode),once(fresh,mode)
        if mode in (0xe2,0xe3,0xe4):
            assert b[0]==STOP and b[2][:2]==bytes([mode,{0xe2:0x66,0xe3:0x67,0xe4:0x68}[mode]])
            expected={0xe2:(1,len(payload),digest(payload)),0xe3:(0x32585043,4,0),0xe4:(0,4,digest(payload))}
            assert struct.unpack_from('<3I',b[2],8)==expected[mode]
            assert b[2][20:24]==struct.pack('<I',0x309ac751)
        else:assert a==b,mode
    assert not any(fresh.mem_read(0x1209fa0,96)),'Presence query must not initialize/enable control state'
    assert struct.unpack('<I',fresh.mem_read(READY,4))[0]==digest(payload),'Queries must not admit hooks'
    # The retired diagnostic admission is now always read-only. Actual
    # admission is tested through the original S1 queue's first OFF request.
    b=once(fresh,0xe4,True)
    active=digest(payload)
    assert struct.unpack_from('<3I',b[2],8)==(0,4,active)
    assert not any(fresh.mem_read(0x1209fa0,96))
    assert struct.unpack('<I',fresh.mem_read(READY,4))[0]==active
    lifetime=bytes(fresh.mem_read(LIFETIME_BASE,LIFETIME_BYTES))
    b=once(fresh,0xe4,True);assert struct.unpack_from('<I',b[2],8)[0]==0
    assert bytes(fresh.mem_read(LIFETIME_BASE,LIFETIME_BYTES))==lifetime
    # Execute the actual module initializer in an explicit independent model
    # setup. Queries themselves never initialize. No original OS API is called.
    initialize=HIGH_BEGIN+struct.unpack_from('<I',target,BLOB_FILE+64+4)[0]
    fresh.reg_write(R.UC_ARM_REG_R0,0x1209fa0);fresh.reg_write(R.UC_ARM_REG_R1,0x58389855)
    fresh.reg_write(R.UC_ARM_REG_SP,STACK+0xf000);fresh.reg_write(R.UC_ARM_REG_LR,STOP|1)
    initialized=[]
    def init_stop(cpu,at,size,_):
        if at==STOP:initialized.append(at);cpu.emu_stop()
    init_hook=fresh.hook_add(UC_HOOK_CODE,init_stop)
    fresh.emu_start(initialize,0xffffffff,count=2000);fresh.hook_del(init_hook)
    assert initialized==[STOP]
    assert fresh.reg_read(R.UC_ARM_REG_PC)==STOP
    frozen=bytes(fresh.mem_read(0x1209fa0,96))
    b=once(fresh,0xe3);assert struct.unpack_from('<3I',b[2],8)==(0x31524350,4,0x58389855)
    assert bytes(fresh.mem_read(LIFETIME_BASE,LIFETIME_BYTES))==lifetime
    assert bytes(fresh.mem_read(0x1209fa0,96))==frozen
    for offset in (0,4,8,12,64,68,72,76):
        modified=bytearray(frozen);modified[offset]^=1;fresh.mem_write(0x1209fa0,bytes(modified))
        b=once(fresh,0xe3);assert struct.unpack_from('<3I',b[2],8)==(0x32585043,4,0)
        b=once(fresh,0xe4,True);assert struct.unpack_from('<I',b[2],8)[0]==0
        assert bytes(fresh.mem_read(0x1209fa0,96))==bytes(modified)
    fresh.mem_write(0x1209fa0,frozen)
    # Configured OFF may be admitted;active/pending/faulted state may not.
    for offset,value in ((16,1),(28,1),(48,1),(56,1),(60,1)):
        modified=bytearray(frozen);struct.pack_into('<I',modified,offset,value)
        fresh.mem_write(0x1209fa0,bytes(modified));fresh.mem_write(READY,struct.pack('<I',digest(payload)))
        b=once(fresh,0xe4,True);assert struct.unpack_from('<I',b[2],8)[0]==0
        assert bytes(fresh.mem_read(0x1209fa0,96))==bytes(modified)
        assert struct.unpack('<I',fresh.mem_read(READY,4))[0]==digest(payload)
    fresh.mem_write(0x1209fa0,frozen)
    fresh.mem_write(HIGH_BEGIN,b'\xff')
    b=once(fresh,0xe2)
    assert struct.unpack_from('<I',b[2],8)[0]==0
    b=once(fresh,0xe3);assert struct.unpack_from('<3I',b[2],8)==(0,0,0)
    b=once(fresh,0xe4,True);assert struct.unpack_from('<3I',b[2],8)==(0,0,0)
    return dict(ordinary_modes_compared=253,private_readonly_modes=3,retired_diagnostic_admission_disabled=True,
        loaded_module_digest_qualified=True,query_never_arms_control=True,
        changed_runtime_code_refuses_presence=True,actual_CP_send=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('cp','current-cp','payload','resident','resident-build','output'):
        p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(exist_ok=False)
    old=a.current_cp.read_bytes();payload=a.payload.read_bytes();resident=a.resident.read_bytes()
    compiled=json.loads(a.resident_build.read_text());target,windows,info=build(a.cp.read_bytes(),old,payload,resident,compiled)
    cases=[]
    for alternate in (0,1):
        for corrupt in (False,True):
            u,d=boot(target,payload,info,alternate,corrupt);cases.append(d)
    controls=loader_refusals(target,payload,compiled['resident_entry'])
    callbacks=callback_modes(old,payload,info,target)
    (a.output/'report.private.json').write_text(json.dumps(dict(camera_IO=False,boot_cases=cases,
        loader_refusals=controls,callbacks=callbacks,layout=info,unchanged_CP_file_length=len(old)==len(target),
        original_BSS_and_table_bounds_unchanged=True,native_sensor_hooks_installed=False,
        native_poll_MMU_cache_hardware_executed=False,actual_file_tail_transfer_unproven=True,
        actual_reserved_lifetime_unproven=True,source_sha256=hashlib.sha256(old).hexdigest(),
        target_sha256=hashlib.sha256(target).hexdigest()),indent=2)+'\n')
    print('4 original boot/map/clear cases and',len(controls),'manifest/layout refusals;256 callback modes;no camera or sensor hook')


if __name__=='__main__':main()
