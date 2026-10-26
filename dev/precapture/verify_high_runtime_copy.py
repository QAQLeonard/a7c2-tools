"""Native boot copy/map/clear experiment; no camera and no sensor hook.

The CP file is supplied as an explicit loader input. Hardware transfer of its
tail remains unproven. The original poll is a boundary,not a successful stub.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from unicorn import UC_HOOK_CODE
from unicorn import arm_const as R
from support.high_runtime_layout import BASE,HIGH_BEGIN,digest,build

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
    def once(u,mode):
        found=[]
        def stop(cpu,at,size,_):
            if at in boundaries:found.append(at);cpu.emu_stop()
        hook=u.hook_add(UC_HOOK_CODE,stop)
        raw=bytes([mode,0])+bytes(6)+b'\xa5'*12+struct.pack('<I',0x309ac751)
        u.mem_write(packet,raw)
        for i in range(13):u.reg_write(getattr(R,f'UC_ARM_REG_R{i}'),0xc1000000+i)
        u.reg_write(R.UC_ARM_REG_R0,packet);u.reg_write(R.UC_ARM_REG_SP,STACK+0xf000)
        u.reg_write(R.UC_ARM_REG_LR,STOP|1);u.reg_write(R.UC_ARM_REG_CPSR,0xa80f0013)
        u.emu_start(BASE+0x45e6d8|1,0xffffffff,count=1000000);u.hook_del(hook)
        assert len(found)==1,(mode,hex(u.reg_read(R.UC_ARM_REG_PC)))
        return found[0],tuple(u.reg_read(r) for r in REGS),bytes(u.mem_read(packet,24))
    for mode in range(256):
        a,b=once(baseline,mode),once(fresh,mode)
        if mode in (0xe2,0xe3):
            assert b[0]==STOP and b[2][:2]==bytes([mode,0x66])
            assert struct.unpack_from('<3I',b[2],8)==(1,len(payload),digest(payload))
            assert b[2][20:24]==struct.pack('<I',0x309ac751)
        else:assert a==b,mode
    assert not any(fresh.mem_read(0x1209fa0,96)),'Presence query must not initialize/enable control state'
    fresh.mem_write(HIGH_BEGIN,b'\xff')
    b=once(fresh,0xe3)
    assert struct.unpack_from('<I',b[2],8)[0]==0
    return dict(ordinary_modes_compared=254,private_readonly_modes=2,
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
