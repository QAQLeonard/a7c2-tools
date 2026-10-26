"""Accepted-source first configuration in declared synthetic owned storage.

Original native IPC length/origin accessors execute. Sends/posts/replies remain
boundaries. This does not place the full CP module or execute a camera task.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from unicorn import UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import arm_const as R
from support.build import compile_shared
from support.elf import image_loader
from support.cp_owner import original_owner_fixture
from support.memory import MEM,STACK,STOP

BASE,ROOT,MASTER,STATE=0x108000,0x1a52b38,0x165a720,0x1209fa0
TAG,MAGIC,MESSAGE=0x58389855,0x31524350,MEM+0x600
SOURCE='583898558fa993f6d9041ce7cd083da5f3291d33b879e2a6af94e3c751382c97'


def exercise(elf,cp):
    names=('precapture_runtime_queue','precapture_target_runtime_initialize')
    u,symbols=image_loader(elf,'thumb',names)
    u.mem_map(BASE,(len(cp)+4095)&~4095);u.mem_write(BASE,cp)
    u.mem_map(ROOT&~4095,8192);u.mem_map(MASTER&~4095,8192)
    fixture=original_owner_fixture(cp,ROOT)
    replies=BASE+0x7d2a14
    stops={STOP,replies,BASE+0x3abc48,BASE+0x3adfe4,BASE+0x4e4b84}
    seen=[];writes=[]
    def code(cpu,at,size,_):
        if at in stops:seen.append(at);cpu.emu_stop()
    def write(cpu,kind,at,size,value,_):
        if STATE<=at<STATE+96:writes.append((at,size,value))
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_WRITE,write)
    def reset():
        u.mem_write(ROOT,fixture);u.mem_write(MASTER,bytes(0xd64));u.mem_write(STATE,bytes(96))
        seen.clear();writes.clear()
    def request(command,words,*,tag=TAG,root=ROOT,pointer=STATE,header=5):
        raw=struct.pack('<I',header|(command<<16))+struct.pack('<'+'I'*len(words),*words)
        u.mem_write(MESSAGE-12,struct.pack('<III',0x803f0001,len(raw),0));u.mem_write(MESSAGE,raw)
        seen.clear();writes.clear()
        for reg,v in ((R.UC_ARM_REG_R0,pointer),(R.UC_ARM_REG_R1,tag),(R.UC_ARM_REG_R2,root),
                      (R.UC_ARM_REG_R3,MESSAGE),(R.UC_ARM_REG_SP,STACK+0x3000),(R.UC_ARM_REG_LR,STOP|1)):
            u.reg_write(reg,v)
        u.emu_start(symbols[names[0]],0xffffffff,count=30000)
        assert len(seen)==1
        value=u.reg_read(R.UC_ARM_REG_R0)&0xffffffff
        return value if value<0x80000000 else value-(1<<32),seen[0]
    cases=[]
    for label,command,words,kwargs,status in (
        ('query_never_initializes',0x4172,(1,0x31595251),{},-95),
        ('enable_never_initializes',0x4173,(1,1),{},-95),
        ('bad_trigger',0x4172,(1,4,500),{},-22),
        ('bad_duration',0x4172,(1,3,1001),{},-22),
        ('bad_header',0x4172,(1,3,500),dict(header=0x105),-22),
        ('wrong_owner_root',0x4172,(1,3,500),dict(root=ROOT+4),-95),
        ('legacy_unready_stays_rejected',0x4172,(1,3,500),dict(tag=0x3d6656b9),-95),
        ('wrong_storage',0x4172,(1,3,500),dict(pointer=STATE+4),-95)):
        reset();before=bytes(u.mem_read(STATE,96))
        assert request(command,words,**kwargs)==(status,STOP),label
        assert bytes(u.mem_read(STATE,96))==before and not writes
        cases.append(dict(case=label,status=status,state_unchanged=True))
    reset();u.mem_write(ROOT+0x98,bytes(4))
    assert request(0x4172,(1,3,500))==(-95,STOP) and not writes
    cases.append(dict(case='owner_layout_checked_before_publication',state_unchanged=True))
    reset();u.mem_write(STATE+95,b'\1');before=bytes(u.mem_read(STATE,96))
    assert request(0x4172,(1,3,500))==(-16,STOP)
    assert bytes(u.mem_read(STATE,96))==before and not writes
    cases.append(dict(case='foreign_nonzero_storage_not_overwritten',state_unchanged=True))
    reset();assert request(0x4172,(1,3,500))==(1,STOP)
    state=struct.unpack('<24I',u.mem_read(STATE,96))
    assert state[:7]==(MAGIC,3,TAG,96,0,3,500)
    assert not any(state[7:16]) and not any(state[20:])
    assert state[16:20]==(0x4b3c49,0x4b5fe5,0xb1feaf,0x8daa15)
    assert all(STATE<=at<at+n<=STATE+96 for at,n,value in writes)
    cases.append(dict(case='valid_first_setting_publishes_OFF_in_96_owned_bytes',enabled=0,trigger=3,duration_ms=500))
    before=bytes(u.mem_read(STATE,96));assert request(0x4172,(7,0x31595251))[1]==replies
    data=u.reg_read(R.UC_ARM_REG_R0);count=u.reg_read(R.UC_ARM_REG_R1)
    packet=bytes(u.mem_read(data,count))
    assert struct.unpack('<8I',packet)==(0x41720001,7,0x31545350,TAG,0,3<<8,0,500)
    assert not writes and bytes(u.mem_read(STATE,96))==before
    cases.append(dict(case='post_configuration_query_stops_before_native_reply',native_reply_not_executed=True))
    u.mem_write(STATE+16,struct.pack('<I',1));before=bytes(u.mem_read(STATE,96))
    assert request(0x4172,(1,1,250))==(-16,STOP)
    assert not writes and bytes(u.mem_read(STATE,96))==before
    cases.append(dict(case='active_setting_not_reconfigured',state_unchanged=True))
    return cases


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('cp','zig','output'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();cp=a.cp.read_bytes();assert hashlib.sha256(cp).hexdigest()==SOURCE
    a.output.mkdir(exist_ok=False);root=Path(__file__).parent;elf=a.output/'first-configuration.elf'
    sources=[root/n for n in ('cp_runtime.c','cp_runtime_entries.c','cp_entry_adapters.c','cp_task_adapter.c',
        'cp_owner_binding.c','cp_backend.c','cp_control_state.c','s1_trigger.c','capture_gate.c',
        'cp_frame_gate_adapter.c','cp_retention_lease.c','cp_retention_callback.c')]
    compile_shared(a.zig,'thumb',elf,sources,extra_flags=('-DPRECAPTURE_RUNTIME_ADDRESS=0x1209fa0u',
        '-DPRECAPTURE_RUNTIME_SOURCE_TAG=0x58389855u','-DPRECAPTURE_RELEASE_OBSERVER=0',
        '-flto','-fvisibility=hidden','-ffunction-sections','-fdata-sections',
        '-Wl,--gc-sections,-u,precapture_runtime_queue,-u,precapture_target_runtime_initialize'))
    cases=exercise(elf,cp)
    (a.output/'report.private.json').write_text(json.dumps(dict(camera_IO=False,cases=cases,
        executable_placement_or_physical_owned_storage_proven=False,CP_source_sha256=SOURCE,
        no_OS_transport_success_supplied=True,actual_sensor_or_RAW_operation=False),indent=2)+'\n')
    print(len(cases),'first-configuration/native-accessor cases;default OFF;no camera or code placement')


if __name__=='__main__':main()
