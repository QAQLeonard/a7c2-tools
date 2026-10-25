"""Ordinary-frame test component with original heap and RAW functions,offline.

Every successful native call executes original instructions. Task/heap/RAW
objects are synthetic;no on-camera hook,mapping or physical ownership is admitted.
"""
import argparse,hashlib,io,json,struct,unicorn
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from support.build import compile_shared
from support.raw_lease_model import Fixture,POOL,NODE,LOCK
from support.memory import STOP
from support.reference import CP_LOAD_BASE as BASE,SPECS

STATE,HEAP,MAGIC=0x1209fa0,0x34000000,0x31545250
ENTRY='precapture_raw_probe_frame'
REGIONS=((HEAP,0x10000),(0x1a9d000,4096),(0x1b85000,4096),(0x2c16000,8192))
SPANS=((0x50b528,0x10),(0x50b9b8,0x1e4),(0x50e558,0x1480),
       (0x510aec,0x50),(0x516d00,0x100))
ENTRIES=(0x50e558,0x50b528,0x510aec,0x50e6ec,0x50b9e4,0x50bb28)


def exercise(elf,cp,*,memory_guard=True,placement=None):
    extra=() if placement is None else ((placement['payload']-BASE,placement['payload_bytes']),)
    f=Fixture(elf,cp,memory_guard=memory_guard,component_names=(ENTRY,),
        extra_regions=REGIONS,image_state=((STATE,24),),extra_spans=SPANS+extra,
        extra_entries=ENTRIES,extra_stops=(0x50ba58,))
    parsed=ELFFile(io.BytesIO(elf.read_bytes()));text=parsed.get_section_by_name('.text')
    instructions=list(Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(text.data(),text['sh_addr']))
    waits=[i.address for i in instructions if i.mnemonic=='wfe']
    assert len(waits)==1
    if placement is not None:
        delta=placement['payload']-text['sh_addr']
        waits=[at+delta for at in waits]
        f.symbols[ENTRY]=placement['payload_entry']|1
    f.component_stops.update(waits)
    def initialize(**kwargs):
        f.stack_top=0x2c17f00
        f.reset(**kwargs);f.u.mem_write(STATE,bytes(24));f.u.mem_write(HEAP,b'\xa5'*0x10000)
        status,boundary=f.call(0x50e558,HEAP,65536,native=True,thumb=False)
        assert boundary==STOP and HEAP<=status<HEAP+65536
        f.put(0x1a9ddb0,status)
        assert f.call(0x50b528,0x1b85a14,native=True,thumb=False)==(0,STOP)
    def state():return struct.unpack('<6I',f.u.mem_read(STATE,24))
    def arm():f.u.mem_write(STATE,struct.pack('<6I',MAGIC,1,0x176ac713,0,0,0))
    cases=[]
    initialize();before=f.state();f.call(ENTRY,0x8400)
    assert f.state()==before and not f.calls and state()==(0,0,0,0,0,0)
    cases.append(dict(case='default_disabled_no_native_calls',state=list(state())))
    arm();_,boundary=f.call(ENTRY,0x8400)
    assert boundary==STOP and state()[1:5]==(3,0x176ac713,0x8400,0)
    ptr=state()[5];assert HEAP<=ptr<ptr+224<=HEAP+0x10000
    assert f.get(ptr)==2 and f.state()['owners']==1 and f.state()['pins']==0
    assert '0x510aec' in f.calls and '0xb16778' in f.calls and '0xb16bd6' in f.calls
    cases.append(dict(case='original_heap_then_hold_drop',state=list(state()),calls=f.calls.copy()))
    before=state();f.call(ENTRY,0x8400);assert state()==before and not f.calls
    cases.append(dict(case='second_frame_inert',state=list(state())))
    for label,setup in [('wrong_task',dict(task=137)),('stale_handle',dict(generation=2)),('pool_lock_busy',dict(occupied=1))]:
        initialize(**setup);arm();_,boundary=f.call(ENTRY,0x8400)
        assert boundary==STOP and state()[1]==4 and state()[4]!=0
        assert f.state()['owners']==1 and f.state()['pins']==0
        if label=='wrong_task':assert state()[5]==0 and '0x510aec' not in f.calls
        before=state();f.call(ENTRY,0x8400);assert state()==before and not f.calls
        cases.append(dict(case=label+'_consumes_once',state=list(state())))
    initialize();f.put(0x1a9ddb0,0);arm();_,boundary=f.call(ENTRY,0x8400)
    assert boundary==STOP and state()[1]==4 and state()[4]==0xfffffff4 and state()[5]==0
    cases.append(dict(case='native_heap_absent_refuses',state=list(state())))
    initialize();f.stack_top=0x2c16700;arm();_,boundary=f.call(ENTRY,0x8400)
    assert boundary==STOP and state()[1]==4 and state()[4]==0xffffffb5 and state()[5]==0
    cases.append(dict(case='insufficient_native_stack_refuses_before_heap',state=list(state())))
    initialize();f.stack_top=0x40003000;arm();_,boundary=f.call(ENTRY,0x8400)
    assert boundary==STOP and state()[1]==4 and state()[4]==0xffffffb5 and state()[5]==0
    cases.append(dict(case='different_stack_region_refuses_before_heap',state=list(state())))
    initialize();f.put(NODE+0x28,POOL+64);arm();_,boundary=f.call(ENTRY,0x8400)
    assert boundary==STOP and state()[1]==4 and state()[4]==0xffffff8c
    assert f.state()['owners']==1 and f.state()['pins']==0
    cases.append(dict(case='foreign_node_owner_refuses',state=list(state())))
    initialize(high=8);arm();_,boundary=f.call(ENTRY,0x8400)
    assert boundary in waits and state()[1]==4 and f.get(state()[5])==3
    assert f.state()['owners']==2 and f.state()['pins']==1
    cases.append(dict(case='unknown_ownership_parks_before_WFE',state=list(state()),
        returned_to_ordinary_shooting=False))
    initialize();arm();contexts=[]
    def interrupt_drop(cpu,at,size,user):
        if at==BASE+0x4e9f24:
            contexts.append(at)
            if len(contexts)==3:f.put(LOCK,1);f.put(LOCK+8,0x55)
    hook=f.u.hook_add(unicorn.UC_HOOK_CODE,interrupt_drop)
    _,boundary=f.call(ENTRY,0x8400);f.u.hook_del(hook)
    assert boundary in waits and state()[1]==4 and f.get(state()[5])==1
    assert f.state()['owners']==2 and f.state()['pins']==1
    cases.append(dict(case='drop_lock_contention_retains_HELD_and_parks',state=list(state()),
        returned_to_ordinary_shooting=False))
    initialize();f.put(0x1b85a14,1);arm();_,boundary=f.call(ENTRY,0x8400)
    assert boundary==BASE+0x50ba58 and state()[1]==2 and state()[5]==0
    cases.append(dict(case='original_heap_mutex_contention_boundary',state=list(state()),
        native_wait_executed=False))
    assert not f.pixel_reads
    return cases,f.code_spans


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cp',type=Path,required=True);p.add_argument('--current-cp',type=Path,required=True)
    p.add_argument('--zig',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--compact',action='store_true',help='LTO candidate build;requires an independently qualified memory-observer engine')
    p.add_argument('--execution-control-only',action='store_true',help='Supplementary no-read-observer control;not a primary validation report')
    a=p.parse_args();cp=a.cp.read_bytes();current=a.current_cp.read_bytes()
    if hashlib.sha256(cp).hexdigest()!=SPECS['a7c2-2.01']['sha256']:raise ValueError('Exact original CP required')
    a.output.mkdir(exist_ok=False);elf=a.output/'ordinary-raw-probe.elf';r=Path(__file__).parent
    if a.compact:
        flags=('-mrestrict-it','-flto','-fvisibility=hidden','-DPRECAPTURE_RAW_PROBE_STACK_GUARD=1',f'-DPRECAPTURE_RAW_PROBE_STATE={STATE:#x}u')
        sources=[r/'cp_raw_lease.c',r/'cp_raw_probe.c']
    else:
        flags=('-mrestrict-it','-fvisibility=hidden','-ffunction-sections','-fdata-sections',
            '-Wl,--gc-sections','-include',str(r/'cp_raw_lease.c'),
            '-DPRECAPTURE_RAW_PROBE_BUILD=1','-DPRECAPTURE_RAW_PROBE_STACK_GUARD=1',f'-DPRECAPTURE_RAW_PROBE_STATE={STATE:#x}u')
        sources=[r/'cp_raw_probe.c']
    compile_shared(a.zig,'thumb',elf,sources,extra_flags=flags)
    cases,spans=exercise(elf,cp,memory_guard=not a.execution_control_only)
    if not a.execution_control_only:
        unobserved,_=exercise(elf,cp,memory_guard=False)
        assert cases==unobserved,'Memory observer changes ordinary test behavior'
    if len(current)!=len(cp) or any(current[at:at+n]!=cp[at:at+n] for at,n in spans):
        raise ValueError('Current CP ordinary RAW test source differs')
    e=ELFFile(io.BytesIO(elf.read_bytes()));text=e.get_section_by_name('.text')
    report=dict(schema='OFFLINE_ORDINARY_RAW_TEST_COMPONENT/1',camera_io=False,installed=False,
        original_services_stubbed=False,physical_test_admitted=False,cases=cases,
        text_bytes=text['sh_size'],state_bytes=24,heap_lease_bytes=224,
        observer_controls_identical=not a.execution_control_only,
        execution_control_only=a.execution_control_only,emulator_version=unicorn.__version__,
        compact_build=a.compact,ELF_sha256=hashlib.sha256(elf.read_bytes()).hexdigest(),
        current_CP_sha256=hashlib.sha256(current).hexdigest(),
        exact_original_FILE_spans=[dict(offset=hex(at),bytes=n) for at,n in sorted(spans)],
        compiler_flags=list(flags),
        limits=['Code/state mapping and real hook/task/heap freshness remain unqualified',
            'Original heap can wait for its mutex;contention stops before WFE in this model',
            'One224-byte allocation stays owned until reviewed recovery/cold reload',
            'No real pixels,exposure or pre-trigger capture are established'])
    report['sources']={x.name:hashlib.sha256(x.read_bytes()).hexdigest() for x in
        [Path(__file__),r/'cp_raw_probe.c',r/'cp_raw_probe.h',r/'cp_raw_lease.c',r/'cp_raw_lease.h']}
    (a.output/'report.private.json').write_text(json.dumps(report,indent=2)+'\n')
    print(len(cases),'ordinary-frame component/original heap/RAW cases; not admitted for camera yet')


if __name__=='__main__':main()
