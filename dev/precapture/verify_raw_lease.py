"""New native RAW lease C code calling original CP functions, offline only.

CPU/task/lock/resource objects are explicit synthetic inputs. The original
get-task,try-lock,ownership-add,pin,unpin,ownership-drop and unlock instructions
execute with no successful service stubs. Final backing free/notifier stop.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import io

from support.build import compile_shared
from support.memory import STOP
from support.reference import CP_LOAD_BASE as BASE,SPECS
from elftools.elf.elffile import ELFFile
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB

from support.raw_lease_model import Fixture,LEASE,POOL,NODE,NAMES  # Retained replay exports.


def exercise(elf,cp,*,memory_guard=True):
    f=Fixture(elf,cp,memory_guard=memory_guard);cases=[]
    status,boundary=f.call(NAMES[0],LEASE,9,1,0x8400)
    assert (status,boundary)==(0,STOP)
    assert f.state()==dict(phase=1,owners=2,pins=1,lock=0,IRQ=False)
    assert struct.unpack('<4I',f.u.mem_read(LEASE+32,16))==(0x100000,5,0x1180000,0)
    assert '0xb16778' in f.calls and '0xb16a52' in f.calls
    cases.append(dict(case='actual_native_extra_owner_and_pin',state=f.state(),calls=f.calls.copy()))
    status,boundary=f.call(NAMES[1],LEASE,9,1)
    assert (status,boundary)==(0,STOP)
    assert f.state()==dict(phase=2,owners=1,pins=0,lock=0,IRQ=False)
    cases.append(dict(case='drop_only_adapter_reference',state=f.state(),calls=f.calls.copy()))
    before=f.state();status,boundary=f.call(NAMES[1],LEASE,9,1)
    assert status==-22 and boundary==STOP and f.state()==before and not f.calls
    cases.append(dict(case='duplicate_drop_refused',state=f.state()))
    # The original heap does not zero new storage. Only EMPTY is an input;
    # hold must define every control/descriptor field before reading it.
    f.reset();f.u.mem_write(LEASE,b'\xa5'*224);f.put(LEASE,0)
    original_record=bytes(f.u.mem_read(POOL,64))
    assert f.call(NAMES[0],LEASE,9,7,0x8400)==(0,STOP)
    assert struct.unpack('<8I',f.u.mem_read(LEASE,32))==(1,9,7,0x8400,0x50504,77,1,0)
    assert f.call(NAMES[1],LEASE,9,7)==(0,STOP)
    assert bytes(f.u.mem_read(POOL,64))==original_record
    f.reset(kind=0x505);f.u.mem_write(LEASE,b'\xa5'*224);f.put(LEASE,0)
    assert f.call(NAMES[0],LEASE,9,7,0x8400)==(-116,STOP)
    assert bytes(f.u.mem_read(LEASE,224))==bytes(4)+b'\xa5'*220
    cases.append(dict(case='poisoned_fresh_storage_defined_before_use',state=f.state()))
    for label,options in [('preexisting_pin',dict(pins=1)),
                         ('last_owner_reference_capacity',dict(owners=254)),
                         ('last_pin_capacity',dict(pins=254)),
                         ('all_twelve_metadata_descriptors',dict(count=12))]:
        f.reset(**options);owners=f.state()['owners'];pins=f.state()['pins']
        assert f.call(NAMES[0],LEASE,9,6,0x8400)==(0,STOP)
        assert f.state()['owners']==owners+1 and f.state()['pins']==pins+1
        assert f.call(NAMES[0],LEASE,9,6,0x8400)==(-22,STOP) and not f.calls
        assert f.call(NAMES[1],LEASE,9,6)==(0,STOP)
        assert f.state()==dict(phase=2,owners=owners,pins=pins,lock=0,IRQ=False)
        cases.append(dict(case=label,state=f.state()))
    f.reset();assert f.call(NAMES[0],LEASE,9,2,0x8400)==(0,STOP)
    assert f.call(0x4e66f0,0x6c,native=True,thumb=False)==(0,STOP)
    status,boundary=f.call(0xb16bd6,0x8400,native=True)
    assert (status,boundary)==(0,STOP) and f.state()['owners']==1 and f.state()['pins']==1
    assert f.call(0x4e68a8,0x6c,native=True,thumb=False)==(0,STOP)
    cases.append(dict(case='ordinary_owner_drop_preserves_adapter_pin',state=f.state()))
    status,boundary=f.call(NAMES[1],LEASE,9,2)
    assert boundary==BASE+0xb14ed6 and f.state()['phase']==3
    calls=f.calls.copy();before=f.state()
    assert f.call(NAMES[1],LEASE,9,2)==(-22,STOP) and f.state()==before and not f.calls
    cases.append(dict(case='final_backing_free_boundary_retains_UNKNOWN',state=before,calls=calls,
        backing_free_executed=False,notification_executed=False))
    for label,options in [('wrong_task',dict(task=137)),('busy_lock',dict(occupied=1)),
                         ('stale_generation',dict(generation=2)),('owner_saturated',dict(owners=255)),
                         ('pin_saturated',dict(pins=255)),('wrong_type',dict(kind=0x505)),
                         ('empty_descriptor',dict(count=0)),('too_many_descriptors',dict(count=13))]:
        f.reset(**options);owners=f.state()['owners'];pins=f.state()['pins']
        status,boundary=f.call(NAMES[0],LEASE,9,3,0x8400)
        assert status!=0 and boundary==STOP and f.state()['owners']==owners and f.state()['pins']==pins
        assert '0xb16778' not in f.calls and '0xb16a52' not in f.calls
        cases.append(dict(case=label,state=f.state(),calls=f.calls.copy()))
    for label,address,value in [('unqualified_node_address',POOL+16,0x35000000),
                                ('node_owned_by_other_record',NODE+0x28,POOL+64),
                                ('stale_node_sequence',NODE+0x2c,78)]:
        f.reset();f.put(address,value);status,boundary=f.call(NAMES[0],LEASE,9,3,0x8400)
        assert status==-116 and boundary==STOP and f.state()==dict(phase=0,owners=1,pins=0,lock=0,IRQ=False), (label,status,hex(boundary),f.state())
        assert '0xb16778' not in f.calls and '0xb16a52' not in f.calls
        cases.append(dict(case=label,state=f.state(),calls=f.calls.copy()))
    for label,options in [('wrong_address_domain',dict(high=8)),('outside_root_extent',dict(offset=0x3ffff000,size=8192))]:
        f.reset(**options);status,boundary=f.call(NAMES[0],LEASE,9,4,0x8400)
        assert status==-5 and boundary==STOP and f.state()==dict(phase=3,owners=2,pins=1,lock=0,IRQ=False)
        before=f.state();assert f.call(NAMES[0],LEASE,9,4,0x8400)==(-22,STOP) and f.state()==before
        assert not f.calls
        cases.append(dict(case=label+'_retains_UNKNOWN',state=f.state()))
    f.reset();assert f.call(NAMES[0],LEASE,9,5,0x8400)==(0,STOP)
    before=f.state();assert f.call(NAMES[1],LEASE,10,5)==(-22,STOP) and f.state()==before and not f.calls
    cases.append(dict(case='foreign_epoch_refused',state=f.state()))
    f.put(POOL+4,78);status,boundary=f.call(NAMES[1],LEASE,9,5)
    assert status==-116 and boundary==STOP and f.state()['phase']==3
    assert '0xb16b4c' not in f.calls and '0xb16bd6' not in f.calls
    cases.append(dict(case='changed_native_sequence_retains_UNKNOWN',state=f.state()))
    assert not f.pixel_reads
    return cases,f.code_spans


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cp',type=Path,required=True);p.add_argument('--current-cp',type=Path,required=True)
    p.add_argument('--zig',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();cp=a.cp.read_bytes();current=a.current_cp.read_bytes()
    if hashlib.sha256(cp).hexdigest()!=SPECS['a7c2-2.01']['sha256']:raise ValueError('Exact original CP required')
    a.output.mkdir(exist_ok=False);elf=a.output/'native-raw-lease.elf'
    source=Path(__file__).with_name('cp_raw_lease.c')
    compile_shared(a.zig,'thumb',elf,[source],extra_flags=('-mrestrict-it',))
    compiled=ELFFile(io.BytesIO(elf.read_bytes()));text=compiled.get_section_by_name('.text')
    instructions=list(Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(text.data(),text['sh_addr']))
    assert not any(i.mnemonic.startswith('it') and i.mnemonic!='it' for i in instructions), 'Multi-instruction IT block in new adapter'
    cases,spans=exercise(elf,cp)
    unobserved,_=exercise(elf,cp,memory_guard=False)
    assert cases==unobserved,'Memory observer changed native execution'
    if len(current)!=len(cp) or any(current[at:at+size]!=cp[at:at+size] for at,size in spans):
        raise ValueError('Current CP native lease routine differs')
    report=dict(schema='OFFLINE_COMPILED_NATIVE_RAW_LEASE/1',camera_io=False,
        original_firmware_services_stubbed=False,original_reference_functions_executed=True,
        physical_pixels_read=False,installed=False,physical_RAW_lifetime_verified=False,
        memory_observer_controls_identical=True,new_component_multi_instruction_IT_blocks=False,
        additional_compiler_flags=['-mrestrict-it'],
        cases=cases,selected_original_FILE_spans=[dict(offset=hex(at),bytes=size) for at,size in sorted(spans)],
        original_CP_sha256=hashlib.sha256(cp).hexdigest(),current_CP_sha256=hashlib.sha256(current).hexdigest(),
        compiled_ELF_sha256=hashlib.sha256(elf.read_bytes()).hexdigest(),
        limits=['CPU/task/lock/metadata/descriptor nodes are explicit synthetic state',
            'No live ingress hook,placement,storage,loaded source or current policy admission exists',
            'Root-domain bounds do not establish physical image ownership or timestamps',
            'Final backing free/notification stop before execution;UNKNOWN retains references'])
    report['source_sha256']={str(x.name):hashlib.sha256(x.read_bytes()).hexdigest() for x in
        [Path(__file__),source,source.with_suffix('.h')]}
    (a.output/'report.private.json').write_text(json.dumps(report,indent=2)+'\n')
    print(len(cases),'compiled adapter/original CP cases passed; no camera operation or physical lease claim')


if __name__=='__main__':main()
