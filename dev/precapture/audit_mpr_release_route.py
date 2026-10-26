"""Original RAW AreaInfo release keys and native RPC boundaries,offline.

Explicit object/buffer/post-call inputs. No OSAL API,CP operation or release
completion is returned as successful. An AP release request is not proof of
the retained CP Frame reference's terminal lifetime.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm64_const as R

RAM,STACK,STOP=0x20000000,0x30000000,0x40000000
TABLE,RAW,KEYS,MESSAGE=RAM,RAM+0x1000,RAM+0x2000,RAM+0x3000


def audit(path,*,keys=(0x1234,0xa27f)):
    raw=path.read_bytes();u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    with path.open('rb') as f:
        elf=ELFFile(f);symbols=elf.get_section_by_name('.dynsym')
        by_name={s.name:s for s in symbols.iter_symbols()}
        assert by_name['_ZN3mpr11stillrecord14_free_areaInfoEPjjPN9DefStruct8AreaInfoE']['st_value']==0xe3bb4
        for seg in elf.iter_segments():
            if seg['p_type']!='PT_LOAD':continue
            lo=seg['p_vaddr']&~4095;hi=(seg['p_vaddr']+seg['p_memsz']+4095)&~4095
            u.mem_map(lo,hi-lo);u.mem_write(seg['p_vaddr'],seg.data())
    for at,size in ((RAM,0x10000),(STACK,0x10000),(STOP,4096)):u.mem_map(at,size)
    stops=set()
    def boundary(cpu,at,size,_):
        if at in stops:cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,boundary)
    def run(at,ends,inputs):
        stops.clear();stops.update(ends)
        for reg,v in inputs:u.reg_write(reg,v)
        u.emu_start(at,0xffffffffffffffff,count=3000)
        pc=u.reg_read(R.UC_ARM64_REG_PC);assert pc in stops
        return pc
    def word(at,v):u.mem_write(at,struct.pack('<I',v))
    def read(at):return struct.unpack('<I',u.mem_read(at,4))[0]
    cases=[]
    # Exact original RAW-array loads select six AreaInfo structures. Caller
    # count/stack are explicit inputs;stop BEFORE the helper call each time.
    loads=((0xe3cc4,0xe3cd4,0),(0xe3cd8,0xe3ce8,0x90),
           (0xe3cec,0xe3cfc,0x110),(0xe3d00,0xe3d10,0x130),
           (0xe3d14,0xe3d24,0xa0),(0xe3d28,0xe3d38,0x120))
    u.mem_write(TABLE,struct.pack('<2Q',RAW,0))
    for index,(start,end,offset) in enumerate(loads):
        key=0xa000+index;word(RAW+offset,key)
        assert run(start,(end,),((R.UC_ARM64_REG_X25,TABLE),(R.UC_ARM64_REG_X19,0),
            (R.UC_ARM64_REG_X20,KEYS),(R.UC_ARM64_REG_W23,0),(R.UC_ARM64_REG_W0,0)))==end
        assert u.reg_read(R.UC_ARM64_REG_X2)==RAW+offset
        # Whole original deduplication helper,to the real release wrapper.
        assert run(0xe3bb4,(0x2b24f0,STOP),((R.UC_ARM64_REG_X0,KEYS),
            (R.UC_ARM64_REG_X1,0),(R.UC_ARM64_REG_X2,RAW+offset),
            (R.UC_ARM64_REG_SP,STACK+0x8000),(R.UC_ARM64_REG_LR,STOP)))==0x2b24f0
        assert u.reg_read(R.UC_ARM64_REG_W0)==key and read(KEYS)==key
        cases.append(dict(RawInfo_offset=offset,exact_release_key=key,
                          native_release_wrapper_entered_not_executed=True))
    helper=[]
    for existing,key in (([],0),([0xa27f],0xa27f),([0,0xa27f],0xa27f)):
        u.mem_write(KEYS,struct.pack('<4I',*(existing+[0]*(4-len(existing)))))
        word(RAW,key);before=bytes(u.mem_read(KEYS,16))
        assert run(0xe3bb4,(0x2b24f0,STOP),((R.UC_ARM64_REG_X0,KEYS),
            (R.UC_ARM64_REG_X1,len(existing)),(R.UC_ARM64_REG_X2,RAW),
            (R.UC_ARM64_REG_SP,STACK+0x8000),(R.UC_ARM64_REG_LR,STOP)))==STOP
        assert u.reg_read(R.UC_ARM64_REG_W0)==len(existing)
        assert bytes(u.mem_read(KEYS,16))==before
        helper.append(dict(existing=existing,key=key,release_not_requested=True))
    routes=[]
    for key in keys:
        assert run(0x2b24f0,(0x7f730,),((R.UC_ARM64_REG_W0,key),
            (R.UC_ARM64_REG_SP,STACK+0x8000),(R.UC_ARM64_REG_LR,STOP)))==0x7f730
        assert (u.reg_read(R.UC_ARM64_REG_W0),u.reg_read(R.UC_ARM64_REG_W1))==(0x2a,0xc7)
        frame=u.reg_read(R.UC_ARM64_REG_X29)
        # Independent post-allocation context;this is NOT a successful
        # osal_dynamic_id or osal_valloc_msg_wait return.
        u.mem_write(frame+0x48,struct.pack('<Q',MESSAGE));word(frame+0x44,9)
        u.mem_write(MESSAGE,b'\xa5'*40)
        assert run(0x2b233c,(0x7baa0,),())==0x7baa0
        assert read(MESSAGE+8)==key and struct.unpack('<H',u.mem_read(MESSAGE,2))[0]==0x23
        assert run(0x2b2360,(0x7d330,),())==0x7d330
        route=u.reg_read(R.UC_ARM64_REG_W0)
        assert route==(0x9061003c if key&0x8000 else 0x61003c)
        assert u.reg_read(R.UC_ARM64_REG_X1)==MESSAGE
        assert struct.unpack('<2H',u.mem_read(MESSAGE+0x14,4))==(0,2)
        routes.append(dict(key=key,route=route,request_hex=bytes(u.mem_read(MESSAGE,40)).hex(),
            actual_OSAL_send_executed=False))
    replies=[]
    for status,result in ((0,0),(1,0),(-1,0),(0,1)):
        u.mem_write(MESSAGE,bytes(40));u.mem_write(MESSAGE+2,struct.pack('<h',status))
        u.mem_write(MESSAGE+6,struct.pack('<H',result))
        u.mem_write(STACK+0x48,struct.pack('<Q',MESSAGE));word(STACK+0x44,9)
        end=run(0x2b23e8,(0x2b1a04,0x83010),((R.UC_ARM64_REG_X29,STACK),))
        assert end==(0x83010 if (status,result)==(0,0) else 0x2b1a04)
        if end==0x83010:
            assert u.reg_read(R.UC_ARM64_REG_W0)==9 and u.reg_read(R.UC_ARM64_REG_X1)==MESSAGE
        replies.append(dict(status=status,result=result,stop=hex(end),
                            no_reply_or_free_service_executed=True))
    return dict(schema='OFFLINE_NATIVE_MPR_RAW_RELEASE_ROUTE/1',camera_IO=False,
        source_sha256=hashlib.sha256(raw).hexdigest(),raw_area_loads=cases,
        zero_duplicate_refusals=helper,native_request_routes=routes,reply_boundary_cases=replies,
        actual_OSAL_or_CP_executed=False,physical_RAW_or_release_lifetime_proven=False,
        missing='Tie each actual AreaInfo key to retained CP lease,then qualify native reply and Frame drop')


def cp_release_peer(cp_path,mpr_path,raw_elf,handle=0xce2a):
    """Original AP request -> original CP unpin/drop -> reply,explicit wire copy.

    Source task/metadata/node/lock state is synthetic. The extra reference is
    acquired by original instructions. Final backing free remains a boundary.
    """
    from support.raw_lease_model import Fixture,POOL,NODE,CONTEXT
    from support.capture_native import BASE
    from support.memory import MEM,STOP as CP_STOP
    from unicorn import arm_const as A
    cp=cp_path.read_bytes()
    f=Fixture(raw_elf,cp,extra_regions=((MEM+0x1000,0x4000),(CONTEXT+0x5000,0x4000)),
        extra_spans=((0xb13236,0x5c),(0x495620,0xc0)),extra_stops=(0xb15bc2,))
    u=f.u;generation=(handle>>10)&31;slot=handle&1023;record=POOL+slot*64
    f.reset(task=256,kind=0x5056e,generation=generation,owners=1,pins=1)
    data=bytes(u.mem_read(POOL,64));u.mem_write(POOL,bytes(64));u.mem_write(record,data)
    f.put(NODE+0x28,record)
    def counts():return tuple(bytes(u.mem_read(record+8,2)))
    def call(at,*args,thumb=True):
        result,end=f.call(at,*args,native=True,thumb=thumb)
        assert end==CP_STOP,(hex(at),hex(end))
        assert result==0,(hex(at),result)
    call(0x4e66f0,0x6c,thumb=False)
    call(0xb16778,0x5056e,handle)
    call(0xb16a52,handle,1,MEM+0x500,MEM+0x600)
    assert counts()==(2,2)
    call(0x4e68a8,0x6c,thumb=False)
    ap=audit(mpr_path,keys=(handle,))
    wire=bytes.fromhex(ap['native_request_routes'][0]['request_hex'])
    request,reply=MEM+0x2000,MEM+0x3000
    # Explicit original transport-prefix fixture. No IPC send/receive is run.
    u.mem_write(request,bytes(12)+wire);u.mem_write(reply,b'\xa5'*40)
    call(0x4e66f0,0x6c,thumb=False)
    result,end=f.call(0xb13236,request,reply,reply+24,native=True)
    assert end==BASE+0xb15bc2
    assert counts()==(1,1) and f.get(record)==0x5056e
    assert f.get(NODE+0x28)==record
    assert f.calls.count('0xb16b4c')==f.calls.count('0xb16bd6')==1
    # Explicit continuation AFTER the unexecuted native notifier. Its return
    # is not supplied;R6 retains the actual unpin/drop result from the slice.
    f.seen.clear();u.emu_start(BASE+0xb13280|1,0xffffffff,count=50000)
    assert f.seen==[CP_STOP] and u.reg_read(A.UC_ARM_REG_R0)==2
    reply_bytes=bytes(u.mem_read(reply,16))
    assert struct.unpack_from('<H',reply_bytes,0)[0]==0x8023
    assert struct.unpack_from('<h',reply_bytes,2)[0]==0
    assert struct.unpack_from('<H',reply_bytes,6)[0]==0
    assert struct.unpack_from('<I',reply_bytes,12)[0]==handle
    call(0x4e68a8,0x6c,thumb=False)
    lock_address=0x33001000
    assert counts()==(1,1) and f.get(lock_address)==0
    call(0x4e66f0,0x6c,thumb=False)
    call(0xb16b4c,handle)
    result,end=f.call(0xb16bd6,handle,native=True)
    assert end==BASE+0xb14ed6 and counts()==(1,0)
    assert struct.unpack('<H',u.mem_read(record+12,2))[0]==0
    assert f.get(lock_address)==1 and u.reg_read(A.UC_ARM_REG_CPSR)&128
    return dict(schema='OFFLINE_ORIGINAL_AP_CP_RAW_RELEASE_PEER/1',camera_IO=False,
        handle=handle,AP_RAW_key_offset=0x120,extra_reference_added_by_original_code=True,
        owners_pins_after_hold=[2,2],owners_pins_after_AP_release=[1,1],
        original_AP_request_hex=wire.hex(),original_CP_reply_hex=reply_bytes.hex(),
        original_unpin_and_owner_drop_executed=True,CP_notifier_executed=False,
        original_wire_transfer='explicit12-byte-prefix copy;no native IPC',
        final_owner_drop_reaches_backing_free_boundary=True,
        final_backing_free_executed=False,final_caller_returned=False,
        final_boundary_metadata_owner_byte=1,final_boundary_pins=0,
        final_boundary_native_state=0,
        lock_IRQ_remain_held_at_unexecuted_final_boundary=True,
        physical_RAW_save_or_terminal_release_proven=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--mpr',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--cp',type=Path);p.add_argument('--raw-elf',type=Path)
    a=p.parse_args()
    if bool(a.cp)!=bool(a.raw_elf):p.error('--cp and --raw-elf must be supplied together')
    report=cp_release_peer(a.cp,a.mpr,a.raw_elf) if a.cp else audit(a.mpr)
    with a.output.open('x',encoding='utf-8') as f:json.dump(report,f,indent=2)
    print('Original AP request/CP reference release composition;final backing boundary retained' if a.cp else
          '6 RAW area keys;3 deduplication cases;2 native routes;4 reply gates;no actual release')


if __name__=='__main__':main()
