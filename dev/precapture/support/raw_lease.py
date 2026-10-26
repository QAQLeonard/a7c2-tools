"""Compose the new native lease with an already allocated original resource.

The caller supplies original CP execution and qualified synthetic storage.
This maps a component in an emulator only,never in a camera or deployable file.
"""
import hashlib
import struct
from elftools.elf.elffile import ELFFile

from unicorn import arm_const as R
from .elf import image_loader
from .capture_native import BASE,OWNER,STACK,STOP

CONTEXT,LOCK=0x33000000,0x33001000
REGIONS=((CONTEXT,0x5000),(0x1b30708&~4095,4096),(0x1b29194&~4095,4096))
NAMES=('precapture_raw_hold','precapture_raw_drop')


def load(native,path,*,init_profile=False):
    u,symbols=image_loader(path,'thumb',NAMES,emulator=native.u)
    put=lambda at,v:u.mem_write(at,struct.pack('<I',v))
    put(0x1b30708,CONTEXT);put(0x1b30d30,CONTEXT+0x2000)
    put(CONTEXT,CONTEXT+0x2000+(133 if init_profile else 135)*88)
    put(0x1b29194+107*4,LOCK)
    with path.open('rb') as f:
        elf=ELFFile(f)
        regions=tuple((p['p_vaddr'],p['p_memsz'],p['p_flags'])
            for p in elf.iter_segments() if p['p_type']=='PT_LOAD' and p['p_memsz'])
    return symbols,regions


def retained_release(native,symbols,handle,*,ap_release_request=None):
    """INIT adapter on an ORIGINAL 5056e allocator-produced object.

    The original owner/pin go away between hold and drop. Continue the compiled
    last-owner drop through real backing free and metadata return, stopping
    BEFORE the unresolved notifier with the compiled caller frame still alive.
    """
    u=native.u;lease=OWNER+0x1000;stack=0x2c13f00
    record=0x22a4760+(handle&1023)*64
    get=lambda at:int.from_bytes(u.mem_read(at,4),'little')
    count=lambda:tuple(bytes(u.mem_read(record+8,2)))
    def call(at,values=(),*,compiled=False,thumb=True,stops=()):
        for reg,value in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),values):
            u.reg_write(reg,value)
        u.reg_write(R.UC_ARM_REG_SP,stack);u.reg_write(R.UC_ARM_REG_LR,STOP|1)
        if compiled:
            native.stops={STOP,*(BASE+n for n in stops)};native.observed.clear()
            u.emu_start(symbols[at],0xffffffff,count=500000)
            assert len(native.observed)==1
            got=native.observed[0]
        else:
            got=native.run(at,stops,thumb=thumb,instruction_budget=500000)
        if got['address']==STOP:
            assert u.reg_read(R.UC_ARM_REG_R0)==0, (at,
                hex(u.reg_read(R.UC_ARM_REG_R0)),hex(get(0x1a8c0ac)),
                bytes(u.mem_read(record,64)).hex())
        return got
    assert get(record)==0x5056e and count()==(1,0)
    # Explicit initial task-mode input for this separate composition. The
    # earlier parser slices did not qualify task/IRQ state. Do not alter CPSR
    # between lock acquisition and its original matching release below.
    assert get(CONTEXT+0x10)==0 and get(LOCK)==0
    u.reg_write(R.UC_ARM_REG_CPSR,0x13)
    # Native photography's initial pin; no descriptor/pixel return is stubbed.
    call(0xb16a52,(handle,1,OWNER+0x400,OWNER+0x500))
    assert count()==(1,1)
    call(NAMES[0],(lease,9,1,handle),compiled=True)
    assert get(lease)==1 and count()==(2,2)
    assert get(LOCK)==0 and not u.reg_read(R.UC_ARM_REG_CPSR)&0x80
    call(0x4e66f0,(0x6c,),thumb=False)
    peer=None
    if ap_release_request is None:
        call(0xb16b4c,(handle,));call(0xb16bd6,(handle,))
    else:
        packet=bytes(ap_release_request)
        if len(packet)!=40 or struct.unpack_from('<H',packet)[0]!=0x23 or \
            struct.unpack_from('<I',packet,8)[0]!=handle or struct.unpack_from('<H',packet,0x16)[0]!=2:
            raise ValueError('MPR original23/sub2 request must carry the held native handle')
        request,reply=OWNER+0x6000,OWNER+0x7000
        u.mem_write(request,bytes(12)+packet);u.mem_write(reply,b'\xa5'*40)
        got=call(0xb13236,(request,reply,reply+24),stops=(0xb15bc2,0xb1746c,0xb155f4))
        assert got['address']==BASE+0xb15bc2 and count()==(1,1)
        # Separate original reply tail AFTER the unexecuted notifier;R6
        # retains the actual native unpin/drop status. No success is injected.
        got=native.run(0xb13280,(),instruction_budget=50000)
        assert got['address']==STOP and u.reg_read(R.UC_ARM_REG_R0)==2
        response=bytes(u.mem_read(reply,16))
        assert struct.unpack_from('<2H',response)==(0x8023,0)
        assert struct.unpack_from('<I',response,12)[0]==handle
        peer=dict(original_AP_request_hex=packet.hex(),original_CP_reply_hex=response.hex(),
            original_CP_worker23_unpin_and_drop_executed=True,
            transport='explicit12-byte-prefix copy;native IPC not executed',
            intermediate_CP_notifier_executed=False)
    call(0x4e68a8,(0x6c,),thumb=False)
    assert count()==(1,1) and get(lease)==1 and get(record)==0x5056e
    assert get(0x22b4730)==1022
    held=dict(owners=1,pins=1,metadata_available=1022,IRQ_masked=False)
    got=call(NAMES[1],(lease,9,1),compiled=True,stops=(0xb1746c,0xb155f4))
    assert got['address']==BASE+0xb1746c and got['args'][0]==0x23
    assert get(0x22b4730)==1023 and get(lease)==3
    assert get(CONTEXT+0x10)==0x6c and get(LOCK)==1
    assert u.reg_read(R.UC_ARM_REG_CPSR)&0x80
    result=dict(compiled_INIT_hold_and_drop_executed=True,
        original_allocator_handle=hex(handle),original_kind=0x5056e,
        original_owner_pin_release_executed=True,held_after_original_release=held,
        local_backing_free_and_metadata_return_executed=True,
        metadata_after_release=1023,lease_phase=3,caller_returned=False,
        notifier_FILE='0xb1746c',terminal_release_proven=False,
        lock_retained=0x6c,IRQ_masked=True,
        descriptor_words=list(struct.unpack('<3I',u.mem_read(lease+32,12))))
    if peer is not None:result['AP_release_peer']=peer
    return result


def roundtrip(native,path,symbols,handle):
    u=native.u;lease=OWNER+0x1000
    record=0x22a4760+(handle&1023)*64
    before=bytes(u.mem_read(record,64))
    count=lambda:tuple(bytes(u.mem_read(record+8,2)))
    initial=count()
    def call(name):
        native.stops={STOP};native.observed.clear()
        for reg,value in zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),
            (lease,9,1,handle)):
            u.reg_write(reg,value)
        u.reg_write(R.UC_ARM_REG_CPSR,0x13)
        u.reg_write(R.UC_ARM_REG_SP,STACK+0x8000);u.reg_write(R.UC_ARM_REG_LR,STOP|1)
        u.emu_start(symbols[name],0xffffffff,count=50000)
        assert len(native.observed)==1 and native.observed[0]['address']==STOP
        assert u.reg_read(R.UC_ARM_REG_R0)==0
    call(NAMES[0]);held=count()
    assert held==(initial[0]+1,initial[1]+1)
    assert int.from_bytes(u.mem_read(lease,4),'little')==1
    assert struct.unpack('<3I',u.mem_read(lease+32,12))==(0,5,0x1180000)
    call(NAMES[1]);assert count()==initial
    assert bytes(u.mem_read(record,64))==before
    assert int.from_bytes(u.mem_read(lease,4),'little')==2
    return dict(compiled_adapter_executed=True,original_allocator_handle=hex(handle),
        original_record_before_restored=True,owner_pin_before=list(initial),
        owner_pin_held=list(held),owner_pin_after=list(count()),
        physical_RAW_lifetime_verified=False,installed=False,
        ELF_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
