"""Shared original bootstrap/copy/clear/MMU model; no physical camera I/O.

Poll/cache/MMU hardware and actual file transfer remain explicit boundaries.
"""
import struct
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_ARM,UC_HOOK_CODE,UC_HOOK_MEM_WRITE
from unicorn import arm_const as R
from .high_runtime_layout import BASE,HIGH_BEGIN,HIGH_END,READY,BLOB_VA,HEADER_BYTES,digest
from .arm_page_tables import translate
STOP,STACK=0x20000000,0x37000000
REGS=tuple(getattr(R,f'UC_ARM_REG_R{i}') for i in range(13))+(R.UC_ARM_REG_SP,R.UC_ARM_REG_CPSR)

def boot(image,payload,info,alternate=0,corrupt=False):
    u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model(R.UC_CPU_ARM_CORTEX_A9)
    mapped_end=(BASE+len(image)+4095)&~4095
    u.mem_map(BASE,mapped_end-BASE);u.mem_write(BASE,image)
    u.mem_map(mapped_end,0x1ba0000-mapped_end)
    u.mem_write(mapped_end,b'\xa5'*(0x1ba0000-mapped_end))
    u.mem_map(0x3e42000,4096);u.mem_write(0x3e42000,bytes([alternate]))
    u.mem_map(STOP,4096);u.mem_map(STACK,0x10000)
    u.mem_write(HIGH_BEGIN,b'\x5a'*(HIGH_END-HIGH_BEGIN))
    if corrupt:
        at=BLOB_VA+HEADER_BYTES;value=u.mem_read(at,1)[0];u.mem_write(at,bytes([value^1]))
    stops=set();seen=[];gap_writes=[]
    def code(cpu,at,size,_):
        if at in stops:seen.append(at);cpu.emu_stop()
    def write(cpu,kind,at,size,value,_):
        if HIGH_BEGIN<=at<HIGH_END:gap_writes.append((at,size))
    code_hook=u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_WRITE,write)
    def run(start,end,budget=1000000):
        stops.clear();stops.add(end);seen.clear();u.emu_start(start,0xffffffff,count=budget)
        assert seen==[end] and u.reg_read(R.UC_ARM_REG_PC)==end
    u.reg_write(R.UC_ARM_REG_SP,0x109f20)
    run(0x108398,0x108974)
    # Separate post-poll entry;the native poll produces no consumed input here.
    run(0x1083a4,0x108768);run(0x108768,0x1084bc)
    run(0x1084bc,0x108520)
    native_registers=tuple(u.reg_read(r) for r in REGS)
    # Compare the exact original BSS map call and the new wrapper from the
    # same pre-call CPU/memory state. No native call's output is synthesized.
    checkpoint=u.context_save()
    native_tables=bytes(u.mem_read(0x1b88000,0xc000))
    native_globals=bytes(u.mem_read(0x108d98,4))+bytes(u.mem_read(0x108d9c,4))
    u.reg_write(R.UC_ARM_REG_LR,0x108524)
    run(0x108768,0x108524)
    original_outputs=tuple(u.reg_read(r) for r in REGS)
    u.context_restore(checkpoint);u.mem_write(0x1b88000,native_tables)
    u.mem_write(0x108d98,native_globals[:4]);u.mem_write(0x108d9c,native_globals[4:])
    assert tuple(u.reg_read(r) for r in REGS)==native_registers
    run(0x108520,0x108524)
    assert tuple(u.reg_read(r) for r in REGS)==original_outputs
    # Continue the original stack mappings and actual boot-info publication.
    # Stop before native cache/privileged-control entry108070;no success from
    # that entry is supplied to the independent C-startup/MMU phases below.
    run(0x108524,0x108728)
    first=struct.unpack('<I',u.mem_read(0x108f1c,4))[0]
    coarse=struct.unpack('<I',u.mem_read(0x108d98,4))[0]
    assert (first,coarse)==(0x1b88000,0x1b8c000)
    status=struct.unpack('<I',u.mem_read(READY,4))[0]
    copied=bytes(u.mem_read(HIGH_BEGIN,len(payload)))
    if corrupt:
        assert status==0 and copied==b'\x5a'*len(payload) and not gap_writes
    else:
        assert copied==payload and status==digest(payload)
        assert len(gap_writes)==len(payload) and all(HIGH_BEGIN<=a<a+n<=HIGH_BEGIN+len(payload) for a,n in gap_writes)
        assert bytes(u.mem_read(HIGH_BEGIN+len(payload),HIGH_END-HIGH_BEGIN-len(payload)))==b'\x5a'*(HIGH_END-HIGH_BEGIN-len(payload))
    maps={str(hex(a)):translate(u,first,a) for a in (info['resident'],READY,HIGH_BEGIN,HIGH_BEGIN+4096,0x1209fa0,0x120a000,first,coarse)}
    assert not maps[hex(info['resident'])]['xn']
    # Native boot sets DACR=0x55555555 (client domains),AFE=0,so AP
    # permissions apply. The resident publication word and mixed code/ledger
    # pages must permit privileged stores;XN alone never proves this.
    def privileged_writable(mapping):
        d=mapping['descriptor'];ap=((d>>4)&3)|((d>>7)&4)
        return ap in (1,2,3)
    assert privileged_writable(maps[hex(READY)])
    assert all(maps[hex(a)]['physical']==a for a in (HIGH_BEGIN,HIGH_BEGIN+4096,0x1209fa0,0x120a000))
    if not corrupt:assert all(not maps[hex(a)]['xn'] and privileged_writable(maps[hex(a)]) for a in (HIGH_BEGIN,HIGH_BEGIN+4096))
    else:assert all(maps[hex(a)]['xn'] for a in (HIGH_BEGIN,HIGH_BEGIN+4096))
    # The SAME copied region survives native C-startup clearing. The source
    # slot is deliberately consumed by that clear and is not persistent RAM.
    u.reg_write(R.UC_ARM_REG_SP,STACK+0xff00)
    run(0x60d334,0x61ed00)
    assert (u.reg_read(R.UC_ARM_REG_R0),u.reg_read(R.UC_ARM_REG_R1))==(0x120a418,0x1b85f5c-0x120a418)
    run(0x61ed00,0x60d358,4000000)
    assert bytes(u.mem_read(HIGH_BEGIN,len(payload)))==copied
    assert not any(u.mem_read(BLOB_VA,HEADER_BYTES+len(payload)))
    assert struct.unpack('<I',u.mem_read(READY,4))[0]==status
    # Execute the WHOLE original runtime MMU manager constructor. It performs
    # many unmaps,including the high alignment gap at file51208c. Only that
    # exact call is conditionally preserved by the new resident helper.
    manager=STACK;u.mem_write(manager,b'\xa5'*0x430)
    u.reg_write(R.UC_ARM_REG_R0,manager);u.reg_write(R.UC_ARM_REG_SP,STACK+0x8f00)
    u.reg_write(R.UC_ARM_REG_LR,STOP);run(0x619f54,STOP,4000000)
    mapped_samples=(info['resident'],READY,0x1209fa0,0x120a000,first,coarse)
    if not corrupt:mapped_samples=(*mapped_samples,HIGH_BEGIN,HIGH_BEGIN+4096)
    after={str(hex(a)):translate(u,first,a) for a in mapped_samples}
    for a in (info['resident'],READY,0x1209fa0,0x120a000,first,coarse):assert after[hex(a)]==maps[hex(a)]
    if not corrupt:
        assert after[hex(HIGH_BEGIN)]==maps[hex(HIGH_BEGIN)]
        assert after[hex(HIGH_BEGIN+4096)]==maps[hex(HIGH_BEGIN+4096)]
    else:
        for a in (HIGH_BEGIN,HIGH_BEGIN+4096):
            entry=maps[hex(a)]['entry_address']
            assert struct.unpack('<I',u.mem_read(entry,4))[0]==0
    u.hook_del(code_hook)
    return u,dict(alternate_text_source=alternate,source_blob_corrupted=corrupt,
        copied_bytes=0 if corrupt else len(payload),native_boot_header_and_mappers_executed=True,
        original_complete_runtime_MMU_constructor_executed=True,original_complete_BSS_clear_executed=True,
        source_blob_cleared_after_copy=True,high_code_survives_clear=True,
        wrapper_preserves_original_registers_SP_APSR=True,
        no_write_outside_candidate_code_extent=True,mappings=maps,
        hardware_copy_or_physical_reservation_proven=False)


def loader_refusals(image,payload,resident_entry):
    # Independent direct-loader fixtures qualify every published guard. These
    # are NOT native loader/boot successes or a hardware source-version check.
    cases=[]
    fields={'BSS_source':0x108ee8,'BSS_length':0x108eec,'BSS_address':0x108ef0,
        'first_table':0x108f1c,'coarse_table':0x108d98,'bad_magic':BLOB_VA,
        'bad_version':BLOB_VA+4,'bad_header_bytes':BLOB_VA+8,'bad_source_tag':BLOB_VA+12,
        'bad_runtime_ABI':BLOB_VA+16,'bad_size':BLOB_VA+20,'bad_code_capacity':BLOB_VA+24,
        'bad_state_capacity':BLOB_VA+28,'bad_export_count':BLOB_VA+32,
        'bad_digest':BLOB_VA+36,'bad_export_digest':BLOB_VA+40,'bad_flags':BLOB_VA+44,
        'bad_lifetime_base':BLOB_VA+48,'bad_lifetime_bytes':BLOB_VA+52,
        'bad_lifetime_ABI':BLOB_VA+56,'bad_reserved':BLOB_VA+60,'bad_entry_slot':BLOB_VA+64,
        'bad_entry_Thumb':BLOB_VA+68,'bad_entry_range':BLOB_VA+68,
        'bad_last_entry':BLOB_VA+160,'bad_padding':BLOB_VA+168,'bad_payload':BLOB_VA+HEADER_BYTES}
    for label,at in fields.items():
        u=Uc(UC_ARCH_ARM,UC_MODE_ARM);u.ctl_set_cpu_model(R.UC_CPU_ARM_CORTEX_A9)
        end=(BASE+len(image)+4095)&~4095;u.mem_map(BASE,end-BASE);u.mem_write(BASE,image)
        u.mem_map(HIGH_BEGIN,8192);u.mem_write(HIGH_BEGIN,b'\xa5'*8192)
        u.mem_map(STACK,4096);u.mem_map(STOP,4096)
        u.mem_write(0x108da0,image[0x20000:0x2017c]);u.mem_write(0x108f1c,struct.pack('<I',0x1b88000));u.mem_write(0x108d98,struct.pack('<I',0x1b8c000))
        value=struct.unpack('<I',u.mem_read(at,4))[0]
        changed=(len(payload)|1) if label=='bad_entry_range' else value^1
        u.mem_write(at,struct.pack('<I',changed))
        u.reg_write(R.UC_ARM_REG_SP,STACK+0xf00);u.reg_write(R.UC_ARM_REG_LR,STOP)
        u.emu_start(resident_entry,STOP,count=200000)
        assert u.reg_read(R.UC_ARM_REG_PC)==STOP
        assert not struct.unpack('<I',u.mem_read(READY,4))[0]
        assert bytes(u.mem_read(HIGH_BEGIN,8192))==b'\xa5'*8192
        cases.append(dict(case=label,ready_OFF=True,candidate_gap_untouched=True))
    return cases
