"""Original DMM stream parsing and root-node construction on synthetic RAM.

The real property query/lock is an omitted boundary on every read. Explicit
post-query inputs exercise the original reader; no service return is stubbed.
Configured roots describe resources, not acquired physical image buffers.
"""
import struct
from elftools.elf.elffile import ELFFile

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE
from unicorn import arm_const as R

from .capture_native import NativeCapture, BASE, OWNER, STACK, STOP, words
from .dmm_config import config_tables
from . import pool_notification
from . import backup_binding
from . import raw_lease
from .high_runtime_layout import LIFETIME_BASE,LIFETIME_BYTES

ARENA, STREAM, PAGE_ROOT = 0x22a4760, 0x09a08e00, 0x32000000
REGIONS = ((0x1a8b000, 8192), (0x1a93000, 4096), (0x174e000, 4096),
    (0x1b20000, 4096), (0x22a4000, 0x318000),
    (STREAM & ~4095, 0xc000), (PAGE_ROOT, 0x4000))
BOUNDARIES = (0x496044, 0xb1563e, 0xb15688)


def merged_spans(spans):
    result = []
    for at, size in sorted(spans):
        if result and at <= result[-1][0]+result[-1][1]:
            start, length = result[-1]
            result[-1] = (start, max(start+length, at+size)-start)
        else:
            result.append((at, size))
    return result


def audit(cp, raw, *, notification=None, primary_backup=None, lease_adapter=None,
          retained_lease_adapter=None,retained_clock_model=None,retained_release_builder=None,
          lifetime_observer=None,lifetime_candidate=None,allocation_probe=None):
    if allocation_probe is not None and (not callable(allocation_probe) or any(x is not None for x in
            (notification,lease_adapter,retained_lease_adapter,lifetime_observer))):
        raise ValueError('Concurrent allocation probe requires an isolated original allocator')
    if (lifetime_observer is None)!=(lifetime_candidate is None) or lifetime_observer is not None and retained_lease_adapter is None:
        raise ValueError('Lifetime composition requires the exact candidate and retained INIT adapter')
    if retained_release_builder is not None and retained_lease_adapter is None:
        raise ValueError('AP release composition requires the retained INIT lease')
    if retained_lease_adapter is not None and (notification is not None or lease_adapter is not None):
        raise ValueError('INIT retained lease owns its original notification continuation')
    models={'cortex-a7':R.UC_CPU_ARM_CORTEX_A7,'cortex-a15':R.UC_CPU_ARM_CORTEX_A15}
    if retained_clock_model is not None and (retained_lease_adapter is None or retained_clock_model not in models):
        raise ValueError('Explicit optional timer-capable CPU model requires an INIT retained lease')
    expected = config_tables(raw)
    if primary_backup is not None:
        backup_binding.validate(primary_backup)
    if notification is not None:
        if notification not in pool_notification.SCENARIOS:
            raise ValueError('Unsupported synthetic notification scenario')
    model=models[retained_clock_model] if retained_clock_model else (
        R.UC_CPU_ARM_CORTEX_A9 if notification or lease_adapter or retained_lease_adapter else None)
    n = NativeCapture(cp, cpu_model=model)
    u = n.u
    backup_regions = ((backup_binding.BACKUP, (len(primary_backup)+4095) & ~4095),
        (backup_binding.GLOBALS & ~4095, 4096)) if primary_backup is not None else ()
    regions = (*REGIONS, *backup_regions,
        *(pool_notification.REGIONS if notification is not None else ()),
        *(raw_lease.REGIONS if lease_adapter is not None or retained_lease_adapter is not None else ()),
        *(((0x2c12000,8192),) if retained_lease_adapter is not None else ()))
    for at, size in regions:
        if not any(a<=at and at+size-1<=b for a,b,_ in u.mem_regions()):u.mem_map(at, size)
    put = lambda at, value: u.mem_write(at, words(value))
    get = lambda at: struct.unpack('<I', u.mem_read(at, 4))[0]
    u.mem_write(STREAM, raw)
    put(0x1a93d44, PAGE_ROOT)
    put(PAGE_ROOT+(STREAM >> 20)*4, 2)
    source_spans = set()
    diagnostic_writes = []
    notification_state_writes = []
    source_end = BASE+len(cp)
    mutable = (*regions, (OWNER, 0x10000), (STACK, 0x10000))
    component_regions=()
    lifetime_symbols={}
    lifetime_region=(LIFETIME_BASE,LIFETIME_BYTES)

    def code(cpu, at, size, user):
        if any(flags&1 and start<=at<at+size<=start+length for start,length,flags in component_regions):
            return
        if lifetime_symbols and at in (0xc1ebd6,BASE+0xa09b78,BASE+0x3725c6):return # exact candidate-owned branches
        if at in {STOP, *(BASE+b for b in (*BOUNDARIES, 0xb1474c))}:
            return
        if at == BASE+0xae133a and primary_backup is None:
            return
        if not BASE <= at < at+size <= source_end:
            raise AssertionError('Outside original instruction source')
        source_spans.add((at-BASE, size))

    def access(cpu, kind, at, size, value, user):
        if lifetime_symbols and any(start<=at<at+size<=start+length for start,length,_ in component_regions):
            assert kind!=UC_MEM_WRITE or lifetime_region[0]<=at<at+size<=sum(lifetime_region),'Observer write outside owned state'
            return
        if BASE <= at < at+size <= source_end:
            if kind == UC_MEM_WRITE:
                # Exact original allocation-diagnostic halfword in initialized
                # data. This is a guest RAM copy, never an instruction patch.
                pc = cpu.reg_read(R.UC_ARM_REG_PC)
                event = dict(address=hex(at), bytes=size, writer_file_offset=hex(pc-BASE), value=value)
                if lifetime_symbols and 0x1209fa0<=at<at+size<=0x120a000:
                    assert any(flags&1 and start<=pc<start+length for start,length,flags in component_regions)
                elif (notification is not None or retained_lease_adapter is not None) and at == 0x11f7330 and size == 4 and pc == BASE+0xb17488:
                    notification_state_writes.append(event)
                else:
                    assert at == 0x120614c and size == 2 and pc in (
                            BASE+0xb145a0, BASE+0xb147a0, BASE+0xb14c16), (
                        'Outside allocation diagnostic cell', hex(at), hex(pc))
                    diagnostic_writes.append(event)
            source_spans.add((at-BASE, size))
        elif any(start <= at < at+size <= start+length for start,length in mutable):
            assert kind != UC_MEM_WRITE or not STREAM <= at < STREAM+len(raw), 'Config modified'
            if primary_backup is not None and backup_binding.BACKUP <= at < backup_binding.BACKUP+len(primary_backup):
                assert kind != UC_MEM_WRITE, 'Bound BK4 bytes modified'
        elif any(start<=at<at+size<=start+length for start,length,_ in component_regions):
            assert kind!=UC_MEM_WRITE,'Generated component writes outside its explicit state'
        else:
            raise AssertionError('Outside explicit synthetic storage: '+hex(at))

    u.hook_add(UC_HOOK_CODE, code)
    u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)
    binding = backup_binding.bind(n, primary_backup) if primary_backup is not None else None
    if lease_adapter is not None:
        lease_symbols,component_regions=raw_lease.load(n,lease_adapter)
    if retained_lease_adapter is not None:
        lease_symbols,component_regions=raw_lease.load(n,retained_lease_adapter,init_profile=True)
    if lifetime_observer is not None:
        with lifetime_observer.open('rb') as stream:
            e=ELFFile(stream)
            lifetime_symbols={s.name:s['st_value'] for s in e.get_section_by_name('.symtab').iter_symbols()}
            for section in e.iter_sections():
                if section['sh_flags']&2 and 0x1b86000<=section['sh_addr']<0x1b88000:
                    first=section['sh_addr'];last=first+section['sh_size']
                    for page in range(first&~4095,(last+4095)&~4095,4096):
                        if not any(a<=page<=b for a,b,_ in u.mem_regions()):u.mem_map(page,4096)
                    if section['sh_type']!='SHT_NOBITS':u.mem_write(first,section.data())
            end=lifetime_symbols['precapture_payload_end']
        import json
        profile=json.loads((lifetime_candidate/'candidate.private.json').read_text())
        candidate=(lifetime_candidate/'candidate-cp.private.bin').read_bytes()
        assert (lifetime_candidate/'payload.private.bin').read_bytes()==bytes(u.mem_read(0x1b86000,end-0x1b86000))
        resident=0x10c6b84;u.mem_write(resident,(lifetime_candidate/'resident.private.bin').read_bytes())
        put(0x10c6ffc,profile['payload_digest']^0xa71c4e29)
        for offset in (0xb16bd6,0xa09b78,0x3725c6):
            control=next(w for w in profile['windows'] if w['offset']==offset)
            u.mem_write(BASE+control['offset'],bytes.fromhex(control['after']))
        component_regions=(*component_regions,(0x1b86000,end-0x1b86000,5),(*lifetime_region,6),(resident,1144,5),(0x10c6ffc,4,6))
    got = n.run(0xb16314, BOUNDARIES, [(R.UC_ARM_REG_R0, 0),
        (R.UC_ARM_REG_R1, ARENA), (R.UC_ARM_REG_SP, STACK+0x8000),
        (R.UC_ARM_REG_LR, STOP | 1)], instruction_budget=500000)
    reads = []
    while got['address'] == BASE+0x496044:
        destination, size = got['args'][:2]
        offset = get(0x1a8c578)
        if len(reads) >= 4096 or offset+size > len(raw):
            raise AssertionError('Original parser exceeded retained stream')
        reads.append(dict(offset=offset, bytes=size, destination=hex(destination)))
        got = n.run(0x496044, (0xae133a,))
        assert got['args'][0] == 0xfa0182
        # Use an explicit value fixture or execute the bound snapshot getter
        # body. Neither path supplies native semaphore completion.
        if binding is None:
            inputs = [(R.UC_ARM_REG_R0, STREAM), (R.UC_ARM_REG_R1, 8)]
        else:
            value = backup_binding.query_body(n, return_file=0x49605c)
            if value != 0x800000000+STREAM:
                raise ValueError('Bound policy address differs from explicit stream fixture')
            inputs = ()
        got = n.run(0x49605c, BOUNDARIES, inputs, instruction_budget=500000)
    assert got['address'] == STOP and u.reg_read(R.UC_ARM_REG_R0) == 0
    assert get(0x1a8c578) == len(raw) and sum(r['bytes'] for r in reads) == len(raw)
    assert bytes(u.mem_read(STREAM, len(raw))) == raw

    # Independent host-format decoder versus actual original parser outputs.
    for table, groups in ((0x23a50e0, expected['roots']), (0x23a5180, expected['groups'])):
        for index, group in enumerate(groups):
            at = table+index*80
            assert bytes(u.mem_read(at+4, 76)) == raw[group['offset']+4:group['offset']+80]
            child = get(at)
            for c in group['children']:
                assert bytes(u.mem_read(child, 20)) == raw[c['offset']:c['offset']+20]
                child += 20
            assert get(child+8) == 0xffffffff
        assert get(table+len(groups)*80) == 0
    for index, unit in enumerate(expected['units']):
        at = 0x25b7ee8+index*8
        assert get(at) == unit['type']
        values = struct.unpack('<'+'I'*(len(unit['extent_ids'])+1),
            u.mem_read(get(at+4), 4*(len(unit['extent_ids'])+1)))
        assert values == (*unit['extent_ids'], 0xffffffff)
    end = 0x25b7ee8+len(expected['units'])*8
    assert get(end) == 0xffffffff and get(end+4) == 0
    assert bytes(u.mem_read(0x1b200c7, 44)) == raw[-44:]
    assert [get(at) for at in (0x22b4720, 0x22b4728, 0x22b4730)] == [0, 1023, 1023]
    for slot in range(1023):
        assert bytes(u.mem_read(ARENA+slot*64, 64)) == words(0xffffffff, 0xffffffff)+bytes(56)

    roots = []
    head = get(0x1a8c0cc)
    for group in expected['roots']:
        for child in group['children']:
            offset, encoded, kind, size, flags = child['words']
            node = get(head+kind*8)
            assert node and get(head+kind*8+4) == node
            assert [get(node+n) for n in (8, 12, 16, 20, 36)] == [0, encoded >> 16, offset, size, kind]
            assert get(node+4) == flags and get(node+0x28) == 0
            roots.append(dict(kind_raw=hex(kind), address_words=[offset, encoded >> 16],
                configured_bytes=size, flags_raw=hex(flags), pixel_accessed=False))

    # Contrast the prior arbitrary fixture type with a type actually present
    # in the original stream. Stop before the unresolved parent allocation.
    attempts = []
    out = OWNER+0x100
    target_kind=0x5056e if retained_lease_adapter is not None or allocation_probe is not None else 0x50504
    actual = next(unit for unit in expected['units'] if unit['type'] == target_kind)
    assert actual['extent_ids'] == ([0x124] if target_kind==0x5056e else [0xeb])
    for kind in (0x505, actual['type']):
        before = get(0x22b4730)
        got = n.run(0xb1645a, (0xb1474c,), [(R.UC_ARM_REG_R0, kind),
            (R.UC_ARM_REG_R1, 0x31), (R.UC_ARM_REG_R2, out),
            (R.UC_ARM_REG_SP, STACK+0x8000), (R.UC_ARM_REG_LR, STOP | 1)])
        parent_boundary = got['address'] == BASE+0xb1474c
        assert parent_boundary == (kind == actual['type'])
        assert get(out) == 0xffffffff
        assert get(0x22b4730) == before-int(parent_boundary)
        if not parent_boundary:
            assert got['address'] == STOP and u.reg_read(R.UC_ARM_REG_R0) == 0xfffffffd
        else:
            assert get(ARENA) == kind and bytes(u.mem_read(ARENA+12, 2)) == b'\x01\x00'
        attempts.append(dict(requested_type_raw=hex(kind), parent_boundary=parent_boundary,
            metadata_before=before, metadata_after=get(0x22b4730), handle_published=False,
            complete_allocation=False))
    parent = n.run(0xb1474c, (0xb155f4, 0xb1746c), instruction_budget=500000)
    assert parent['address'] == STOP and u.reg_read(R.UC_ARM_REG_R0) == 0
    handle = get(out)
    assert handle == 0x8400 and get(0x22b4730) == 1022
    if allocation_probe is not None:
        result=allocation_probe(n,handle)
        result.update(configuration_bytes=len(raw),
            configuration_property_and_lock_executed=False,
            synthetic_configuration_address=True,
            original_parser_and_root_constructors_executed=True,
            source_spans=[dict(offset=at,bytes=size) for at,size in merged_spans(source_spans)])
        return result
    if lifetime_symbols:
        def observed_call(name,args=(),stops=()):
            return n.run(lifetime_symbols[name]-BASE,stops,[*zip((R.UC_ARM_REG_R0,R.UC_ARM_REG_R1,R.UC_ARM_REG_R2,R.UC_ARM_REG_R3),args),
                (R.UC_ARM_REG_SP,STACK+0x8000),(R.UC_ARM_REG_LR,STOP|1)],instruction_budget=500000)
        observed_call('precapture_lifetime_initialize',(7,))
        observed_call('precapture_target_runtime_initialize',(0x1209fa0,0x58389855))
        put(0x1209fa0+16,1) # Explicit active-control fixture,not a successful sensor start.
        put(0x1209fa0+16+36,1) # Same declared control generation as an enabled queue.
        frame=OWNER+0x8000;u.mem_write(frame,bytes(0x6800))
        for offset,value in ((0x5adc,handle),(0x208,100),(0x66e8,2),(0x6710,1),(0x6714,201)):put(frame+offset,value)
        holder=OWNER+0x7000;put(holder,frame)
        put(0x1209fa0+16,0)
        observed_call('precapture_lifetime_capture',(frame,0))
        observed_call('precapture_lifetime_capture',(frame,1))
        assert not get(lifetime_region[0]+16) and not get(lifetime_region[0]+12)
        put(0x1209fa0+16,1)
        got=n.run(0xa09b78,(0x371fc8,),[(R.UC_ARM_REG_R0,0x1a45c70),(R.UC_ARM_REG_R1,holder),
            (R.UC_ARM_REG_SP,STACK+0x8000),(R.UC_ARM_REG_LR,STOP|1)])
        assert got['address']==0x479fc8 and got['args'][:2]==[0x1a45c70,holder]
        got=n.run(0x3725c6,(0x37dd28,),[(R.UC_ARM_REG_R0,holder),
            (R.UC_ARM_REG_SP,STACK+0x8000),(R.UC_ARM_REG_LR,STOP|1)])
        assert got['address']==0x485d28 and got['args'][0]==holder
        assert get(lifetime_region[0]+16)==1
    parent_result = dict(boundary=hex(parent['address']), args=parent['args'],
        handle_raw=hex(get(out)), metadata_remaining=get(0x22b4730))
    lease_roundtrip = raw_lease.roundtrip(n,lease_adapter,lease_symbols,handle) if lease_adapter is not None else None
    retained_release = None
    if retained_lease_adapter is not None:
        request=retained_release_builder(handle) if retained_release_builder is not None else None
        retained_release = raw_lease.retained_release(n,lease_symbols,handle,ap_release_request=request)
        address_low,address_high,byte_size = retained_release['descriptor_words']
        assert address_high == 5 and byte_size == 0x4600000
    else:
        descriptor, number = OWNER+0x400, OWNER+0x500
        n.call(0xb16a52, [handle, 1, descriptor, number])
        assert u.reg_read(R.UC_ARM_REG_R0) == 0
        assert bytes(u.mem_read(number, 2)) == b'\x01\x00'
        address_low, address_high, byte_size = struct.unpack('<3I', u.mem_read(descriptor, 12))
        assert address_high == 5 and byte_size == 0x1180000
        assert address_low+byte_size <= 0x40000000
        assert bytes(u.mem_read(ARENA+9, 1)) == b'\x01'
        n.call(0xb16b4c, [handle])
        assert u.reg_read(R.UC_ARM_REG_R0) == 0
        assert bytes(u.mem_read(ARENA+9, 1)) == b'\x00'
        if notification is not None:
            pool_notification.prepare(n, notification)
        released = n.run(0xb16bd6, (0xb1746c, 0xb155f4),
            [(R.UC_ARM_REG_R0, handle), (R.UC_ARM_REG_SP, STACK+0x8000),
                (R.UC_ARM_REG_LR, STOP | 1)], instruction_budget=500000)
        assert released['address'] == BASE+0xb1746c and released['args'][0] == 0x23
    assert get(0x22b4730) == 1023
    local_release = dict(descriptor_words=[address_low, address_high, byte_size],
        descriptor_pinned_and_unpinned=True, metadata_records_after_release=1023,
        stopped_before_notification=True, notification_executed=False,
        physical_pixel_lease_or_terminal_completion_verified=False)
    report = dict(schema='OFFLINE_ORIGINAL_DMM_BACKING_STREAM/1', camera_io=False,
        configuration_bytes=len(raw),
        original_read_slices=reads, omitted_property_queries=len(reads),
        property_query_and_lock_executed=False, property_address_is_synthetic=True,
        roots=len(expected['roots']), groups=len(expected['groups']), units=len(expected['units']),
        independent_decoded_tables_match=True, original_root_nodes=roots,
        metadata_records_initialized=1023, allocation_boundary_cases=attempts,
        parent_continuation=parent_result,
        local_release=local_release,
        synthetic_allocation_diagnostic_writes=diagnostic_writes,
        source_spans=[dict(offset=at, bytes=size) for at,size in merged_spans(source_spans)],
        physical_backing_ownership_verified=False, physical_precapture_complete=False,
        limits=['Retained DmmCfg bytes are accepted by original CP parsing on synthetic RAM',
            'The selected current fa0182 value, stream bytes and boot ownership remain unobserved',
            'Root extents are configuration data, not acquired RAW pixel buffers',
            'Parent-backed allocation and local release execute only on fixture metadata',
            'Notification, native task locks, physical pixels and terminal release remain unverified'])
    if notification is not None:
        report['native_notification'] = pool_notification.finish(n, notification)
        report['native_notification']['initialized_guest_state_writes'] = notification_state_writes
        report['native_notification']['continued_from_same_local_release'] = True
        report['native_notification']['available_metadata_records'] = get(0x22b4730)
        assert get(0x22b4730) == 1023
        report['limits'][-1] = 'Physical CPU/task/IRQ ownership, clocks, messages and terminal release remain unverified'
        report['source_spans'] = [dict(offset=at, bytes=size)
            for at,size in merged_spans(source_spans)]
    if binding is not None:
        assert bytes(u.mem_read(backup_binding.BACKUP, len(primary_backup))) == primary_backup
        report['primary_backup_binding'] = binding
        report['omitted_property_queries'] = 0
        report['property_query_body_executed'] = True
        report['property_address_is_synthetic'] = False
        report['property_address_from_bound_snapshot'] = True
        report['stream_storage_is_synthetic'] = True
        report['omitted_property_semaphore_calls'] = 2*len(reads)
        report['limits'][1] = 'Primary-bank selection and policy-stream storage are explicit model inputs; current loaded binding remains unobserved'
    if lease_roundtrip is not None:
        report['compiled_native_lease']=lease_roundtrip
        report['source_spans']=[dict(offset=at,bytes=size) for at,size in merged_spans(source_spans)]
    if retained_release is not None:
        report['compiled_retained_lease']=retained_release
        report['native_notification']=pool_notification.finish(n,'default_category',
            context=raw_lease.CONTEXT,lock=raw_lease.LOCK)
        report['native_notification']['continued_from_compiled_last_owner_drop']=True
        report['native_notification']['initialized_guest_state_writes']=notification_state_writes
        assert get(OWNER+0x1000)==3 and get(0x22b4730)==1023
        report['limits'][-1]='Compiled last-owner release retains UNKNOWN at original clock boundary;no terminal fence or physical pixels'
        if retained_clock_model is not None:
            report['optional_notifier_return']=pool_notification.return_from_clock(n,
                context=raw_lease.CONTEXT,lock=raw_lease.LOCK,lease=OWNER+0x1000)
            report['optional_notifier_return']['CPU_model']=retained_clock_model
            report['limits'][-1]='Optional timer-capable model returns from notifier;hardware CPU,clock,pixels and terminal release remain unverified'
        report['source_spans']=[dict(offset=at,bytes=size) for at,size in merged_spans(source_spans)]
    if lifetime_symbols:
        data=bytes(u.mem_read(*lifetime_region));entry=struct.unpack_from('<9I',data,32)
        expected_phase=3 if retained_clock_model else 2
        assert entry[1]==handle and entry[8]==expected_phase and not get(lifetime_region[0]+12)
        request=OWNER+0x6000;u.mem_write(request,bytes([5,0,0x72,0x41])+words(99,0x32544c51,7,0))
        saved_context=u.context_save()
        got=observed_call('precapture_lifetime_query',(request,20,0x80020002),(0x7d2a14,))
        assert got['address']==BASE+0x7d2a14 and got['args'][1:3]==[72,0x80020002]
        reply=bytes(u.mem_read(got['args'][0],72))
        row=struct.unpack_from('<10I',reply,32)
        assert row[:4]==entry[:4] and row[4]==entry[6]>>16 and row[5:7]==entry[4:6]
        u.context_restore(saved_context)
        report['CP_lifetime_observation']=dict(record_words=list(row),source_nonce=7,
            final_reference_returned=expected_phase==3,reply_hex=reply.hex(),native_reply_executed=False,
            Frame_and_control_are_explicit_fixtures=True,backing_allocator_and_notifier_are_original_instructions=True,
            candidate_global_drop_branch_executed=True,physical_release_verified=False)
        report['CP_lifetime_observation']['reply_is_independent_snapshot_slice']=True
        if retained_clock_model:
            def ledger_query(command,arg,nonce=7):
                u.mem_write(request,bytes([5,0,0x72,0x41])+words(100,command,nonce,arg))
                checkpoint=u.context_save()
                got=observed_call('precapture_lifetime_query',(request,20,0x80020002),(0x7d2a14,))
                assert got['address']==BASE+0x7d2a14
                reply=bytes(u.mem_read(got['args'][0],72));u.context_restore(checkpoint)
                return struct.unpack('<18I',reply)
            assert ledger_query(0x32544c41,1,8)[6]==0x80000001 and get(lifetime_region[0]+16)==1
            ack=ledger_query(0x32544c41,1)
            assert not ack[6] and ack[5]==0 and ack[8]==1 and ack[17]==3
            assert ledger_query(0x32544c41,1)[6]==0x80000016 and get(lifetime_region[0]+16)==0
            rolling=[]
            for cycle in range(24):
                # Another ORIGINAL allocation and last-owner release. Only
                # the already-DROPPED,fixture-owned lease is reinitialized.
                n.call(0xb1645a,(0x5056e,0x31,out))
                assert not u.reg_read(R.UC_ARM_REG_R0) and get(0x22b4730)==1022
                next_handle=get(out);u.mem_write(OWNER+0x1000,bytes(0x200))
                for offset,value in ((0x5adc,next_handle),(0x208,101+cycle),(0x66e8,2),(0x6710,0),(0x6714,202+cycle)):put(frame+offset,value)
                n.run(0xa09b78,(0x371fc8,),[(R.UC_ARM_REG_R0,0x1a45c70),(R.UC_ARM_REG_R1,holder),
                    (R.UC_ARM_REG_SP,STACK+0x8000),(R.UC_ARM_REG_LR,STOP|1)])
                n.run(0x3725c6,(0x37dd28,),[(R.UC_ARM_REG_R0,holder),
                    (R.UC_ARM_REG_SP,STACK+0x8000),(R.UC_ARM_REG_LR,STOP|1)])
                assert get(lifetime_region[0]+16)==1
                raw_lease.retained_release(n,lease_symbols,next_handle)
                pool_notification.finish(n,'default_category',context=raw_lease.CONTEXT,lock=raw_lease.LOCK)
                assert get(lifetime_region[0]+16)==1 # notifier still has not returned
                pool_notification.return_from_clock(n,context=raw_lease.CONTEXT,lock=raw_lease.LOCK,lease=OWNER+0x1000)
                assert get(lifetime_region[0]+16)==0 and get(lifetime_region[0]+24)==cycle+1
                assert not get(lifetime_region[0]+12)
                rolling.append(dict(handle=next_handle,admitted_serial=cycle+2,original_final_drop_returned=True))
            before_end=ledger_query(0x32544c51,0xffffffff)
            assert before_end[8:11]==(25,24,0xffffffff)
            put(frame+0x66e8,3)
            n.run(0xa09b78,(0x371fc8,),[(R.UC_ARM_REG_R0,0x1a45c70),(R.UC_ARM_REG_R1,holder),
                (R.UC_ARM_REG_SP,STACK+0x8000),(R.UC_ARM_REG_LR,STOP|1)])
            summary=ledger_query(0x32544c51,0xffffffff)
            assert summary[8:14]==(25,24,0x80000019,0,0x32534c43,0) and not summary[6]
            put(0x1209fa0+16,0)
            n.call(0xb1645a,(0x5056e,0x31,out));ordinary=get(out)
            assert not u.reg_read(R.UC_ARM_REG_R0)
            for offset,value in ((0x5adc,ordinary),(0x208,1000),(0x66e8,2),(0x6710,1),(0x6714,1001)):put(frame+offset,value)
            observed_call('precapture_lifetime_capture',(frame,0));observed_call('precapture_lifetime_capture',(frame,1))
            assert not get(lifetime_region[0]+16) and not get(lifetime_region[0]+12)
            u.mem_write(OWNER+0x1000,bytes(0x200));raw_lease.retained_release(n,lease_symbols,ordinary)
            pool_notification.finish(n,'default_category',context=raw_lease.CONTEXT,lock=raw_lease.LOCK)
            pool_notification.return_from_clock(n,context=raw_lease.CONTEXT,lock=raw_lease.LOCK,lease=OWNER+0x1000)
            assert ledger_query(0x32544c51,0xffffffff)[8:14]==summary[8:14]
            report['CP_lifetime_rolling']=dict(cycles=rolling,saved_final_ACK_once=True,foreign_nonce_and_duplicate_ACK_refused=True,
                discarded_only_after_original_notifier_return=True,original_candidate_admission_and_selection_branches=True,
                EOF_is_explicit_native_Frame_input=True,ordinary_OFF_before_and_after_END_unadopted=True,summary_words=list(summary),physical_events_executed=False)
    return report
