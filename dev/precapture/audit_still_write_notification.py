"""Original AP still-write notification fields,consumer key and delegate admission.

The allocator,notification mutex and installed delegate remain boundaries.
Separate post-allocation/post-lock slices do not fabricate their completion.
No camera access,callback registration,event injection or durable-save claim.
"""
import argparse,hashlib,json,struct
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM64,UC_MODE_ARM,UC_HOOK_CODE
from unicorn import arm64_const as R
from elftools.elf.elffile import ELFFile

RAM,STACK,STOP=0x20000000,0x30000000,0x40000000
SOURCE,PAYLOAD,DELEGATE,VTABLE=RAM+0x100,RAM+0x300,RAM+0x400,RAM+0x500
START,ALLOC,LOCK,DISPATCH=0x3573c2c,0x2dafe04,0x3513fe0,0x3573ca4
BOUNDARY=RAM+0x1000
GROUP,SEQUENCE=RAM+0x800,RAM+0xa00


def audit(path):
    raw=path.read_bytes();u=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
    signature=b'void model::sequence_still_record::still_write_finished_proc_i(model::error_code_t, model::media_id_t)'
    assert raw[0x4c5fd00:0x4c5fd00+len(signature)]==signature
    with path.open('rb') as f:
        e=ELFFile(f)
        plt=e.get_section_by_name('.plt');syms=e.get_section_by_name('.dynsym')
        relocations=list(e.get_section_by_name('.rela.plt').iter_relocations())
        for at,name in ((0x165e280,'_ZN3mpr11RecordStillERKNS_18recordStillInParamEPNS_19recordStillOutParamE'),
                        (0x165ece0,'_ZN4sidb6SelectEjjPNS_10recordInfoEb')):
            index=(at-plt['sh_addr']-32)//16
            assert plt['sh_addr']+32+16*index==at
            assert syms.get_symbol(relocations[index]['r_info_sym']).name==name
        for s in e.iter_segments():
            if s['p_type']!='PT_LOAD':continue
            first=s['p_vaddr']&~4095;end=(s['p_vaddr']+s['p_memsz']+4095)&~4095
            u.mem_map(first,end-first)
            if s['p_filesz']:u.mem_write(s['p_vaddr'],s.data())
    for at,size in ((RAM,0x2000),(STACK,0x4000),(STOP,4096)):u.mem_map(at,size)
    stops=set();seen=[];trace=set()
    def code(cpu,at,size,user):
        if at<0x10000000:trace.add(at)
        if at in stops:
            seen.append(dict(address=at,args=[cpu.reg_read(getattr(R,f'UC_ARM64_REG_X{i}')) for i in range(5)]))
            cpu.emu_stop()
    u.hook_add(UC_HOOK_CODE,code)
    def put(at,v):u.mem_write(at,struct.pack('<Q',v))
    def run(at,boundaries=(),registers=()):
        nonlocal stops
        stops={STOP,*boundaries};seen.clear()
        for reg,value in registers:u.reg_write(reg,value)
        u.emu_start(at,0xffffffffffffffff,count=20000)
        assert len(seen)==1 and u.reg_read(R.UC_ARM64_REG_PC)==seen[0]['address']
        return seen[0]
    def reset(count=2,error=0,kind=1):
        u.mem_write(RAM,bytes(0x2000));u.mem_write(STACK,bytes(0x4000))
        src=bytearray(88)
        for at,v in ((4,kind),(8,0x12345678),(12,0x89abcdef),(16,count),(84,error)):
            struct.pack_into('<I',src,at,v)
        src[48]=0x31;src[80]=0x52
        u.mem_write(SOURCE,bytes(src));u.mem_write(PAYLOAD,b'\xa5'*20)
        u.reg_write(R.UC_ARM64_REG_SP,STACK+0x3000);u.reg_write(R.UC_ARM64_REG_LR,STOP)
        u.reg_write(R.UC_ARM64_REG_X0,SOURCE)
        return bytes(src)
    cases=[]
    for count in (0,1,2):
        source=reset(count)
        first=run(START,(ALLOC,LOCK))
        assert first['address']==ALLOC and first['args'][0]==20
        assert bytes(u.mem_read(PAYLOAD,20))==b'\xa5'*20
        # Explicit continuation with an already-owned output allocation.
        # Do not set R0 as an invented allocator return or skip its instructions
        # on a claimed end-to-end call:the selected native slice starts later.
        u.reg_write(R.UC_ARM64_REG_X20,PAYLOAD)
        got=run(0x3573c54,(LOCK,0x36804c8))
        assert got['address']==LOCK
        value=bytes(u.mem_read(PAYLOAD,20));expected=bytearray(b'\xa5'*20)
        struct.pack_into('<3I',expected,0,0x12345678,0x89abcdef,count)
        struct.pack_into('<I',expected,16,0)
        if count:expected[12]=0x31
        if count>1:expected[13]=0x52
        assert value==expected and bytes(u.mem_read(SOURCE,88))==source
        # NO successful notification lock is supplied. This independent
        # post-lock slice only observes the existing single delegate ABI.
        for present in (False,True):
            put(0x9117898,DELEGATE if present else 0)
            put(DELEGATE,VTABLE);put(VTABLE,BOUNDARY)
            got=run(DISPATCH,(BOUNDARY,0x2dafe14))
            assert got['address']==(BOUNDARY if present else 0x2dafe14)
            assert got['args'][0]==(DELEGATE if present else PAYLOAD)
            if present:assert got['args'][1]==PAYLOAD
            assert bytes(u.mem_read(PAYLOAD,20))==value
        cases.append(dict(case='original_payload_and_single_delegate',count=count,
            allocator_entered_but_not_executed=True,explicit_post_allocator_slice=True,
            error0_conversion_instructions_executed=True,payload_hex=value.hex(),
            notification_lock_or_delegate_executed=False,original_source_unchanged=True))
    reset(error=1)
    run(START,(ALLOC,));u.reg_write(R.UC_ARM64_REG_X20,PAYLOAD)
    got=run(0x3573c54,(LOCK,0x36804c8))
    assert got['address']==0x36804c8
    cases.append(dict(case='nonzero_error_reaches_real_error_logger',
        status_not_fabricated=True,delegate_not_called=True))
    for kind in (0,2):
        reset(kind=kind);got=run(START,(ALLOC,LOCK,0x1794224))
        assert got['address']==0x1794224
        cases.append(dict(case='other_notification_kind_not_still_completion',kind=kind,
                          payload_not_allocated=True))
    # This is an independent native consumer slice. Its entry's logger/scope
    # helpers are NOT bypassed on a claimed whole call. The original loads
    # forward payload+0x10 as error and payload+0 as the media argument of
    # sequence_still_record::still_write_finished_proc_i(error,media).
    reset()
    put(0x9117898,DELEGATE)
    slot=bytes(u.mem_read(0x9117898,8))
    for error in (0,1,0xffffffff):
        u.mem_write(PAYLOAD,struct.pack('<5I',7,0x89abcdef,2,0, error))
        got=run(0x34ac274,(0x34a2df8,),(
            (R.UC_ARM64_REG_X20,PAYLOAD),(R.UC_ARM64_REG_X21,SEQUENCE)))
        assert got['address']==0x34a2df8 and got['args'][:3]==[SEQUENCE,error,7]
        cases.append(dict(case='consumer_forwards_error_and_media_at_original_call',
            error=error,media_ID=7,sequence_callback_entered_but_not_executed=True,
            full_consumer_or_delegate_chain_executed=False))
    # Native group record:count followed by12-byte pair/flag records. The
    # matching loop compares BOTH payload words0/1,then marks only matching
    # records. Word1's wider producer meaning and the mapping to a CP RAW
    # lease/generation are still unknown. Never turn this pair into a guessed
    # workflow ticket or a successful physical writer receipt.
    tests=(
        ('exact-pair-no-flags',0,(),((7,11,0,0),),((7,11,1,0),),1,1),
        ('exact-pair-two-clear-flags',2,(0,0),((7,11,0,0),),((7,11,1,0),),1,1),
        ('exact-pair-first-flag-set',2,(1,0),((7,11,0,0),),((7,11,1,1),),1,1),
        ('exact-pair-second-flag-set',2,(0,1),((7,11,0,0),),((7,11,1,1),),1,1),
        ('same-media-different-second-word',2,(0,0),((7,12,0,0),),((7,12,0,0),),0,0),
        ('same-second-word-different-media',2,(0,0),((8,11,0,0),),((8,11,0,0),),0,0),
        ('one-matched-one-pending',1,(0,),((7,11,0,0),(7,12,0,0)),((7,11,1,0),(7,12,0,0)),1,0),
        ('other-record-already-marked',1,(0,),((7,11,0,0),(7,12,1,0)),((7,11,1,0),(7,12,1,0)),1,1),
        ('duplicate-pair-both-marked',1,(0,),((7,11,0,0),(7,11,0,0)),((7,11,1,0),(7,11,1,0)),1,1),
        ('empty-group',0,(),(),(),0,1),
    )
    for name,count,flags,records,expected,matched,all_marked in tests:
        value=bytearray(b'\xa5'*20)
        struct.pack_into('<3I',value,0,7,11,count)
        value[12:12+count]=bytes(flags)
        struct.pack_into('<I',value,16,0)
        u.mem_write(PAYLOAD,bytes(value))
        group=bytearray(struct.pack('<I',len(records)))
        for media,key,mark,flag in records:group.extend(struct.pack('<2I2B2x',media,key,mark,flag))
        u.mem_write(GROUP,bytes(group));put(STACK+0x70,GROUP)
        got=run(0x34ac324,(0x34ac3c0,),(
            (R.UC_ARM64_REG_X29,STACK),(R.UC_ARM64_REG_X20,PAYLOAD),
            (R.UC_ARM64_REG_X24,1),(R.UC_ARM64_REG_X2,1)))
        wanted=bytearray(struct.pack('<I',len(expected)))
        for media,key,mark,flag in expected:wanted.extend(struct.pack('<2I2B2x',media,key,mark,flag))
        assert bytes(u.mem_read(GROUP,len(wanted)))==wanted
        assert u.reg_read(R.UC_ARM64_REG_W3)==matched
        assert u.reg_read(R.UC_ARM64_REG_W4)==all_marked
        assert bytes(u.mem_read(PAYLOAD,20))==bytes(value)
        assert bytes(u.mem_read(0x9117898,8))==slot
        cases.append(dict(case='native_consumer_pair_'+name,
            original_pair_match_instructions_executed=True,payload_count=count,
            any_matched_output=matched,all_records_marked_output=all_marked,
            unused_payload_bytes_remain_poisoned=True,
            existing_delegate_slot_unchanged=True,post_match_services_not_executed=True))
    # Native submit-result unpacking -> native pending-record construction ->
    # original notification producer -> matching loop in ONE synthetic memory
    # composition. The command/service that produced the result is a boundary;
    # its explicit result words are inputs,not a successful invented IO call.
    # The real AP constructs the MPR object tag0x1d BEFORE RecordStill. It is
    # not an API error/status;the later AP wrapper normalizes its own output.
    reset()
    result=STACK+0x90
    got=run(0x357cbd0,(0x357cbec,),(
        (R.UC_ARM64_REG_X29,STACK),(R.UC_ARM64_REG_X20,result),
        (R.UC_ARM64_REG_X25,SOURCE)))
    assert bytes(u.mem_read(result,40))==struct.pack('<I',0x1d)+bytes(36)
    assert got['args'][:2]==[SOURCE,result]
    cases.append(dict(case='original_RecordStill_output_tag_initialization',
        native_type_tag=0x1d,original_API_not_executed=True))
    for count in (1,2,3,4):
        reset()
        result=STACK+0x90;output=RAM+0xc00;native_group=STACK+0xc8
        pairs=[(7+i,0xabc001+i) for i in range(count)]
        words=[0x1d,count]
        for media,key in pairs:words.extend((media,key))
        u.mem_write(result,struct.pack('<'+'I'*len(words),*words))
        u.mem_write(output,b'\xa5'*40)
        got=run(0x357cbf0,(0x357cd34,),(
            (R.UC_ARM64_REG_X29,STACK),(R.UC_ARM64_REG_X20,result),
            (R.UC_ARM64_REG_X23,output)))
        receipt=bytes(u.mem_read(output,40))
        assert struct.unpack_from('<I',receipt,4)[0]==count
        for i,(media,key) in enumerate(pairs):
            assert struct.unpack_from('<I',receipt,8+4*i)[0]==media
            assert struct.unpack_from('<I',receipt,24+4*i)[0]==key
        # The later producer checks result status==0 before this slice. Keep
        # it explicit here;do not treat copied padding as a successful status.
        receipt=struct.pack('<I',0)+receipt[4:]
        u.mem_write(STACK+0x70,receipt)
        u.mem_write(native_group,b'\xa5'*52)
        u.mem_write(SEQUENCE,bytes(0x1000))
        # Force no matching media branch only via a declared synthetic native
        # baseline;no API/logger/counter result is supplied.
        for at,media in ((0xe50,100),(0xec0,101),(0xf30,102)):
            u.mem_write(SEQUENCE+at,struct.pack('<I',media))
        got=run(0x34acef0,(0x34acfe8,),(
            (R.UC_ARM64_REG_X29,STACK),(R.UC_ARM64_REG_X19,SEQUENCE),
            (R.UC_ARM64_REG_X21,native_group),(R.UC_ARM64_REG_X23,STACK+0x70)))
        expected=struct.pack('<I',count)+b''.join(struct.pack('<2I2B2x',a,b,0,0) for a,b in pairs)
        # Native record padding is untouched;test only the10 bytes it owns.
        assert bytes(u.mem_read(native_group,4))==expected[:4]
        for i in range(count):
            assert bytes(u.mem_read(native_group+4+12*i,10))==expected[4+12*i:14+12*i]
        for index,(media,key) in enumerate(pairs):
            source=bytearray(88)
            for off,value in ((4,1),(8,media),(12,key),(16,0),(84,0)):
                struct.pack_into('<I',source,off,value)
            u.mem_write(SOURCE,bytes(source));u.mem_write(PAYLOAD,b'\xa5'*20)
            run(START,(ALLOC,),((R.UC_ARM64_REG_X0,SOURCE),))
            u.reg_write(R.UC_ARM64_REG_X20,PAYLOAD)
            run(0x3573c54,(LOCK,))
            put(STACK+0x70,native_group)
            run(0x34ac324,(0x34ac3c0,),(
                (R.UC_ARM64_REG_X29,STACK),(R.UC_ARM64_REG_X20,PAYLOAD),
                (R.UC_ARM64_REG_X24,1),(R.UC_ARM64_REG_X2,1)))
            assert u.reg_read(R.UC_ARM64_REG_W3)==1
            assert u.reg_read(R.UC_ARM64_REG_W4)==int(index==count-1)
            for j in range(count):
                assert u.mem_read(native_group+4+12*j+8,1)[0]==int(j<=index)
        cases.append(dict(case='native_submit_result_to_group_to_notification_match',
            records=count,one_synthetic_memory_composition=True,
            media_and_second_word_preserved_through_native_instructions=True,
            native_submit_service_or_existing_delegate_executed=False,
            real_RAW_handle_or_durable_media_proven=False))
    return dict(schema='OFFLINE_ORIGINAL_AP_STILL_WRITE_NOTIFICATION/1',camera_io=False,
        source_sha256=hashlib.sha256(raw).hexdigest(),cases=cases,
        payload_bytes=20,opaque_input_words_preserved=True,
        delegate_slot='0x9117898',registration_is_single_slot=True,
        existing_delegate_must_not_be_replaced=True,
        original_error0_conversion_executed=True,
        consumer_key=dict(word0='native media argument',word1='native submit-result second word',
            both_words_compared=True,CP_RAW_lease_or_generation_mapping_proven=False),
        native_submission_API='mpr::RecordStill',native_pair_query_API='sidb::Select',
        source_spans={hex(at):dict(bytes=n,sha256=hashlib.sha256(raw[at:at+n]).hexdigest())
            for at,n in ((START,0xd8),(0x34ac274,0x14),(0x34ac324,0x9c),
                         (0x357cbd0,0x1c),(0x357cbf0,0x3c),(0x34acef0,0x100),
                         (0x34a2df8,0x468),(0x4c5fd00,len(signature)))},
        native_frame_lease_or_generation_identity_proven=False,
        matched_precapture_save_or_SD_durability_proven=False,
        executed_instruction_count=len(trace),
        limits=['Full notification entry stops before allocator;subsequent slices are explicitly independent',
            'Payload words are raw fields;their per-frame identity meaning remains unqualified',
            'Mutex,registration,installed callback and writer never execute',
            'Consumer key matching is an independent slice with synthetic group/payload inputs',
            'Only native flag counts0..2 are exercised;the producer count bound remains unqualified',
            'A callback or no remaining writes cannot alone resolve a particular retained lease'])


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ap',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();d=audit(a.ap)
    with a.output.open('x',encoding='utf-8') as f:json.dump(d,f,indent=2)
    print(len(d['cases']),'original writer-notification field/dispatch cases;no registered callback or camera IO')


if __name__=='__main__':main()
