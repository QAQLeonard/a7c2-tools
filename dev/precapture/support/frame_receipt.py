"""Typed passive Frame/resource observations; no inferred capture success."""
import struct,uuid


def decode_frame_events(raw,*,nonce,owner,boot,feature_owner,feature_nonce,closed=None,callback_mask=0x103ff):
    if len(raw) not in (7608,8168):raise ValueError('Incomplete Frame reader report')
    diagnostics=len(raw)==8168
    magic,abi,size,actual,pid,bootraw,phase,step,error,finished,calls,uploaded,chunks,readback=struct.unpack_from('<8sIIQq40sIIiI4I',raw)
    expected=(b'CPFRRD02',2,8168,nonce) if diagnostics else (b'CPFRRD01',1,7608,nonce)
    if (magic,abi,size,actual)!=expected or pid<=0:raise ValueError('Frame report identity differs')
    actual_boot=bootraw[:36].decode('ascii')
    if str(uuid.UUID(actual_boot))!=actual_boot or actual_boot!=boot or bootraw[36:]!=b'\n\0\0\0':raise ValueError('Frame observer boot changed')
    if (phase,finished,uploaded,chunks,readback)!=(3,1,0,0,0):raise ValueError('Frame reader not completed')
    headers=[]
    for i in range(3):headers.append(struct.unpack_from('<28I',raw,104+i*112)[8:24])
    initial,detached,summary=headers;count=summary[8]
    if count>32 or step!=(71 if diagnostics else 2+2*count) or calls!=3+2*count+(5 if diagnostics else 0):raise ValueError('Frame row extent differs')
    if initial[6:8]!=(1,2) or initial[9]!=callback_mask or initial[8]>count:raise ValueError('Initial Frame callbacks differ')
    restored=initial[13]==0
    for r in (detached,summary):
        if r[6:8]!=(1,3 if restored else 2) or r[8]!=count or r[9]!=(0 if restored else callback_mask):raise ValueError('Frame callback state differs')
    if error!=(-summary[10] if summary[10] else 0):raise ValueError('Frame logging status differs')
    parts=[]
    for i in range(3+2*count):
        words=struct.unpack_from('<28I',raw,104+i*112);q,r=words[:8],words[8:24];context=owner+i+1
        operation=(3,2 if restored else 3,3)[i] if i<3 else 4;index=i-3 if i>=3 else 0
        if q!=(0x41720005,context,0x31444c4d,36,feature_owner,feature_nonce,operation,index):raise ValueError('Frame request differs')
        if r[:5]!=(0x41720001,context,0x32444c4d,2,0) or words[24:]!=(36,1,1,1):raise ValueError('Frame acknowledgement differs')
        if i>=3:
            if r[6]!=index//2+1 or r[7]!=index%2:raise ValueError('Frame row part differs')
            parts.append(r[8:16])
    rows=[]
    for i in range(count):
        row=parts[2*i]+parts[2*i+1]
        status=row[12] if row[12]<0x80000000 else row[12]-0x100000000
        complete=row[13]==2 and not(row[14]&65535) and bool(row[11]) and row[15]&3==3
        rows.append(dict(serial=row[0],frame=row[1],frame_counter=row[2],handle=row[3],kind=row[4],sequence=row[5],
            Frame_drop_returns=row[6],resource_service_returns=row[7]&65535,initial_owners_pins=row[8]&65535,last_owners_pins=row[9],
            last_type=row[10]&65535,Frame_drop_returned=bool(row[11]),Frame_native_result=status,
            final_source=row[13],error=row[14]&65535,native_success_reply_observed=bool(row[15]&1),
            final_Frame_drop_returned=bool(row[15]&2),metadata_zero_after_Frame_drop=bool(row[15]&4),
            native_reply_present=bool(row[15]&256),native_reply_tag=row[8]>>16,native_reply_key16=row[7]>>16,
            native_reply_status16=row[15]>>16,native_reply_resource_status16=row[10]>>16,native_reply_echo16=row[14]>>16,
            terminal=complete))
    close=dict(observed=closed is not None,complete=False,io_flags=None)
    if closed is not None:
        if len(closed)!=32:raise ValueError('Incomplete Frame close report')
        cm,cn,cs,cb,flags=struct.unpack('<8sQqII',closed)
        if (cm,cn,cs,cb)!=(b'MDONE002',nonce,error,len(raw)) or flags&~3:raise ValueError('Frame close identity differs')
        close.update(complete=not flags,io_flags=flags)
    diagnostic_report={}
    if diagnostics:
        words=[]
        for page in range(5):
            values=struct.unpack_from('<28I',raw,104+(67+page)*112);q,r=values[:8],values[8:24]
            context=owner+4+2*count+page
            if q!=(0x41720005,context,0x31444c4d,36,feature_owner,feature_nonce,5,page) or r[:5]!=(0x41720001,context,0x32444c4d,2,0) or values[24:]!=(36,1,1,1):raise ValueError('Frame diagnostics acknowledgement differs')
            words.extend(r[6:16])
        diagnostic_report=dict(rejected_phase_or_holder=words[0],rejected_empty_Frame=words[1],rejected_vtable=words[2],
            rejected_resource_snapshot=words[3],rejected_zero_owners=words[4],accepted_attempts=words[5],
            stage_entries=words[8:18],stage_returns=words[18:28],last_holder=words[28],last_Frame=words[29],
            last_vtable=words[30],last_holder_phase=words[31],last_holder_status=words[32],last_RAW_handle=words[33],
            last_frame_counter=words[34],last_snapshot_valid=words[35],last_kind=words[36],last_sequence=words[37],
            last_owners_pins=words[38],last_type=words[39],last_descriptor_RAW_key=words[40],last_notice_identity=words[41],
            last_frame_subindex=words[42],last_primary_format=words[43],last_secondary_format=words[44],
            last_stage_index=words[45],last_stage_result=words[46],last_fields_are_diagnostics_not_terminal_evidence=True)
    return dict(AP_boot_id=actual_boot,AP_pid=pid,records=rows,logging_fault=summary[10],stage_calls_forwarded=summary[11],diagnostics=diagnostic_report,
        summary_terminal_at_query=summary[12],summary_unresolved_at_query=summary[13],
        global_callbacks_restored=restored,observing_pending_returns=not restored,per_Frame_callback_code_retained=True,AP_report_close=close,
        capture_control_enabled=False,precapture_verified=False)
