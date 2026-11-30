"""Decode passive AP observations without treating them as CP frame release."""
import struct,uuid


def decode_passive(raw, *, nonce):
    if len(raw) not in (1224,1232,1808):raise ValueError('Incomplete passive report')
    magic,abi,size,actual,pid,boot=struct.unpack_from('<8sIIQq40s',raw)
    expected=(b'PCOBS003',3,1808,nonce) if len(raw)==1808 else (b'PCOBS002',2,1232,nonce) if len(raw)==1232 else (b'PCOBS001',1,1224,nonce)
    if (magic,abi,size,actual)!=expected or pid<=0:
        raise ValueError('Passive report identity differs')
    if boot[36:]!=b'\n\0\0\0':raise ValueError('Incomplete AP boot identity')
    boot=boot[:36].decode('ascii')
    if str(uuid.UUID(boot))!=boot:raise ValueError('Invalid AP boot identity')
    phase,step,error,flags=struct.unpack_from('<IIiI',raw,72)
    records,finished,inflight,logging_error=struct.unpack_from('<4I',raw,112)
    view=struct.unpack_from('<8IQ8I',raw,128)
    if view[4]>8 or flags&~3 or phase not in (1,2,3,4):raise ValueError('Passive report state differs')
    result=dict(AP_boot_id=boot,AP_pid=pid,phase=phase,step=step,error=error,
                installed_callback_mask=flags,records_forwarded=records,finished_forwarded=finished,
                inflight=inflight,logging_error=logging_error,trace_fault=view[1],
                finished_events=view[5],unmatched=view[6],records=[],
                callback_code_retained=True,close_receipt_observed=False,
                CP_final_reference_verified=False,precapture_verified=False)
    if abi>=2:result['rejected_raw']=struct.unpack_from('<Q',raw,1224)[0]
    if abi>=3:
        result['area_identities']=[]
        for i in range(8):
            ticket,ready,a,b,*keys=struct.unpack_from('<II2Q12I',raw,1232+i*72)
            if ready:
                result['area_identities'].append(dict(ticket=ticket,RawInfo=[a,b],
                    offsets=[0,0x90,0x110,0x130,0xa0,0x120],area_keys=[keys[:6],keys[6:]]))
    for i in range(view[4]):
        row=struct.unpack_from('<32I',raw,200+i*128)
        if row[4]>4:raise ValueError('Invalid file key count')
        result['records'].append(dict(ticket=row[0],raw_count=row[1],raw_keys=list(row[2:4]),
            RawInfo=list(struct.unpack_from('<2Q',raw,200+i*128+32)),
            files=[dict(media=row[12+2*j],record=row[13+2*j]) for j in range(row[4])],
            file_ack_mask=row[5],error=row[6],native_returned=row[7],
            all_file_keys_acknowledged=bool(row[4] and row[5]==(1<<row[4])-1 and not row[6]),
            cp_final_mask=row[28],complete=row[29]))
    return result
