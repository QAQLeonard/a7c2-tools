"""S1 event observations and native object restoration, distinct from capture."""
import struct,uuid


def decode_s1_events(raw,*,nonce,owner,boot,feature_owner,feature_nonce,closed=None):
    if len(raw)!=7608:raise ValueError('Incomplete S1 reader report')
    magic,abi,size,actual,pid,bootraw,phase,step,error,finished,calls,uploaded,chunks,readback=struct.unpack_from('<8sIIQq40sIIiI4I',raw)
    if (magic,abi,size,actual)!=(b'CPS1RD01',1,7608,nonce) or pid<=0:raise ValueError('S1 reader identity differs')
    actual_boot=bootraw[:36].decode('ascii')
    if str(uuid.UUID(actual_boot))!=actual_boot or actual_boot!=boot or bootraw[36:]!=b'\n\0\0\0':raise ValueError('S1 boot changed')
    if phase!=3 or finished!=1 or uploaded or chunks or readback:raise ValueError('S1 reader not completed')
    stages=[]
    for i in range(3):
        words=struct.unpack_from('<28I',raw,104+i*112);stages.append(words)
    initial,detached,summary=[w[8:24] for w in stages];count=summary[8]
    if count>64 or step!=count+2 or calls!=count+3:raise ValueError('S1 event extent differs')
    if initial[6:8]!=(1,2) or initial[9]!=3 or initial[8]>count:raise ValueError('Initial S1 binding differs')
    for r in (detached,summary):
        if r[6:8]!=(1,3) or r[8]!=count or r[9]:raise ValueError('Original S1 objects not restored')
    if error!=(-summary[10] if summary[10] else 0):raise ValueError('Logging status differs')
    result=dict(AP_boot_id=actual_boot,AP_pid=pid,records=count,forwarded=summary[11],logging_fault=summary[10],
                original_S1_objects_restored=True,callback_code_retained=True,CP_code_uploaded=False,
                capture_control_enabled=False,CP_final_RAW_return_verified=False,events=[])
    for i in range(count+3):
        words=struct.unpack_from('<28I',raw,104+i*112);q,r=words[:8],words[8:24]
        operation=(3,2,3)[i] if i<3 else 4;index=i-3 if i>=3 else 0;context=owner+i+1
        if q!=(0x41720005,context,0x31444c4d,36,feature_owner,feature_nonce,operation,index):raise ValueError('S1 request differs')
        if r[:5]!=(0x41720001,context,0x32444c4d,2,0) or words[24:]!=(36,1,1,1):raise ValueError('S1 reply differs')
        if i>=3:
            if r[6]!=index+1 or r[7]>1 or r[14]!=1:raise ValueError('Unreturned S1 event')
            status=r[13] if r[13]<0x80000000 else r[13]-0x100000000
            result['events'].append(dict(serial=r[6],message_class=r[7],command=r[8],first=r[9],second=r[10],
                origin=r[11],bytes=r[12],native_result=status,native_returned=True))
    close=dict(observed=closed is not None,complete=False,io_flags=None)
    if closed is not None:
        if len(closed)!=32:raise ValueError('Incomplete S1 close report')
        cm,cn,cs,cb,flags=struct.unpack('<8sQqII',closed)
        if (cm,cn,cs,cb)!=(b'MDONE002',nonce,error,7608) or flags&~3:raise ValueError('S1 close identity differs')
        close.update(complete=not flags,io_flags=flags)
    result['AP_report_close']=close;return result
