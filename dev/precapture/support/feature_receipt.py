"""Existing-core feature publication, distinct from real image completion."""
import struct,uuid


def decode_feature_load(raw,*,nonce,owner,boot,feature_owner,feature_nonce,feature,metadata,closed=None):
    if len(raw)!=2904:raise ValueError('Incomplete feature report')
    values=struct.unpack_from('<8sIIQq40sIIiI4I',raw)
    magic,abi,size,actual,pid,bootraw,phase,step,error,finished,calls,uploaded,chunks,readback=values
    if (magic,abi,size,actual)!=(b'CPFTLD01',1,2904,nonce) or pid<=0:raise ValueError('Feature report identity differs')
    actual_boot=bootraw[:36].decode('ascii')
    if str(uuid.UUID(actual_boot))!=actual_boot or actual_boot!=boot or bootraw[36:]!=b'\n\0\0\0':raise ValueError('Core boot changed')
    expected_chunks=(len(feature)+7)//8
    if (phase,step,error,finished,calls,uploaded,chunks,readback)!=(3,24,0,1,expected_chunks+6,len(feature),expected_chunks,len(feature)):raise ValueError('Feature publication incomplete')
    if any(raw[104:104+18*112]):raise ValueError('Unexpected core reload or data operations')
    requests=[];replies=[]
    for i,operation in zip(range(18,25),(22,32,33,34,36,36,0)):
        words=struct.unpack_from('<28I',raw,104+i*112);q,r=words[:8],words[8:24]
        context=owner+(i-17 if i<20 else expected_chunks+i-18)
        if q[:4]!=(0x41720005,context,0x31444c4d,operation) or r[:5]!=(0x41720001,context,0x32444c4d,2,0) or words[24:]!=(operation,1,1,1):raise ValueError('Feature operation acknowledgement differs')
        requests.append(q);replies.append(r)
    if requests[0][4:]!=(0,0,0,0) or replies[0][6]!=2 or replies[0][7]>4096:raise ValueError('Existing core not qualified')
    identity=(feature_owner,feature_nonce);begin,upload,ready=replies[1:4]
    if requests[1][4:]!=(*identity,len(feature),metadata['state_bytes']):raise ValueError('Feature reservation differs')
    for r,phase in ((begin,2),(upload,2),(ready,4)):
        if r[6:9]!=(*identity,phase) or r[9]!=begin[9] or r[10]!=len(feature):raise ValueError('Feature identity differs')
    if not begin[9] or begin[9]&4095 or not begin[12] or begin[9]==begin[12]:raise ValueError('Feature allocation differs')
    if ready[12]!=begin[12] or ready[13]!=metadata['state_bytes'] or ready[14] or ready[15]:raise ValueError('Feature init did not finish')
    offset=(expected_chunks-1)*8;patched=bytearray(feature)
    if metadata.get('state_binding'):
        binding=metadata['state_binding']['offset'];struct.pack_into('<I',patched,binding,begin[12])
    if requests[2][4:6]!=(feature_owner,offset) or upload[11]!=len(feature) or struct.pack('<2I',*upload[12:14])[:len(feature)-offset]!=patched[offset:]:raise ValueError('Feature fragment readback differs')
    init=metadata['exports'][metadata['initialize_export']];request=metadata['exports'][metadata['request_export']]
    if requests[3][4:]!=(*identity,init,request):raise ValueError('Feature entry differs')
    for i,operation in ((4,1),(5,3)):
        if requests[i][4:]!=(*identity,operation,0) or replies[i][6:8]!=(1,2) or replies[i][9]!=metadata['callback_mask'] or replies[i][10]:raise ValueError('Native callback registration not acknowledged')
    if requests[6][4:]!=(0,0,0,0) or replies[6][5]!=4:raise ValueError('Core stopped after publication')
    close=dict(observed=closed is not None,complete=False,io_flags=None)
    if closed is not None:
        if len(closed)!=32:raise ValueError('Incomplete feature close report')
        cm,cn,cs,cb,flags=struct.unpack('<8sQqII',closed)
        if (cm,cn,cs,cb)!=(b'MDONE002',nonce,0,2904) or flags&~3:raise ValueError('Feature close identity differs')
        close.update(complete=not flags,io_flags=flags)
    return dict(AP_boot_id=actual_boot,AP_pid=pid,existing_core_reloaded=False,
        feature=dict(owner=feature_owner,nonce=feature_nonce,code_base=begin[9],code_bytes=len(feature),state_base=begin[12],
            state_bytes=metadata['state_bytes'],callback_mask=metadata['callback_mask'],initialized=True,
            observations_at_load=replies[5][8],active_mask=metadata['callback_mask'],kind='frame'),
        actual_upload_readback_bytes=readback,IPC_calls=calls,AP_report_close=close,
        capture_control_enabled=False,final_RAW_return_verified=False)
