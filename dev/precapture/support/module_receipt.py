"""Decode completed module-load/data-lease evidence, separate from AP close I/O."""
import struct,uuid
OPS=(0,4,1,2,3,16,16,17,19,20,18,20,21,19,20,16,21,0)
def decode_module_batch(raw,*,nonce,owner,installation_boot,payload,closed=None,feature=None,feature_owner=None,feature_nonce=None,feature_mask=3,feature_kind='s1'):
    extended=feature is not None;report_bytes=2904 if extended else 2120
    if len(raw)!=report_bytes:raise ValueError('Incomplete module report; retain caller')
    magic,abi,size,actual,pid,boot,phase,step,error,finished,calls,uploaded,chunks,readback=struct.unpack_from('<8sIIQq40sIIiI4I',raw)
    expected=(b'CPMODL03',3,2904,nonce) if extended else (b'CPMODL02',2,2120,nonce)
    if (magic,abi,size,actual)!=expected or pid<=0:raise ValueError('Module report identity differs')
    boot_id=boot[:36].decode('ascii')
    if str(uuid.UUID(boot_id))!=boot_id or boot[36:]!=b'\n\0\0\0' or boot_id==installation_boot:raise ValueError('New boot required')
    if (phase,step,error,finished)!=(3,24 if extended else 17,0,1):raise ValueError('Module batch not completed; retain context')
    core_chunks=(len(payload)+7)//8;feature_chunks=(len(feature)+7)//8 if extended else 0
    total_bytes=len(payload)+(len(feature) if extended else 0);total_chunks=core_chunks+feature_chunks
    if (uploaded,readback,chunks,calls)!=(total_bytes,total_bytes,total_chunks,total_chunks+(23 if extended else 17)):raise ValueError('Incomplete code transfer')
    requests=[];replies=[]
    operations=(*OPS,22,32,33,34,36,36,0) if extended else OPS
    for i,op in enumerate(operations):
        words=struct.unpack_from('<28I',raw,104+i*112);q=words[:8];r=words[8:24]
        context=owner+(i+1 if i<3 else core_chunks+3 if i==3 else core_chunks+i if i<20 else total_chunks+i-1)
        if q[:4]!=(0x41720005,context,0x31444c4d,op) or words[24:]!=(op,1,1,1):raise ValueError('Command or acknowledgement differs')
        status=0xfffffff0 if i==9 else 0
        if r[:5]!=(0x41720001,context,0x32444c4d,2,status):raise ValueError('Native result differs')
        requests.append(q);replies.append(r)
    if replies[0][5] or replies[1][5] or replies[1][14]!=1:raise ValueError('Initial/probe state differs')
    code,data=replies[2][7:9];pages=(len(payload)+4095)&~4095
    if not code or code&4095 or not data:raise ValueError('Allocated core extents invalid')
    for i in (2,3,4,17):
        r=replies[i]
        if r[5]!=(1 if i<4 else 4) or r[6:10]!=(owner,code,data,len(payload)) or r[11]!=pages or r[15]:raise ValueError('Core publication differs')
    if requests[2][4]!=owner or replies[2][10] or replies[3][10]!=len(payload) or replies[4][10]!=len(payload):raise ValueError('Upload/publication incomplete')
    offset=(core_chunks-1)*8
    if requests[3][4:6]!=(owner,offset) or struct.pack('<2I',*replies[3][12:14])[:len(payload)-offset]!=payload[offset:]:raise ValueError('Last upload readback differs')
    a=replies[5][6:10];b=replies[6][6:10];last=replies[15][6:10]
    if a[2:]!=(11,71) or b[2:]!=(22,72) or last[2:]!=(11,73):raise ValueError('Feature owners differ')
    for i,size in ((5,65536),(6,16384),(15,65536),(16,65536)):
        r=replies[i]
        if not r[10] or r[10]&4095 or r[11]!=size or r[14]!=2:raise ValueError('Feature lease extent differs')
    if replies[5][10]+65536>replies[6][10] and replies[6][10]+16384>replies[5][10]:raise ValueError('Independent regions overlap')
    for i in (7,8,9,10,11):
        if requests[i][4:]!=a:raise ValueError('First feature token differs')
    for i in (12,13,14):
        if requests[i][4:]!=b:raise ValueError('Second feature token differs')
    if requests[16][4:]!=last or replies[16][6:10]!=last or replies[16][10]!=replies[15][10]:raise ValueError('Final held lease differs')
    if replies[7][12]!=1 or replies[8][12:14]!=(1,1) or replies[10][12:14]!=(0,1):raise ValueError('Reference draining differs')
    for i in (11,14):
        if replies[i][10] or replies[i][14]!=4 or not replies[i][15]:raise ValueError('Native release acknowledgement absent')
    if replies[12][10]!=replies[6][10] or replies[12][14]!=2:raise ValueError('Other feature changed after release')
    close_state=dict(observed=closed is not None,io_flags=None,complete=False)
    if closed is not None:
        if len(closed)!=32:raise ValueError('Incomplete close record')
        cm,cn,cs,cb,flags=struct.unpack('<8sQqII',closed)
        if (cm,cn,cs,cb)!=(b'MDONE002',nonce,0,report_bytes) or flags&~3:raise ValueError('Close identity differs')
        close_state.update(io_flags=flags,complete=not flags)
    result=dict(AP_boot_id=boot_id,AP_pid=pid,native_cross_core_probe_returned=True,all_code_bytes_read_back=readback,
        core=dict(code_base=code,code_bytes=len(payload),code_page_bytes=pages,state_base=data,physical_base=replies[4][12],
            original_data_attributes=replies[4][13],code_attributes=replies[4][13]|3,DACR=replies[4][14],entry_executed=True),
        native_data_release_acknowledgements=2,referenced_release_refused=True,
        held_data=dict(index=last[0],generation=last[1],owner=last[2],nonce=last[3],base=replies[16][10],bytes=65536),
        AP_report_close=close_state,IPC_calls=calls,precapture_or_card_write_verified=False)
    if extended:
        if not feature_owner or not feature_nonce:raise ValueError('Feature ownership required')
        if replies[18][6]!=2 or replies[18][7]>4096 or not replies[18][9]:raise ValueError('Core feature support absent')
        initial,upload,ready=replies[19:22];identity=(feature_owner,feature_nonce)
        if initial[6:9]!=(*identity,2) or upload[6:9]!=(*identity,2) or ready[6:9]!=(*identity,4):raise ValueError('Feature lifecycle differs')
        feature_code,feature_state=initial[9],initial[12]
        if not feature_code or feature_code&4095 or not feature_state or feature_code==feature_state:raise ValueError('Feature regions differ')
        if requests[19][4:]!=(*identity,len(feature),4096):raise ValueError('Feature allocation request differs')
        if any(r[9]!=feature_code or r[10]!=len(feature) for r in (initial,upload,ready)):raise ValueError('Feature code identity differs')
        if ready[11]!=len(feature) or ready[12]!=feature_state or ready[13]!=4096 or ready[14] or ready[15]:raise ValueError('Feature not initialized')
        offset=(feature_chunks-1)*8
        if requests[20][4:6]!=(feature_owner,offset) or upload[11]!=len(feature) or struct.pack('<2I',*upload[12:14])[:len(feature)-offset]!=feature[offset:]:raise ValueError('Feature upload readback differs')
        if requests[21][4:6]!=identity or any(x&3 or x>=len(feature) for x in requests[21][6:8]):raise ValueError('Feature exports differ')
        for index,operation in ((22,1),(23,3)):
            if requests[index][4:]!=(*identity,operation,0) or replies[index][6:8]!=(1,2) or replies[index][9]!=feature_mask or replies[index][10]:raise ValueError('Native feature registration not acknowledged')
        result['passive_'+feature_kind+'_feature']=dict(owner=feature_owner,nonce=feature_nonce,code_base=feature_code,
            code_bytes=len(feature),state_base=feature_state,state_bytes=4096,init_returned=True,
            registered_classes=2 if feature_kind=='s1' else None,callback_mask=feature_mask,events_observed_at_load=replies[23][8],
            capture_control_enabled=False,physical_button_events_verified=False)
    return result
