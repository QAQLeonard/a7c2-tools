"""Default-OFF controller load and native object registration cycle."""
import struct,uuid

def decode_control_load(raw,*,nonce,owner,boot,feature_owner,feature_nonce,feature,metadata):
    if len(raw)!=3240:raise ValueError('Incomplete control-module receipt')
    values=struct.unpack_from('<8sIIQq40sIIiI4I',raw)
    magic,abi,size,actual,pid,bootraw,phase,step,error,finished,calls,uploaded,chunks,readback=values
    if (magic,abi,size,actual)!=(b'CPCTRL01',1,3240,nonce) or pid<=0:raise ValueError('Control receipt identity differs')
    actual_boot=bootraw[:36].decode('ascii')
    if actual_boot!=boot or str(uuid.UUID(actual_boot))!=boot or bootraw[36:]!=b'\n\0\0\0':raise ValueError('Control module boot changed')
    fragments=(len(feature)+7)//8
    if (phase,step,error,finished,calls,uploaded,chunks,readback)!=(3,27,0,1,fragments+9,len(feature),fragments,len(feature)):
        raise ValueError('Control module load/cycle incomplete')
    if any(raw[104:104+18*112]):raise ValueError('Unexpected core reload/data operations')
    operations=(22,32,33,34,36,36,36,36,36,0);requests=[];replies=[]
    for index,operation in enumerate(operations,18):
        words=struct.unpack_from('<28I',raw,104+index*112);q,r=words[:8],words[8:24]
        context=owner+(index-17 if index<20 else fragments+index-18)
        if q[:4]!=(0x41720005,context,0x31444c4d,operation) or r[:5]!=(0x41720001,context,0x32444c4d,2,0) or words[24:]!=(operation,1,1,1):
            raise ValueError('Control operation acknowledgement differs')
        requests.append(q);replies.append(r)
    begin,upload,ready=replies[1:4];identity=feature_owner,feature_nonce
    if requests[1][4:]!=(*identity,len(feature),4096):raise ValueError('Control reservation differs')
    for r,stage in ((begin,2),(upload,2),(ready,4)):
        if r[6:9]!=(*identity,stage) or r[9]!=begin[9] or r[10]!=len(feature):raise ValueError('Control ownership differs')
    if not begin[9] or begin[9]&4095 or not begin[12] or begin[12]==begin[9]:raise ValueError('Control allocation differs')
    if ready[12:16]!=(begin[12],4096,0,0):raise ValueError('Control initialization incomplete')
    if requests[3][4:]!=(*identity,metadata['exports'][metadata['initialize_export']],metadata['exports'][metadata['request_export']]):
        raise ValueError('Control entry offsets differ')
    patched=bytearray(feature);struct.pack_into('<I',patched,metadata['state_binding']['offset'],begin[12])
    offset=(fragments-1)*8
    if requests[2][4:6]!=(feature_owner,offset) or upload[11]!=len(feature) or struct.pack('<2I',*upload[12:14])[:len(feature)-offset]!=patched[offset:]:
        raise ValueError('Control upload readback differs')
    for index,(operation,argument,mask) in enumerate(((0,0,0),(3,1,7),(0,0,7),(3,0,0),(0,0,0)),4):
        if requests[index][4:]!=(*identity,operation,argument):raise ValueError('Control cycle command differs')
        if replies[index][6:16]!=(1,0,1,500,0,0,0,0,0,mask):raise ValueError('Control did not remain OFF or registration was not restored')
    if replies[9][5]!=4:raise ValueError('Runtime core stopped')
    return dict(AP_boot_id=boot,AP_pid=pid,core_reloaded=False,IPC_calls=calls,upload_readback_bytes=readback,
        controller=dict(owner=feature_owner,nonce=feature_nonce,code_base=begin[9],code_bytes=len(feature),
            state_base=begin[12],state_bytes=4096,initialized=True,enabled=False,generation=0),
        original_S1_and_replay_objects_registered=True,original_objects_restored=True,
        control_packets_started=0,physical_precapture_verified=False)
