"""Full default-OFF core/controller publication, without repeated data tests."""
import struct,uuid

def decode_control_ready(raw,*,nonce,owner,old_boot,core,controller,metadata):
    if len(raw)!=3688:raise ValueError('Incomplete runtime publication report')
    values=struct.unpack_from('<8sIIQq40sIIiI4I',raw)
    magic,abi,size,actual,pid,bootraw,phase,step,error,finished,calls,uploaded,chunks,readback=values
    if (magic,abi,size,actual)!=(b'CPFULL01',1,3688,nonce) or pid<=0:raise ValueError('Runtime report identity differs')
    boot=bootraw[:36].decode('ascii')
    if boot==old_boot or str(uuid.UUID(boot))!=boot or bootraw[36:]!=b'\n\0\0\0':raise ValueError('Runtime requires a new boot')
    core_chunks=(len(core)+7)//8;feature_chunks=(len(controller)+7)//8;total=core_chunks+feature_chunks
    if (phase,step,error,finished,calls,uploaded,chunks,readback)!=(3,31,0,1,total+18,len(core)+len(controller),total,len(core)+len(controller)):
        raise ValueError('Runtime publication batch incomplete')
    if any(raw[104+5*112:104+17*112]):raise ValueError('Unexpected repeated test-data cycle')
    stages=(0,1,2,3,4,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31)
    operations=(0,4,1,2,3,0,22,32,33,34,36,36,36,37,37,37,37,36,36,0)
    requests={};replies={};count=0
    for index,operation in zip(stages,operations):
        count+=core_chunks if index==3 else feature_chunks if index==20 else 1
        words=struct.unpack_from('<28I',raw,104+index*112);q,r=words[:8],words[8:24];context=owner+count
        if q[:4]!=(0x41720005,context,0x31444c4d,operation) or r[:5]!=(0x41720001,context,0x32444c4d,2,0) or words[24:]!=(operation,1,1,1):
            raise ValueError('Runtime operation acknowledgement differs')
        requests[index]=q;replies[index]=r
    if replies[0][5] or replies[1][14]!=1:raise ValueError('New core/probe state differs')
    code,state=replies[2][7:9]
    if not code or code&4095 or not state:raise ValueError('Core allocation differs')
    for index in (2,3,4,17,31):
        r=replies[index]
        if r[5]!=(1 if index<4 else 4) or r[6:10]!=(owner,code,state,len(core)):raise ValueError('Core identity differs')
    if replies[4][10]!=len(core) or replies[4][14]!=0x55555555:raise ValueError('Core initialization/protection incomplete')
    fo,fn=owner+1,owner+2;begin=replies[19]
    state_bytes=metadata['state_bytes']
    if begin[6:9]!=(fo,fn,2) or requests[19][4:]!=(fo,fn,len(controller),state_bytes):raise ValueError('Controller allocation differs')
    if replies[21][6:9]!=(fo,fn,4) or replies[21][12:16]!=(begin[12],state_bytes,0,0):raise ValueError('Controller initialization incomplete')
    for index,mask in ((22,0),(23,7),(24,7),(29,127),(30,127)):
        if replies[index][6:16]!=(1,0,1,500,0,0,0,0,0,mask):raise ValueError('Controller not OFF or bridge publication incomplete')
    offsets=(0,metadata['exports']['cp_precapture_reference_native'],metadata['exports']['cp_precapture_arbitration_native'],metadata['exports']['cp_precapture_release_native'])
    directory=replies[25][6]
    for slot,offset in enumerate(offsets):
        q,r=requests[25+slot],replies[25+slot]
        if q[4:]!=(fo,fn,slot,offset) or r[6:10]!=(directory,1,56,(begin[9] if slot else begin[12])+offset):raise ValueError('Native entry binding differs')
    for index,operation,argument in ((22,0,0),(23,3,1),(24,0,0),(29,5,0),(30,0,0)):
        if requests[index][4:]!=(fo,fn,operation,argument):raise ValueError('Unexpected control activation command')
    return dict(AP_boot_id=boot,AP_pid=pid,IPC_calls=calls,upload_readback_bytes=readback,
        core=dict(code_base=code,state_base=state,code_bytes=len(core),test_data_cycle_repeated=False),
        controller=dict(owner=fo,nonce=fn,code_base=begin[9],state_base=begin[12],code_bytes=len(controller),state_bytes=state_bytes,
            bridge_mask=127,enabled=False,generation=0,native_objects_attached=True),
        native_directory=directory,physical_precapture_verified=False)
