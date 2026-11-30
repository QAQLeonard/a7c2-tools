import struct,uuid

def decode_menu_worker(raw,*,nonce,boot):
    if len(raw)!=256:raise ValueError('Incomplete menu-worker report')
    magic,abi,size,actual,pid,bootraw=struct.unpack_from('<8sIIQq40s',raw)
    if (magic,abi,size,actual)!=(b'PCMENU01',1,256,nonce) or pid<=0:raise ValueError('Menu worker identity differs')
    actual_boot=bootraw[:36].decode('ascii')
    if actual_boot!=boot or str(uuid.UUID(actual_boot))!=boot or bootraw[36:]!=b'\n\0\0\0':raise ValueError('Menu worker boot changed')
    values=struct.unpack_from('<Ii13I',raw,72)
    names=('phase','error','IPC_calls','CP_owner','CP_nonce','generation','enabled','CP_stage',
        'completed_context','completed_status','queued','dequeued','queue_fault','ready','menu_hook')
    result=dict(zip(names,values));result.update(AP_boot_id=boot,AP_pid=pid,physical_precapture_verified=False)
    return result
