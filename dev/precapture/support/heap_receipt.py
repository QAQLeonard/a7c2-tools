"""Strict decoding of a completed retained heap-client report.

Malformed/incomplete reports never permit retry, release, or a success claim.
Only the actual collector can establish where the bytes were acquired.
"""
import struct,uuid

def decode_cp_lease(raw,*,nonce,owner,installation_boot):
    """Qualify the six CP acknowledgements, independently of AP file closure."""
    if len(raw)!=760:raise ValueError('Incomplete heap report; retain context')
    magic,abi,size,actual,pid,boot,phase,step,error,finished=struct.unpack_from('<8sIIQq40sIIiI',raw)
    if (magic,abi,size,actual)!=(b'CPHEAP01',1,760,nonce) or pid<=0:raise ValueError('Heap report identity differs')
    boot_id=boot[:36].decode('ascii')
    if str(uuid.UUID(boot_id))!=boot_id or boot[36:]!=b'\n\0\0\0' or boot_id==installation_boot:raise ValueError('Fresh boot receipt required')
    if (phase,step,error,finished)!=(3,5,0,1):raise ValueError('Heap batch not completed; retain context')
    root=first=last=None
    for i,op in enumerate((0,1,0,2,1,0)):
        words=struct.unpack_from('<28I',raw,88+i*112)
        request,reply=words[:8],words[8:24]
        own=owner+(i>=4)
        if request!=(0x41720005,owner+i+16,0x314d454d,op,own,65536 if op==1 else 0,4096 if op==1 else 0,0):raise ValueError('Heap request differs')
        if words[24:]!=(op,1,1,1):raise ValueError('Unacknowledged heap operation')
        if reply[:5]!=(0x41720001,request[1],0x324d454d,1,0) or reply[14]:raise ValueError('Heap reply error or identity differs')
        if not i:
            if any(reply[5:15]) or not reply[15]:raise ValueError('Initial heap state not empty')
            root=reply[15];continue
        expected_phase=4 if i==3 else 2
        if (reply[5],reply[6],reply[12],reply[13],reply[15])!=(expected_phase,own,2 if i>=4 else 1,1 if i>=3 else 0,root):raise ValueError('Heap ownership/counters/root differs')
        if expected_phase==4:
            if reply[7] or reply[8]:raise ValueError('Released region still owns pointer')
            continue
        allocation,base,size,allocated,alignment=reply[7:12]
        if not allocation or base%4096 or size!=65536 or allocated!=69664 or alignment!=4096 or base<allocation+16 or base+size+16>allocation+allocated or allocation+allocated>1<<32:raise ValueError('Heap region bounds differ')
        if i==1:first=reply[7:12]
        if i==2 and reply[7:12]!=first:raise ValueError('First held allocation changed')
        if i==4:last=reply[7:12]
        if i==5 and reply[7:12]!=last:raise ValueError('Final held allocation changed')
    return dict(boot_id=boot_id,AP_pid=pid,owner=owner+1,raw=last[0],base=last[1],bytes=last[2],alignment=last[4],heap_root=root,
        phase='HELD',address_space='CP virtual data',executable=False,
        lifetime='this CP boot; retained until explicit owner release or power loss')

def decode_held_region(raw,closed,*,nonce,owner,installation_boot):
    """Additionally require the separate AP report-close receipt."""
    if len(closed)!=32:raise ValueError('Incomplete heap close receipt; retain context')
    magic,actual,status,size,io_flags=struct.unpack('<8sQqII',closed)
    if (magic,actual,size)!=(b'HPDONE01',nonce,760) or io_flags&~3:raise ValueError('Heap close receipt differs')
    if status or io_flags:raise ValueError(f'AP report close incomplete: status={status}, fsync_failed={bool(io_flags&1)}, close_failed={bool(io_flags&2)}')
    return decode_cp_lease(raw,nonce=nonce,owner=owner,installation_boot=installation_boot)
