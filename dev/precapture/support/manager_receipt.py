"""Decode a single resident AP manager report and its child payload."""
import struct,uuid

def decode_manager(raw,*,session=None,nonce=None):
    if raw is None or len(raw)<112:raise ValueError('Manager result incomplete')
    values=struct.unpack_from('<8sIIQQq40sIi6I',raw)
    magic,abi,size,actual_session,actual_nonce,pid,boot,phase,error,role,retained,payload_bytes,unloaded,flags,reserved=values
    if (magic,abi,size)!=(b'PCMGR001',1,8304) or pid<=0 or reserved or flags&~3:
        raise ValueError('Manager result identity differs')
    if len(raw)!=112+payload_bytes or payload_bytes>8192:
        raise ValueError('Manager payload incomplete')
    actual_boot=boot[:36].decode('ascii')
    if boot[36:]!=b'\n\0\0\0' or str(uuid.UUID(actual_boot))!=actual_boot:
        raise ValueError('Manager boot identity differs')
    if session is not None and actual_session!=session:raise ValueError('Manager session changed')
    if nonce is not None and actual_nonce!=nonce:raise ValueError('Manager job nonce changed')
    if phase not in (1,2,3,4,5) or role not in (0,1,2):raise ValueError('Manager phase/role invalid')
    if phase==3 and (flags or (role==1 and not unloaded) or (role==2 and (not retained or unloaded))):
        raise ValueError('Manager job did not finish cleanly')
    return dict(session=actual_session,nonce=actual_nonce,pid=pid,boot=actual_boot,
        phase=phase,error=error,role=role,retained=retained,payload_bytes=payload_bytes,
        child_unloaded=bool(unloaded),io_flags=flags,payload=raw[112:])
