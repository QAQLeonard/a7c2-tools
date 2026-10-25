"""Host interpretation AFTER a completed trace-only message is released."""
import struct


def decode(raw,nonce,expected_call_word,*,expected_mode):
    if not isinstance(raw,bytes) or len(raw)!=24 or not 0<nonce<=0xffffffff:
        raise ValueError('Exact reply and nonzero nonce required')
    mode,status,pad,phase,selector,loaded,echo=struct.unpack('<BB6s4I',raw)
    if expected_mode not in (0xe2,0xe3) or mode!=expected_mode or status!=0x60 or any(pad) or echo!=nonce:
        raise ValueError('Foreign or incomplete ingress reply')
    if loaded!=expected_call_word:
        raise ValueError('Running selector call does not match the candidate;do not shoot')
    if mode==0xe2 and (phase,selector)!=(1,0):
        raise ValueError('Not the exact armed trace state')
    if mode==0xe3 and (phase not in (1,3) or selector not in (0,1) or phase==1 and selector):
        raise ValueError('Unqualified trace phase/value')
    return dict(phase=phase,selector=selector,loaded_call_matches=True,
        ingress_observed=mode==0xe3 and phase==3,
        getter_FILE=('0xa04f28' if selector else '0xa04e24') if mode==0xe3 and phase==3 else None,
        RAW_ownership_proven=False,complete_precapture=False)
